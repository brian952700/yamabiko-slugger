// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/AFK-in-RL/tsubasa/streamconn"
)

var _ Transport = (*StreamClient)(nil)

const (
	streamHandshakeTimeout = 10 * time.Second
	streamReconnectMin     = 200 * time.Millisecond
	streamReconnectMax     = 5 * time.Second
	streamBeat             = 5 * time.Second
	streamPulseTick        = 50 * time.Millisecond
)

type namedRunError struct {
	name string
	err  error
}

// lookTLS reports whether a stream of this configuration opens as a browser's
// TLS 1.3 handshake over raw TCP.
func (c Config) lookTLS() bool { return c.Look != "" }

// streamPulse is one stream session's keepalive and silence detector.
type streamPulse struct {
	l      *link.Link
	client bool
	lastRX atomic.Int64 // unix nanoseconds of the latest authenticated message
	silent atomic.Bool
	say    chan struct{} // something to send now
	out    chan [][]byte // serialized outgoing control/PQ frames
	asked  atomic.Bool   // the client asked whether the stream is there
	doubts atomic.Bool   // the hub asks whether it is there (doubt)
	wg     sync.WaitGroup
}

func startStreamPulse(beat time.Duration, client bool, done <-chan struct{}, l *link.Link, sc *streamconn.Conn, kill func()) *streamPulse {
	if beat <= 0 {
		beat = streamBeat
	}
	out := make(chan [][]byte, 16)
	p := &streamPulse{l: l, client: client, say: make(chan struct{}, 1), out: out}
	began := time.Now()
	p.lastRX.Store(began.UnixNano())
	p.wg.Add(2)
	go func() {
		defer p.wg.Done()
		for {
			select {
			case <-done:
				return
			case ws := <-out:
				for _, w := range ws {
					if sc.WriteMsg(w) != nil {
						return
					}
				}
			}
		}
	}()
	go func() {
		defer p.wg.Done()
		keep := jittered(beat)
		promise := time.Duration(float64(beat) * (1 + jitterSpread))
		minRetry := min(250*time.Millisecond, max(beat/4, streamPulseTick))
		var (
			asking     bool
			firstAsk   time.Time
			nextAsk    time.Time
			retryWait  time.Duration
			askedCount int
		)
		t := time.NewTimer(streamPulseTick)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-p.say:
			case <-t.C:
			}
			now := time.Now()
			heardAt := p.heardAt()
			if asking && heardAt.After(firstAsk) {
				asking = false
				askedCount = 0
			}
			sent := l.SentAt()
			if sent.IsZero() {
				sent = began
			}
			ws := l.Tell()
			if asking {
				if askedCount >= 3 && now.Sub(firstAsk) >= 2*beat {
					p.silent.Store(true)
					kill()
					return
				}
				if !now.Before(nextAsk) {
					ws = append(ws, l.Ask()...)
					askedCount++
					retryWait = min(retryWait*2, beat)
					nextAsk = now.Add(retryWait)
				}
			} else {
				heard := now.Sub(heardAt)
				askNow := false
				switch {
				case client && now.Sub(sent) >= keep:
					keep = jittered(beat)
					askNow = true
				case p.asked.Swap(false):
					askNow = true
				case !client && heard >= promise+l.AnswerTime():
					askNow = true
				case p.doubts.Swap(false) && heard >= l.AnswerTime():
					askNow = true
				}
				if askNow {
					ws = append(ws, l.Ask()...)
					asking = true
					firstAsk = now
					askedCount = 1
					retryWait = min(max(l.AnswerTime(), minRetry), beat)
					nextAsk = now.Add(retryWait)
				}
			}
			if len(ws) > 0 {
				select {
				case out <- ws:
				default:
				}
			}
			next := pathAckInterval
			switch {
			case asking:
				next = min(next, max(time.Until(nextAsk), streamPulseTick))
			case l.Due():
				next = streamPulseTick
			case client:
				next = min(next, max(keep-now.Sub(sent), streamPulseTick))
			}
			t.Reset(next)
		}
	}()
	return p
}

func (p *streamPulse) heardAt() time.Time { return time.Unix(0, p.lastRX.Load()) }
func (p *streamPulse) gone() bool         { return p.silent.Load() }

func (p *streamPulse) doubt() {
	p.doubts.Store(true)
	p.tell()
}

func (p *streamPulse) heard(evs []link.Event) {
	p.lastRX.Store(time.Now().UnixNano())
	for _, ev := range evs {
		switch ev.Type {
		case link.EventKeepalive:
			if !p.client {
				p.asked.Store(true)
			}
		case link.EventAnswer:
			p.tell()
		}
	}
}

func (p *streamPulse) send(done <-chan struct{}, ws [][]byte) {
	if len(ws) == 0 {
		return
	}
	select {
	case p.out <- ws:
	case <-done:
	}
}

func (p *streamPulse) tell() {
	select {
	case p.say <- struct{}{}:
	default:
	}
}

func (p *streamPulse) wait() { p.wg.Wait() }

// StreamServer terminates stream-carried tsubasa sessions (TCP/TLS or raw-TCP
// Chrome 158 TLS 1.3 mimicry) for mobile/non-root fallback.
type StreamServer struct {
	ln          net.Listener
	keys        *keyring
	splices     chan struct{}
	siteAddr    atomic.Pointer[string]
	newUpstream func(context.Context, uint32) (upConn, error)
	cfg         Config
	hub         *tunHub
	beat        time.Duration

	connMu sync.Mutex
	conns  map[*countConn]*serverKey
}

// NewStreamServer is a proxy-mode stream server: each session's payloads are
// forwarded to the upstream UDP service.
func NewStreamServer(ln net.Listener, upstream *net.UDPAddr, cfg Config) *StreamServer {
	s := &StreamServer{ln: ln, keys: newKeyring(cfg), cfg: cfg, splices: make(chan struct{}, lookSpliceMax)}
	if cfg.Users != nil {
		cfg.Users.add(s)
	}
	s.newUpstream = func(context.Context, uint32) (upConn, error) {
		c, err := net.DialUDP("udp", nil, upstream)
		if err != nil {
			return nil, err
		}
		setUDPBuffers(c)
		return &udpUpstream{c: c}, nil
	}
	return s
}

// Run accepts connections until ctx is cancelled (which closes the listener).
func (s *StreamServer) Run(ctx context.Context) error {
	if s.ln == nil {
		return errors.New("relay: stream listener is required")
	}
	if err := s.cfg.Validate(); err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	var handlers sync.WaitGroup
	defer func() {
		cancel()
		handlers.Wait()
	}()
	stopCancel := context.AfterFunc(runCtx, func() { _ = s.ln.Close() })
	defer stopCancel()
	if s.cfg.lookTLS() && s.cfg.LookTarget != "" {
		handlers.Add(1)
		go func() {
			defer handlers.Done()
			s.watchSite(runCtx)
		}()
	}
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if runCtx.Err() != nil {
				return nil
			}
			return err
		}
		handlers.Add(1)
		go func(conn net.Conn) {
			defer handlers.Done()
			s.serve(runCtx, conn)
		}(conn)
	}
}

func (s *StreamServer) serve(ctx context.Context, raw net.Conn) {
	cc := &countConn{Conn: raw}
	var conn net.Conn = cc
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	if err := conn.SetDeadline(time.Now().Add(streamHandshakeTimeout)); err != nil {
		return
	}
	var (
		sc   *streamconn.Conn
		sess *crypto.Session
		key  *serverKey
	)
	buf := make([]byte, maxDatagram)
	if s.cfg.lookTLS() {
		tc, se, k, ok := s.acceptLook(conn)
		if !ok {
			return
		}
		sc, sess, key = streamconn.New(tc, maxDatagram), se, k
	}
	if sc == nil {
		sc = streamconn.New(conn, maxDatagram)
		// Handshake with optional HTTP reverse-proxy masquerade for non-tsubasa probes.
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(hdr[:]))
		if msgLen < 72 || msgLen > 1024 {
			if s.cfg.TCPMasquerade != "" {
				s.serveMasquerade(ctx, conn, hdr[:])
			}
			return
		}
		if _, err := io.ReadFull(conn, buf[:msgLen]); err != nil {
			return
		}
		resp, se, k, err := s.keys.accept(s.cfg, buf[:msgLen], -1, conn.RemoteAddr())
		if err != nil {
			if n, due := s.keys.failed.count(time.Now()); due {
				s.cfg.logf("%d stream handshake(s) did not complete, the latest from %v: %v", n, conn.RemoteAddr(), err)
			}
			if resp != nil {
				_ = sc.WriteMsg(resp)
				return
			}
			if s.cfg.TCPMasquerade != "" {
				pre := make([]byte, 2+msgLen)
				copy(pre[:2], hdr[:])
				copy(pre[2:], buf[:msgLen])
				s.serveMasquerade(ctx, conn, pre)
			}
			return
		}
		if err := sc.WriteMsg(resp); err != nil {
			return
		}
		sess, key = se, k
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	defer s.heldBy(cc, key)()

	l, err := newStreamLink(sess)
	if err != nil {
		return
	}
	if s.hub != nil {
		s.serveHub(sc, l, key)
		return
	}
	up, err := s.newUpstream(ctx, l.ID())
	if err != nil {
		return
	}
	sessionCtx, sessionCancel := context.WithCancel(ctx)
	replyDone := make(chan struct{})
	pulse := startStreamPulse(s.beat, false, sessionCtx.Done(), l, sc, func() {
		s.letGo(l)
		_ = conn.Close()
	})
	defer func() {
		sessionCancel()
		_ = conn.Close()
		_ = up.Close()
		<-replyDone
		pulse.wait()
	}()

	// upstream -> stream (reply path)
	go func() {
		defer close(replyDone)
		for {
			if sessionCtx.Err() != nil {
				return
			}
			app, err := up.ReadApp()
			if err != nil {
				if err == errUpTimeout {
					continue
				}
				_ = conn.Close()
				return
			}
			wire, err := l.Encode(app)
			if err != nil {
				continue
			}
			for _, w := range wire {
				if err := sc.WriteMsg(w); err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()

	// stream -> upstream (forward path)
	for {
		n, err := sc.ReadMsg(buf)
		if err != nil {
			return
		}
		evs, err := l.Decode(buf[:n])
		if err != nil {
			continue
		}
		pulse.heard(evs)
		for _, ev := range evs {
			if ev.Type == link.EventReply {
				pulse.send(sessionCtx.Done(), ev.Reply)
			}
			if ev.Type == link.EventData {
				if err := up.WriteApp(ev.Data); err != nil {
					return
				}
			}
		}
	}
}

func (s *StreamServer) letGo(l *link.Link) {
	s.cfg.logf("stream session %d silent: %d question(s) unanswered; letting it go", l.ID(), l.Paths()[0].Asked)
}

func (s *StreamServer) serveHub(sc *streamconn.Conn, l *link.Link, key *serverKey) {
	replies := make(chan []byte, 256)
	done, writerDone := make(chan struct{}), make(chan struct{})
	pulse := startStreamPulse(s.beat, false, done, l, sc, func() {
		s.letGo(l)
		_ = sc.Close()
	})
	defer func() {
		close(done)
		_ = sc.Close()
		<-writerDone
		pulse.wait()
	}()
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-done:
				return
			case reply := <-replies:
				wires, err := l.Encode(reply)
				if err != nil {
					continue
				}
				if err := sc.SetWriteDeadline(time.Now().Add(s.cfg.idle())); err != nil {
					_ = sc.Close()
					return
				}
				for _, w := range wires {
					if err := sc.WriteMsg(w); err != nil {
						_ = sc.Close()
						return
					}
				}
			}
		}
	}()
	deliver := func(reply []byte) {
		select {
		case <-done:
		case replies <- reply:
		default:
		}
	}
	var innerAddrs, saidAddrs []netip.Addr
	var reclaimed time.Time
	defer func() {
		for _, ip := range innerAddrs {
			s.hub.unregister(ip, pulse)
		}
	}()
	buf := make([]byte, maxDatagram)
	for {
		n, err := sc.ReadMsg(buf)
		if err != nil {
			return
		}
		evs, err := l.Decode(buf[:n])
		if err != nil {
			continue
		}
		pulse.heard(evs)
		for _, ev := range evs {
			if ev.Type == link.EventReply {
				pulse.send(done, ev.Reply)
			}
			if ev.Type == link.EventAddrs {
				word := s.keys.taken(s.cfg, key, ev.Addrs)
				var gone []netip.Addr
				saidAddrs, innerAddrs, gone = retake(saidAddrs, innerAddrs, word, ev.Six)
				for _, ip := range gone {
					s.hub.unregister(ip, pulse)
				}
				for _, ip := range word {
					if hasAddr(innerAddrs, ip) {
						s.hub.register(ip, pulse, deliver)
					}
				}
			}
			if now := time.Now(); ev.Type == link.EventKeepalive || ev.Type == link.EventData && now.Sub(reclaimed) >= reclaimEvery {
				reclaimed = now
				for _, ip := range innerAddrs {
					s.hub.reclaim(ip, pulse, deliver)
				}
			}
			if ev.Type != link.EventData {
				continue
			}
			if !s.keys.admit(s.cfg, key, ev.Data) {
				continue
			}
			if src, _, ok := innerIPs(ev.Data); ok &&
				!hasAddr(innerAddrs, src) && len(innerAddrs) < maxInnerAddrs {
				innerAddrs = append(innerAddrs, src)
				s.hub.register(src, pulse, deliver)
			}
			_ = s.hub.fromClient(pulse, ev.Data, s.cfg.ClientToClient, s.cfg.logf)
		}
	}
}

func newStreamServerHub(ln net.Listener, hub *tunHub, cfg Config) *StreamServer {
	s := &StreamServer{ln: ln, keys: newKeyring(cfg), cfg: cfg, hub: hub, splices: make(chan struct{}, lookSpliceMax)}
	if cfg.Users != nil {
		cfg.Users.add(s)
	}
	return s
}

// RunDualTunServer serves VPN clients over both a datagram wire (UDP, fake-TCP,
// or v312.25 ListenWire "auto" UDP+fake-TCP) and a TCP/TLS stream listener at
// once, sharing one TUN device through a single demultiplexing hub. An optional
// streamCfg overrides cfg for the TCP/TLS StreamServer (e.g. clearing Look when
// tcpLn already terminates outer TLS).
func RunDualTunServer(ctx context.Context, wire packetWire, tcpLn net.Listener, dev tunDevice, cfg Config, streamCfg ...Config) error {
	hub := newTunHub(dev)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	sCfg := cfg
	if len(streamCfg) > 0 {
		sCfg = streamCfg[0]
	}
	sCfg.Transport = "udp"
	wireSrv := newMultiTunServerHub(wire, hub, cfg)
	strSrv := newStreamServerHub(tcpLn, hub, sCfg)
	alsoCarried(runCtx, hub, cfg)
	errs := make(chan namedRunError, 3)
	go func() { errs <- namedRunError{"TUN hub", hub.run(runCtx)} }()
	go func() { errs <- namedRunError{"wire", wireSrv.Run(runCtx)} }()
	go func() { errs <- namedRunError{"stream", strSrv.Run(runCtx)} }()
	var first namedRunError
	received := 0
	select {
	case <-ctx.Done():
	case first = <-errs:
		received = 1
	}
	cancel()
	for received < 3 {
		<-errs
		received++
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if first.err == nil {
		return fmt.Errorf("%s stopped unexpectedly", first.name)
	}
	return fmt.Errorf("%s: %w", first.name, first.err)
}

// RunTripleTunServer serves VPN clients over UDP, TCP/TLS stream, and a
// distinct fake-TCP listener simultaneously, sharing one TUN device through a
// single demultiplexing hub. Both UDP and fake-TCP benefit from full v312.25
// auto-disguise, Cap312, CapBack, TSO/sendmmsg, and SynToken/sitestack, while
// tcpLn serves mobile/non-root TCP/TLS fallback + masquerade.
func RunTripleTunServer(ctx context.Context, udp packetWire, tcpLn net.Listener, ftcp packetWire, dev tunDevice, cfg Config, streamCfg ...Config) error {
	hub := newTunHub(dev)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	udpCfg := cfg
	udpCfg.Transport = "udp"
	sCfg := cfg
	if len(streamCfg) > 0 {
		sCfg = streamCfg[0]
	}
	sCfg.Transport = "udp"
	ftCfg := cfg
	ftCfg.Transport = "faketcp"
	udpSrv := newMultiTunServerHub(udp, hub, udpCfg)
	strSrv := newStreamServerHub(tcpLn, hub, sCfg)
	ftSrv := newMultiTunServerHub(ftcp, hub, ftCfg)
	alsoCarried(runCtx, hub, udpCfg)
	errs := make(chan namedRunError, 4)
	go func() { errs <- namedRunError{"TUN hub", hub.run(runCtx)} }()
	go func() { errs <- namedRunError{"UDP", udpSrv.Run(runCtx)} }()
	go func() { errs <- namedRunError{"stream", strSrv.Run(runCtx)} }()
	go func() { errs <- namedRunError{"fake-TCP", ftSrv.Run(runCtx)} }()
	var first namedRunError
	received := 0
	select {
	case <-ctx.Done():
	case first = <-errs:
		received = 1
	}
	cancel()
	for received < 4 {
		<-errs
		received++
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if first.err == nil {
		return fmt.Errorf("%s stopped unexpectedly", first.name)
	}
	return fmt.Errorf("%s: %w", first.name, first.err)
}

// StreamClient carries one application over a stream-transport session.
type StreamClient struct {
	app     PacketIO
	dial    func(context.Context) (net.Conn, error)
	cfg     Config
	started atomic.Bool
	beat    time.Duration

	traffic
}

type streamClientSession struct {
	conn net.Conn
	sc   *streamconn.Conn
	link *link.Link
}

func NewStreamClient(app PacketIO, dial func(context.Context) (net.Conn, error), cfg Config) *StreamClient {
	return &StreamClient{app: app, dial: dial, cfg: cfg}
}

func (c *StreamClient) Start(ctx context.Context) error {
	if c.app == nil {
		return errors.New("relay: stream client application endpoint is required")
	}
	if c.dial == nil {
		return errors.New("relay: stream client dialer is required")
	}
	if len(c.cfg.PSK) != crypto.PSKSize {
		return fmt.Errorf("relay: stream client PSK must be %d bytes, got %d", crypto.PSKSize, len(c.cfg.PSK))
	}
	if err := c.cfg.Validate(); err != nil {
		return err
	}
	if !c.started.CompareAndSwap(false, true) {
		return errors.New("relay: stream client already started")
	}
	s, err := c.connect(ctx)
	if err != nil {
		c.started.Store(false)
		return err
	}
	if c.cfg.OnSession != nil {
		c.cfg.OnSession(s.conn.RemoteAddr().String(), false)
	}
	go c.supervise(ctx, s)
	return nil
}

func (c *StreamClient) connect(ctx context.Context) (*streamClientSession, error) {
	ctx, cancel := context.WithTimeout(ctx, streamHandshakeTimeout)
	defer cancel()
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	sc := streamconn.New(conn, maxDatagram)
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, err
	}
	if c.cfg.lookTLS() {
		tmpl, err := mimic.ChromeTLS()
		if err != nil {
			conn.Close()
			return nil, err
		}
		if c.cfg.LookName == "" {
			conn.Close()
			return nil, errors.New("relay: the look needs the server name to ask for (LookName)")
		}
		tc, sess, err := mimic.TLSClientHandshake(conn, tmpl, c.cfg.PSK, c.cfg.LookName)
		if err != nil {
			conn.Close()
			return nil, err
		}
		l, err := newStreamLink(sess)
		if err != nil {
			conn.Close()
			return nil, err
		}
		if err := conn.SetDeadline(time.Time{}); err != nil {
			conn.Close()
			return nil, err
		}
		return &streamClientSession{conn: conn, sc: streamconn.New(tc, maxDatagram), link: l}, nil
	}

	init, err := c.cfg.newInitiator()
	if err != nil {
		conn.Close()
		return nil, err
	}
	hello, err := init.Hello()
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := sc.WriteMsg(hello); err != nil {
		conn.Close()
		return nil, err
	}
	buf := make([]byte, maxDatagram)
	n, err := sc.ReadMsg(buf)
	if err != nil {
		conn.Close()
		return nil, err
	}
	sess, err := init.Finish(buf[:n])
	if err != nil {
		conn.Close()
		return nil, err
	}
	l, err := newStreamLink(sess)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := upgradeLink(pqIO{read: sc.ReadMsg, write: sc.WriteMsg}, l, 0); err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	return &streamClientSession{conn: conn, sc: sc, link: l}, nil
}

func newStreamLink(sess *crypto.Session) (*link.Link, error) {
	l, err := link.New(sess, sizing.Window{}, sizing.MaxUDPPayload, sizing.Auto)
	if err == nil {
		l.WantReports(link.ReportEvery)
	}
	return l, err
}

func (c *StreamClient) supervise(ctx context.Context, s *streamClientSession) {
	for {
		began := time.Now()
		c.runSession(ctx, s)
		if ctx.Err() != nil {
			return
		}
		wait, backoff := time.Duration(0), streamReconnectMin
		if time.Since(began) < streamReconnectMin {
			wait = streamReconnectMin
		}
		for {
			if wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			next, err := c.connect(ctx)
			if err == nil {
				c.cfg.logf("stream reconnected")
				s = next
				break
			}
			c.cfg.logf("stream reconnect: %v", err)
			wait, backoff = backoff, min(2*backoff, streamReconnectMax)
		}
	}
}

func (c *StreamClient) runSession(ctx context.Context, s *streamClientSession) {
	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 2)
	pulse := startStreamPulse(c.beat, true, sessionCtx.Done(), s.link, s.sc, func() {
		c.cfg.logf("stream silent: %d question(s) unanswered; dropping it", s.link.Paths()[0].Asked)
		_ = s.conn.Close()
	})
	defer pulse.wait()
	if len(c.cfg.Inner) > 0 && s.link.SayAddrs(c.cfg.Inner) {
		pulse.tell()
	}
	go func() { done <- c.appToStream(sessionCtx, s.link, s.sc) }()
	go func() { done <- c.streamToApp(s.link, s.sc, pulse) }()
	remaining := 2
	select {
	case <-ctx.Done():
	case err := <-done:
		remaining--
		if err != nil && ctx.Err() == nil {
			c.cfg.logf("stream session ended: %v", err)
		}
	}
	cancel()
	_ = s.conn.Close()
	if w, ok := c.app.(ReadWaker); ok {
		w.WakeRead()
	}
	for remaining > 0 {
		<-done
		remaining--
	}
}

func (c *StreamClient) appToStream(ctx context.Context, l *link.Link, sc *streamconn.Conn) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		app, err := c.app.ReadPacket()
		if err != nil {
			if errors.Is(err, errUpTimeout) {
				continue
			}
			return err
		}
		c.up.Add(uint64(len(app)))
		wire, err := l.Encode(app)
		if err != nil {
			continue
		}
		for _, w := range wire {
			if err := sc.WriteMsg(w); err != nil {
				return err
			}
		}
	}
}

func (c *StreamClient) streamToApp(l *link.Link, sc *streamconn.Conn, pulse *streamPulse) error {
	buf := make([]byte, maxDatagram)
	for {
		n, err := sc.ReadMsg(buf)
		if err != nil {
			return err
		}
		evs, err := l.Decode(buf[:n])
		if err != nil {
			continue
		}
		pulse.heard(evs)
		for _, ev := range evs {
			if ev.Type == link.EventData {
				c.down.Add(uint64(len(ev.Data)))
				if err := c.app.WritePacket(ev.Data); err != nil {
					return err
				}
			}
		}
	}
}

func (c *StreamClient) Stats() Stats {
	return Stats{BytesUp: c.up.Load(), BytesDown: c.down.Load()}
}
func (c *StreamClient) Hops() []link.HopStatus { return nil }
func (c *StreamClient) ActiveServer() int      { return 0 }
func (c *StreamClient) ServerCount() int       { return 1 }
func (c *StreamClient) SwitchTo(i int) error {
	if i == 0 {
		return nil
	}
	return errors.New("relay: stream transport has a single exit (no switching)")
}

func StreamDialer(addr string, tlsConf *tls.Config) func(context.Context) (net.Conn, error) {
	return StreamDialerControl(addr, tlsConf, nil)
}

func StreamDialerControl(addr string, tlsConf *tls.Config, control func(network, address string, c syscall.RawConn) error) func(context.Context) (net.Conn, error) {
	d := &net.Dialer{Control: control, KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 15 * time.Second, Interval: 5 * time.Second, Count: 3}}
	return func(ctx context.Context) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, streamHandshakeTimeout)
		defer cancel()
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		if tlsConf == nil {
			return c, nil
		}
		tc := tls.Client(c, tlsConf)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = c.Close()
			return nil, err
		}
		return tc, nil
	}
}

const (
	lookSpliceDial = 10 * time.Second
	lookSpliceIdle = 60 * time.Second
	lookSpliceMax  = 256
)

func (s *StreamServer) acceptLook(conn net.Conn) (tc *mimic.TLSConn, sess *crypto.Session, key *serverKey, ok bool) {
	tc, sess, k, seen, err := s.keys.look.AcceptTLS(conn, func(key int) bool { return s.keys.list()[key].refuse != "" }, streamJunk)
	switch {
	case err == nil:
		return tc, sess, s.keys.list()[k], true
	case errors.Is(err, mimic.ErrRefusedKey):
		s.keys.noteRefused(s.cfg, s.keys.list()[k], conn.RemoteAddr())
	case errors.Is(err, mimic.ErrNotOurs):
		if n, due := s.keys.failed.count(time.Now()); due {
			s.cfg.logf("%d connection(s) did not open with a handshake of this build, the latest from %v: %v", n, conn.RemoteAddr(), err)
		}
	default:
		if n, due := s.keys.failed.count(time.Now()); due {
			s.cfg.logf("%d stream handshake(s) did not complete, the latest from %v: %v", n, conn.RemoteAddr(), err)
		}
		return nil, nil, nil, false
	}
	s.toSite(conn, seen)
	return nil, nil, nil, false
}

func (s *StreamServer) toSite(conn net.Conn, seen []byte) {
	if s.cfg.LookTarget == "" {
		return
	}
	select {
	case s.splices <- struct{}{}:
		defer func() { <-s.splices }()
	default:
		return
	}
	site, err := net.DialTimeout("tcp", s.siteAddress(), lookSpliceDial)
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	mimic.SpliceTCP(conn, seen, site, lookSpliceIdle)
}

func streamJunk(n int) []byte {
	if n < 2 {
		return nil
	}
	out := make([]byte, n)
	if _, err := rand.Read(out); err != nil {
		return nil
	}
	for at := 0; at < n; {
		m := min(n-at-2, 1200)
		if n-at-2-m == 1 {
			m--
		}
		out[at], out[at+1] = byte(m>>8), byte(m)
		at += 2 + m
	}
	return out
}

func (s *StreamServer) watchSite(ctx context.Context) {
	host, _, err := net.SplitHostPort(s.cfg.LookTarget)
	if err != nil || net.ParseIP(host) != nil {
		s.cfg.logf("stream server: the look's site %q is not given by name, so what it answers cannot be asked; the server's answers keep a shape of their own", s.cfg.LookTarget)
		return
	}
	var last string
	for {
		var shapes []mimic.TLSFlight
		var st mimic.SiteTLS
		var err error
		for i := 0; i < lookSiteAsks && ctx.Err() == nil; i++ {
			if st, err = s.askSite(ctx, host); err != nil || !st.Hybrid {
				break
			}
			shapes = append(shapes, mimic.TLSFlight{Suite: st.Suite, Records: st.Flight})
		}
		var now string
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			now = fmt.Sprintf("stream server: the look's site %s did not answer a hello: %v. A stranger's connection will find nothing there", s.cfg.LookTarget, err)
		case !st.Hybrid:
			now = fmt.Sprintf("stream server: the look's site %s does not answer with the post-quantum key exchange this server always answers with (it chose group %#04x): its answer is a kilobyte shorter than this server's, which anyone comparing the two can see. Choose a site that does", s.cfg.LookTarget, st.Group)
		default:
			s.keys.look.SetTLSFlights("", shapes)
			now = fmt.Sprintf("stream server: the look's site %s answers with cipher suite %#04x and records of about %v bytes; this server's answers take that shape", s.cfg.LookTarget, st.Suite, st.Flight)
		}
		if now != last {
			s.cfg.logf("%s", now)
			last = now
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(lookSiteRecheck):
		}
	}
}

func (s *StreamServer) askSite(ctx context.Context, host string) (mimic.SiteTLS, error) {
	tmpl, err := mimic.ChromeTLS()
	if err != nil {
		return mimic.SiteTLS{}, err
	}
	conn, err := (&net.Dialer{Timeout: lookSpliceDial}).DialContext(ctx, "tcp", s.siteAddress())
	if err != nil {
		return mimic.SiteTLS{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	return mimic.ProbeSiteTLS(conn, tmpl, host, lookSiteWait)
}

func (s *StreamServer) siteAddress() string {
	if a := s.siteAddr.Load(); a != nil {
		return *a
	}
	ta, err := net.ResolveTCPAddr("tcp", s.cfg.LookTarget)
	if err != nil {
		return s.cfg.LookTarget
	}
	addr := ta.String()
	s.siteAddr.CompareAndSwap(nil, &addr)
	return *s.siteAddr.Load()
}

// ---- StreamServer Users / peerServer integration ----

func (s *StreamServer) ring() *keyring { return s.keys }
func (s *StreamServer) config() Config { return s.cfg }

type countConn struct {
	net.Conn
	in, out atomic.Uint64
}

func (c *countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.in.Add(uint64(n))
	return n, err
}

func (c *countConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.out.Add(uint64(n))
	return n, err
}

func (s *StreamServer) heldBy(conn *countConn, key *serverKey) (done func()) {
	s.connMu.Lock()
	if s.conns == nil {
		s.conns = make(map[*countConn]*serverKey)
	}
	s.conns[conn] = key
	s.connMu.Unlock()
	return func() { s.ended(conn) }
}

func (s *StreamServer) ended(conn *countConn) {
	s.connMu.Lock()
	key, ok := s.conns[conn]
	delete(s.conns, conn)
	s.connMu.Unlock()
	if ok {
		key.in.Add(conn.in.Load())
		key.out.Add(conn.out.Load())
	}
}

func (s *StreamServer) closeRemoved() int {
	s.connMu.Lock()
	var gone []*countConn
	for c, key := range s.conns {
		if key.removed.Load() {
			gone = append(gone, c)
		}
	}
	s.connMu.Unlock()
	for _, c := range gone {
		_ = c.Close()
		s.ended(c)
	}
	return len(gone)
}

func (s *StreamServer) liveBytes(sk *serverKey) (in, out uint64, sessions int) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	for c, key := range s.conns {
		if key == sk {
			in, out, sessions = in+c.in.Load(), out+c.out.Load(), sessions+1
		}
	}
	return in, out, sessions
}

func (s *StreamServer) flowsOf(func(FlowStat)) {}
