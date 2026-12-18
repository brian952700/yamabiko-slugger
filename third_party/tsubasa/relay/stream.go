// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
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
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/AFK-in-RL/tsubasa/streamconn"
	"github.com/AFK-in-RL/tsubasa/tun"
)

// Transport is the control surface a VPN client exposes to the control plane.
// Both the UDP *Client and the *StreamClient satisfy it, so yamabiko can drive
// either: pick UDP first and fall back to the stream transport when UDP is dead.
type Transport interface {
	Start(ctx context.Context) error
	Stats() Stats
	Hops() []link.HopStatus
	ActiveServer() int
	ServerCount() int
	SwitchTo(i int) error
}

var (
	_ Transport = (*Client)(nil)
	_ Transport = (*StreamClient)(nil)
)

// The stream transport carries tsubasa sessions over a reliable, ordered byte
// stream (TCP, usually wrapped in TLS on :443) — the fallback for a path that
// does not carry UDP, or carries it badly. The same sealed frames ride
// the stream, length-delimited (streamconn). FEC, congestion control
// and drop-window padding are all OFF here: the stream is already reliable and
// ordered, and TLS leaves no fixed bytes of ours on the wire. Each
// connection is exactly one session, so there is no per-address demux.
//
// Trade-off: this is TCP-over-TCP for inner TCP flows, so it can suffer the
// classic meltdown on a lossy path — but a working-if-imperfect tunnel beats no
// tunnel when UDP is dead. It is a fallback, not the primary path.

const (
	streamHandshakeTimeout = 10 * time.Second
	streamReconnectMin     = 200 * time.Millisecond
	streamReconnectMax     = 5 * time.Second

	// streamBeat is how often each end of a stream says it is there, and
	// streamDeadBeats how many silent beats mean the stream is dead. TCP alone
	// takes minutes to give up on a path that has started swallowing packets --
	// until then writes still succeed into the socket buffer and reads just wait.
	// Twenty seconds rides out a stall TCP itself would recover from.
	streamBeat      = 5 * time.Second
	streamDeadBeats = 4
)

// streamPulse is one stream session's liveness: it sends a keepalive every beat
// and, once the peer has sent one of its own, ends the session when nothing
// authenticated has arrived for streamDeadBeats of them. A peer that predates
// this never sends a keepalive on a stream, so nothing is ever held against it.
type streamPulse struct {
	every  time.Duration
	lastRX atomic.Int64 // unix nanoseconds of the latest authenticated message
	armed  atomic.Bool  // the peer sends keepalives
	wg     sync.WaitGroup
}

// startStreamPulse runs the pulse until done closes; kill ends the session (it
// must unblock a writer stuck on the dead stream). every == 0 selects streamBeat,
// and every < 0 sends no keepalives at all, as an older peer would not.
func startStreamPulse(every time.Duration, done <-chan struct{}, l *link.Link, sc *streamconn.Conn, kill func(silent time.Duration)) *streamPulse {
	mute := every < 0
	if every <= 0 {
		every = streamBeat
	}
	p := &streamPulse{every: every}
	p.lastRX.Store(time.Now().UnixNano())
	if !mute {
		p.wg.Add(1)
		go func() { // may block in a write to a dead stream; kill closes it
			defer p.wg.Done()
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-done:
					return
				case <-t.C:
					if sc.WriteMsg(l.Keepalive()) != nil {
						return
					}
				}
			}
		}()
	}
	p.wg.Add(1)
	go func() { // never blocks, so a stuck writer cannot hide the silence
		defer p.wg.Done()
		t := time.NewTicker(every / 2)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case now := <-t.C:
				if silent := now.Sub(time.Unix(0, p.lastRX.Load())); p.armed.Load() && silent > streamDeadBeats*every {
					kill(silent)
					return
				}
			}
		}
	}()
	return p
}

// heard notes a message that decoded, and whether the peer sends keepalives.
func (p *streamPulse) heard(evs []link.Event) {
	p.lastRX.Store(time.Now().UnixNano())
	for _, ev := range evs {
		if ev.Type == link.EventKeepalive {
			p.armed.Store(true)
		}
	}
}

// wait returns once the pulse's goroutines have stopped; call it after done has
// closed and the stream is closed.
func (p *streamPulse) wait() { p.wg.Wait() }

// StreamServer terminates stream-carried tsubasa sessions.
type StreamServer struct {
	ln          net.Listener
	keys        *keyring // the shared key and the peers'
	newUpstream func(context.Context, uint32) (upConn, error)
	cfg         Config
	hub         *tunHub       // dual UDP+TCP mode: share one TUN demuxer with the UDP server
	single      chan struct{} // non-nil for the single-client TUN constructor
	beat        time.Duration // keepalive interval override (see startStreamPulse); tests set it
}

// NewStreamServer is a proxy-mode stream server: each session's payloads are
// forwarded to the upstream UDP service.
func NewStreamServer(ln net.Listener, upstream *net.UDPAddr, cfg Config) *StreamServer {
	s := &StreamServer{ln: ln, keys: newKeyring(cfg), cfg: cfg}
	s.newUpstream = func(context.Context, uint32) (upConn, error) {
		c, err := net.DialUDP("udp", nil, upstream)
		if err != nil {
			return nil, err
		}
		setUDPBuffers(c) // replies queue here while the session falls behind, as in NewServer
		return &udpUpstream{c: c}, nil
	}
	return s
}

// NewStreamTunServer is the single-client VPN-mode stream server. A dual
// UDP+stream multi-client service is available through RunDualTunServer.
func NewStreamTunServer(ln net.Listener, dev *tun.Device, cfg Config) *StreamServer {
	s := NewStreamServer(ln, nil, cfg)
	s.single = make(chan struct{}, 1)
	up := &tunUpstream{dev: dev}
	s.newUpstream = func(context.Context, uint32) (upConn, error) { return up, nil }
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

func tuneStreamConn(conn net.Conn) {
	raw := conn
	if tc, ok := conn.(*tls.Conn); ok {
		raw = tc.NetConn()
	}
	tc, ok := raw.(*net.TCPConn)
	if !ok {
		return
	}
	// Only set TCP_NODELAY and keepalive; leave SO_SNDBUF/SO_RCVBUF unset so
	// Linux kernel TCP BBR auto-tuning scales buffers dynamically to the path BDP.
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAliveConfig(net.KeepAliveConfig{
		Enable:   true,
		Idle:     15 * time.Second,
		Interval: 5 * time.Second,
		Count:    3,
	})
}

// markIPv4ECN marks Congestion Experienced (CE = 0b11) on an ECN-capable IPv4
// packet (ECT(0)=1 or ECT(1)=2) and incrementally updates its header checksum
// per RFC 1624. Returns true if the packet was ECN-capable (already CE or marked).
func markIPv4ECN(pkt []byte) bool {
	if len(pkt) < 20 || (pkt[0]>>4) != 4 {
		return false
	}
	ecn := pkt[1] & 0x03
	if ecn == 0 {
		return false
	}
	if ecn == 3 {
		return true
	}
	oldWord := uint16(pkt[0])<<8 | uint16(pkt[1])
	pkt[1] |= 0x03
	newWord := uint16(pkt[0])<<8 | uint16(pkt[1])
	oldSum := binary.BigEndian.Uint16(pkt[10:12])
	// RFC 1624: HC' = ~(~HC + ~m + m')
	sum := uint32(^oldSum) + uint32(^oldWord) + uint32(newWord)
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[10:12], ^uint16(sum))
	return true
}

func (s *StreamServer) serve(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	tuneStreamConn(conn)
	if s.single != nil {
		select {
		case s.single <- struct{}{}:
			defer func() { <-s.single }()
		default:
			return // this constructor deliberately shares one TUN reader
		}
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	sc := streamconn.New(conn, maxDatagram)

	// Handshake. When TCPMasquerade is configured, any non-tsubasa probe (such
	// as an HTTP/1.1 browser or active prober) is transparently reverse-proxied
	// to the configured upstream website over the already-established TLS conn.
	if err := conn.SetDeadline(time.Now().Add(streamHandshakeTimeout)); err != nil {
		return
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	msgLen := int(binary.BigEndian.Uint16(hdr[:]))
	// Every valid tsubasa Handshake-Init is in [HSInitMin, HSMaxPad] (<= 1024B).
	// HTTP/1.x / HTTP/2 methods begin with uppercase ASCII (>= 0x4141 = 16705),
	// so probing traffic is routed to masquerade immediately on byte 2.
	if msgLen < crypto.HSInitMin || msgLen > 1024 {
		if s.cfg.TCPMasquerade != "" {
			s.serveMasquerade(ctx, conn, hdr[:])
		}
		return
	}
	buf := make([]byte, maxDatagram)
	if _, err := io.ReadFull(conn, buf[:msgLen]); err != nil {
		return
	}
	resp, sess, key, err := s.keys.accept(s.cfg, buf[:msgLen], -1, conn.RemoteAddr())
	if err != nil {
		if n, due := s.keys.failed.count(time.Now()); due {
			s.cfg.logf("%d stream handshake(s) did not complete, the latest from %v: %v", n, conn.RemoteAddr(), err)
		}
		if resp != nil { // an answer that says why, for a peer that authenticated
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
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}

	l, err := newStreamLink(sess)
	if err != nil {
		return
	}
	if s.hub != nil {
		s.serveHub(sc, l, key) // dual mode: replies come via the shared device demuxer
		return
	}
	up, err := s.newUpstream(ctx, l.ID())
	if err != nil {
		return
	}
	sessionCtx, sessionCancel := context.WithCancel(ctx)
	replyDone := make(chan struct{})
	pulse := startStreamPulse(s.beat, sessionCtx.Done(), l, sc, func(time.Duration) { _ = conn.Close() })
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
			if ev.Type == link.EventReply { // the post-quantum exchange
				for _, w := range ev.Reply {
					_ = sc.WriteMsg(w)
				}
			}
			if ev.Type == link.EventData {
				if err := up.WriteApp(ev.Data); err != nil {
					return
				}
			}
		}
	}
}

// serveHub runs a stream session in dual UDP+TCP mode: decoded client packets
// are written to the shared TUN, and the session registers its inner IP so the
// hub's single device reader can route replies back over this stream.
func (s *StreamServer) serveHub(sc *streamconn.Conn, l *link.Link, key *serverKey) {
	// Size the per-stream reply queue for high-BDP multi-stream downloads
	// (2048 packets ~= 2.5 MiB worst-case) so transient TCP/TLS stalls do not
	// drop hundreds of inner TCP segments and trigger TCP-over-TCP timeouts,
	// while still staying bounded so one slow client never blocks the shared TUN reader.
	const (
		hubReplyQueueCap  = 1024
		hubWriteBatchMax  = 48
		hubWriteBatchByte = 60 * 1024
		hubECNMarkStart   = 128
		hubEarlyDropStart = 256
	)
	replies := make(chan []byte, hubReplyQueueCap)
	done, writerDone := make(chan struct{}), make(chan struct{})
	s.cfg.logf("stream session %d up from %v", l.ID(), sc.RemoteAddr())
	pulse := startStreamPulse(s.beat, done, l, sc, func(silent time.Duration) {
		s.cfg.logf("stream session %d silent for %v, closing", l.ID(), silent.Round(time.Millisecond))
		_ = sc.Close()
	})
	defer func() {
		close(done)
		_ = sc.Close()
		<-writerDone
		pulse.wait()
		s.cfg.logf("stream session %d closed (%v)", l.ID(), sc.RemoteAddr())
	}()
	go func() {
		defer close(writerDone)
		batch := make([][]byte, 0, hubWriteBatchMax)
		var lastDeadline time.Time
		for {
			select {
			case <-done:
				return
			case reply := <-replies:
				batch = batch[:0]
				batchBytes := 0
				if wires, err := l.Encode(reply); err == nil {
					for _, w := range wires {
						batch = append(batch, w)
						batchBytes += 2 + len(w)
					}
				}
				// Greedily coalesce immediately-queued replies into one contiguous
				// TLS/TCP write to slash syscalls and prevent channel overflow.
			drain:
				for len(batch) < hubWriteBatchMax && batchBytes < hubWriteBatchByte {
					select {
					case <-done:
						return
					case more := <-replies:
						if wires, err := l.Encode(more); err == nil {
							for _, w := range wires {
								batch = append(batch, w)
								batchBytes += 2 + len(w)
							}
						}
					default:
						break drain
					}
				}
				if len(batch) == 0 {
					continue
				}
				now := time.Now()
				if now.Sub(lastDeadline) >= time.Second {
					if err := sc.SetWriteDeadline(now.Add(s.cfg.idle())); err != nil {
						_ = sc.Close()
						return
					}
					lastDeadline = now
				}
				if err := sc.WriteMsgs(batch); err != nil {
					s.cfg.logf("stream session %d write error: %v", l.ID(), err)
					_ = sc.Close()
					return
				}
				clear(batch)
			}
		}
	}()
	var aqmSeq uint32
	deliver := func(reply []byte) {
		// Active Queue Management (ECN CE + gentle RED) for TCP-over-TCP streams:
		// signal congestion early on isolated large data packets instead of letting
		// the queue hit 100% and tail-dropping hundreds of consecutive segments
		// (which destroys inner TCP fast recovery and causes RTO timeouts).
		// Small control packets (<=100B: SYN/ACK/FIN/RST/DNS) are never early-dropped.
		if len(reply) > 100 {
			qlen := len(replies)
			if qlen >= hubECNMarkStart {
				aqmSeq++
				if markIPv4ECN(reply) {
					// ECN-capable flow: already marked CE above when queue >= 128 (zero loss!).
				} else if qlen >= hubEarlyDropStart {
					var stride uint32 = 32
					if qlen >= 768 {
						stride = 4
					} else if qlen >= 512 {
						stride = 8
					} else if qlen >= 384 {
						stride = 16
					}
					if aqmSeq%stride == 0 {
						return
					}
				}
			}
		}
		select {
		case <-done:
		case replies <- reply:
		default: // hard cap shed if outer stream is stalled
		}
	}
	// Every inner source address this client sends from gets its own hub route
	// (see registerHub): a TUN emits IPv6 link-local traffic before any IPv4, so
	// routing only the first address seen would blackhole the client's replies.
	// This loop is the sole writer, so a plain slice needs no lock.
	var innerAddrs []netip.Addr
	defer func() {
		for _, ip := range innerAddrs {
			s.hub.unregister(ip, sc)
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
			if ev.Type == link.EventReply { // the post-quantum exchange
				for _, w := range ev.Reply {
					_ = sc.WriteMsg(w)
				}
			}
			if ev.Type != link.EventData {
				continue
			}
			if !s.keys.admit(s.cfg, key, ev.Data) {
				continue // from an inner address this client does not hold
			}
			if src, _, ok := innerIPs(ev.Data); ok &&
				!hasAddr(innerAddrs, src) && len(innerAddrs) < maxInnerAddrs {
				innerAddrs = append(innerAddrs, src)
				s.hub.register(src, sc, deliver)
			}
			_ = s.hub.writeToDevice(ev.Data)
		}
	}
}

// newStreamServerHub builds a stream server bound to an existing hub (shared
// with a UDP multi-client server in a dual UDP+TCP setup).
func newStreamServerHub(ln net.Listener, hub *tunHub, cfg Config) *StreamServer {
	return &StreamServer{ln: ln, keys: newKeyring(cfg), cfg: cfg, hub: hub}
}

// RunDualTunServer serves VPN clients over BOTH a UDP socket and a TCP stream
// listener at once, sharing one TUN device through a single demultiplexing hub —
// so a client can use UDP normally and fall back to TCP (e.g. :443/TLS) to the
// *same* server when UDP is blocked. Each client must use a distinct inner
// address. It returns when ctx is cancelled.
func RunDualTunServer(ctx context.Context, udp *net.UDPConn, tcpLn net.Listener, dev tunDevice, cfg Config) error {
	hub := newTunHub(dev)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	udpSrv := newMultiTunServerHub(udp, hub, cfg)
	strSrv := newStreamServerHub(tcpLn, hub, cfg)
	errs := make(chan namedRunError, 3)
	go func() { errs <- namedRunError{"TUN hub", hub.run(runCtx)} }()
	go func() { errs <- namedRunError{"UDP", udpSrv.Run(runCtx)} }()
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

// StreamClient carries one application (a TUN device or a local socket) over a
// stream-transport session. A dropped stream is re-dialled with bounded
// exponential backoff; each connection gets a fresh authenticated session.
type StreamClient struct {
	app     appPort
	dial    func(context.Context) (net.Conn, error)
	cfg     Config
	started atomic.Bool
	beat    time.Duration // keepalive interval override (see startStreamPulse); tests set it

	traffic // the application's bytes in and out
}

type streamClientSession struct {
	conn net.Conn
	sc   *streamconn.Conn
	link *link.Link
}

// NewStreamClient builds a stream client. dial opens the (TCP, optionally TLS)
// connection; build it with StreamDialer.
func NewStreamClient(app appPort, dial func(context.Context) (net.Conn, error), cfg Config) *StreamClient {
	return &StreamClient{app: app, dial: dial, cfg: cfg}
}

// NewStreamTunClient is the VPN-mode stream client: it carries a TUN device's IP
// packets over a stream-transport session — the fallback used where UDP does
// not get through. Pair it with StreamDialer (TLS on :443).
func NewStreamTunClient(dev *tun.Device, dial func(context.Context) (net.Conn, error), cfg Config) *StreamClient {
	var app appPort = newTunApp(dev, cfg)
	if cfg.Router != nil { // per-app routing works on the stream path too
		app = &routedApp{inner: app.(*tunApp), r: cfg.Router}
	}
	return &StreamClient{app: app, dial: dial, cfg: cfg}
}

// Start dials, completes the handshake, and runs the two relay loops. It returns
// once the session is established (or with the dial/handshake error).
func (c *StreamClient) Start(ctx context.Context) error {
	if c.app == nil {
		return errors.New("relay: stream client application endpoint is required")
	}
	if c.dial == nil {
		return errors.New("relay: stream client dialer is required")
	}
	if len(c.cfg.PSK) != crypto.PSKSize { // only a server may run on its peers' keys alone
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
	// The stream loses nothing, so the exchange is its two flights and needs no
	// timer; the handshake's deadline still bounds it.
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
	// TCP handles segmentation/retransmission itself. Keep the authenticated
	// frame format but remove UDP drop-window padding and the UDP-sized MTU,
	// allowing one stream message up to the framing protocol's safe maximum.
	l, err := link.New(sess, sizing.Window{}, sizing.MaxUDPPayload, sizing.Auto)
	if err == nil {
		l.SetLossless() // and so the post-quantum exchange sends nothing twice
	}
	return l, err
}

func (c *StreamClient) supervise(ctx context.Context, s *streamClientSession) {
	backoff := streamReconnectMin
	for {
		c.runSession(ctx, s)
		if ctx.Err() != nil {
			return
		}
		for {
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			next, err := c.connect(ctx)
			if err == nil {
				c.cfg.logf("stream reconnected")
				s = next
				backoff = streamReconnectMin
				break
			}
			c.cfg.logf("stream reconnect: %v", err)
			if backoff < streamReconnectMax {
				backoff *= 2
				if backoff > streamReconnectMax {
					backoff = streamReconnectMax
				}
			}
		}
	}
}

func (c *StreamClient) runSession(ctx context.Context, s *streamClientSession) {
	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 2)
	pulse := startStreamPulse(c.beat, sessionCtx.Done(), s.link, s.sc, func(silent time.Duration) {
		c.cfg.logf("stream silent for %v, dropping it", silent.Round(time.Millisecond))
		_ = s.conn.Close()
	})
	defer pulse.wait() // after the cancel and the close below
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
	// Do not start another session until both loops have stopped; otherwise two
	// goroutines could concurrently consume packets from the application side.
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
				continue // nothing to send yet (ErrNoPacket)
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

// --- Transport control surface (single fixed exit; no measurement/switching) ---

// Stats reports basic counters; the stream path runs without CC/FEC, so most
// fields stay zero (it is a fallback, not the measured primary path).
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

// StreamDialer builds the dial func for a stream server at addr, optionally over
// TLS (pass nil for plain TCP). Use streamconn.ClientTLSConfig to build tlsConf.
func StreamDialer(addr string, tlsConf *tls.Config) func(context.Context) (net.Conn, error) {
	return StreamDialerControl(addr, tlsConf, nil)
}

// StreamDialerControl is StreamDialer with control run on each socket before
// it connects (see Config.Control).
func StreamDialerControl(addr string, tlsConf *tls.Config, control func(network, address string, c syscall.RawConn) error) func(context.Context) (net.Conn, error) {
	// Kernel keepalives are what notices a dead idle stream when the server
	// predates the stream's own (see streamPulse): half a minute, not the two
	// and a half of the defaults.
	d := &net.Dialer{Control: control, KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 15 * time.Second, Interval: 5 * time.Second, Count: 3}}
	return func(ctx context.Context) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, streamHandshakeTimeout)
		defer cancel()
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			for _, sz := range []int{2 << 20, 1 << 20, 512 << 10} {
				if tc.SetReadBuffer(sz) == nil {
					break
				}
			}
			for _, sz := range []int{2 << 20, 1 << 20, 512 << 10} {
				if tc.SetWriteBuffer(sz) == nil {
					break
				}
			}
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
