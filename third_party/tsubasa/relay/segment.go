// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/calib"
	"github.com/AFK-in-RL/tsubasa/internal/cc"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/internal/reorder"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// clientSegment is the upstream-facing half of a Middle node: a single tsubasa
// session toward the next hop, with this node as the initiator. It implements
// upConn so a Server session can splice into it -- decoded downstream payloads go
// out via WriteApp; payloads decoded from upstream come back via ReadApp. The
// segment keeps its own sizing / FEC / CC, re-handshakes if the link drops, and
// (for link-aware) emits its own segment status downstream while forwarding any
// further-upstream status one hop closer to the client.
type clientSegment struct {
	next        *net.UDPAddr
	cfg         Config
	sendDown    func(link.HopStatus) // push a STATUS toward the client (set by Middle)
	statusEvery time.Duration

	recv   chan []byte // payloads decoded from upstream, drained by ReadApp
	outApp chan []byte // payloads to send upstream, drained by pumpOut
	pacer  *cc.Pacer
	cal    *calib.Calibrator
	rb     *reorder.Buffer
	rbLink uint32

	ctx    context.Context
	cancel context.CancelFunc
	hsMu   sync.Mutex // serializes reconnects from read/write/auth failure paths

	mu        sync.Mutex
	tun       wireConn
	link      *link.Link
	lastHS    time.Time
	lastRX    time.Time // last datagram decoded from the next hop
	lastTX    time.Time // last payload sent toward it
	haveCalib bool
	calWin    sizing.Window
	calMaxW   int

	strays strayLog // datagrams from the next hop's address that did not authenticate
}

// newClientSegment starts a segment toward next. It returns immediately; the
// handshake runs in the background (so it never blocks the Server's read loop),
// and datagrams that arrive before it completes are shed.
func newClientSegment(ctx context.Context, next *net.UDPAddr, cfg Config, sendDown func(link.HopStatus), statusEvery time.Duration) *clientSegment {
	cctx, cancel := context.WithCancel(ctx)
	cs := &clientSegment{
		next: next, cfg: cfg, sendDown: sendDown, statusEvery: statusEvery,
		recv: make(chan []byte, 256), outApp: make(chan []byte, 256),
		pacer: cc.NewPacer(0), ctx: cctx, cancel: cancel,
	}
	if cfg.Reorder || cfg.paths() > 1 { // packets that took different paths arrive out of order
		cs.rb = reorder.New(0, cfg.reorderDepth(), cfg.reorderHold())
		cs.rb.AcceptLate(lateWindow)
	}
	if cfg.Calibrate {
		cset := cfg.Calib
		if cset.MaxWire <= 0 {
			cset.MaxWire = cfg.MaxWire
		}
		if cset.Logger == nil {
			cset.Logger = cfg.Logger
		}
		cs.cal = calib.New(cset, cs.sendProbeReq, cs.applyCalibration)
	}
	go cs.connectLoop()
	go cs.pumpWire()
	go cs.pumpOut()
	if cfg.Measure || cfg.CC || cfg.paths() > 1 {
		go cs.ackLoop()
	}
	if cfg.FEC.Enabled {
		go cs.fecLoops()
	}
	if sendDown != nil && statusEvery > 0 {
		go cs.statusLoop()
	}
	go cs.watchLoop()
	if cs.cal != nil {
		go cs.cal.Run(cctx)
	}
	return cs
}

// WriteApp queues one decoded downstream payload to send upstream. It never
// blocks (so it cannot stall the Server's read loop); if the send queue is full
// the payload is shed, exactly as an over-rate datagram would be.
func (cs *clientSegment) WriteApp(app []byte) error {
	b := append([]byte(nil), app...)
	select {
	case cs.outApp <- b:
	default: // shed
	}
	return nil
}

// ReadApp blocks for the next payload decoded from upstream, returning
// errUpTimeout each idle second so the caller can re-check its context.
func (cs *clientSegment) ReadApp() ([]byte, error) {
	select {
	case <-cs.ctx.Done():
		return nil, cs.ctx.Err()
	case app := <-cs.recv:
		return app, nil
	case <-time.After(time.Second):
		return nil, errUpTimeout
	}
}

// Close stops the segment's goroutines and closes its socket.
func (cs *clientSegment) Close() error {
	cs.cancel()
	cs.mu.Lock()
	tun := cs.tun
	cs.mu.Unlock()
	if tun != nil {
		return tun.Close()
	}
	return nil
}

// SegmentStatus snapshots the segment's own upstream-link quality (Hop 0).
func (cs *clientSegment) SegmentStatus() (link.HopStatus, bool) {
	cs.mu.Lock()
	l := cs.link
	cs.mu.Unlock()
	if l == nil || l.MinRTT() == 0 {
		return link.HopStatus{}, false
	}
	return l.SegmentStatus(), true
}

// connect performs one handshake toward the next hop and swaps in the new link,
// restoring any shaping discovered on a previous link.
func (cs *clientSegment) connect() error {
	cs.hsMu.Lock()
	defer cs.hsMu.Unlock()
	// Pass nil: a middle's upstream segment does not autotune its obfs mode, so
	// a fresh obfuscator derived from cfg per (re)handshake is fine.
	tun, l, err := dialHandshake(cs.next, cs.cfg, nil)
	if err != nil {
		return err
	}
	now := time.Now()
	cs.mu.Lock()
	old := cs.tun
	cs.tun, cs.link, cs.lastHS, cs.lastRX = tun, l, now, now
	haveCalib, calWin, calMaxW := cs.haveCalib, cs.calWin, cs.calMaxW
	cs.mu.Unlock()
	if old != nil {
		old.Close()
	}
	if haveCalib {
		if err := l.SetWindow(calWin, calMaxW); err != nil {
			cs.cfg.logf("segment replay shape: %v", err)
		}
		if _, err := tun.Write(l.EncodeShapeCfg(calWin, calMaxW)); err != nil {
			cs.cfg.logf("segment replay shapecfg: %v", err)
		}
	}
	cs.cfg.logf("segment up, session %d -> %v", l.ID(), cs.next)
	return nil
}

func (cs *clientSegment) connectLoop() {
	backoff := 200 * time.Millisecond
	for {
		if cs.ctx.Err() != nil {
			return
		}
		if err := cs.connect(); err == nil {
			return
		} else {
			cs.cfg.logf("segment handshake: %v (retrying)", err)
		}
		select {
		case <-cs.ctx.Done():
			return
		case <-time.After(backoff):
			if backoff < 3*time.Second {
				backoff *= 2
			}
		}
	}
}

func (cs *clientSegment) maybeRehandshake() {
	cs.mu.Lock()
	stale := time.Since(cs.lastHS) > 2*time.Second
	cs.mu.Unlock()
	if !stale {
		return
	}
	if err := cs.connect(); err != nil {
		cs.cfg.logf("segment re-handshake: %v", err)
	}
}

// watchLoop re-handshakes when the next hop has gone silent while payloads are
// still going to it, as the client's failover does for its own hop. A hop that
// restarted, or dropped the session for any reason, answers it with silence, and
// nothing else would notice: the client below keeps hearing this node's ACKs and
// FECCFGs, so it never fails over, and this segment only re-handshakes on socket
// and authentication errors. The chain stayed dead for as long as the client kept
// it alive.
func (cs *clientSegment) watchLoop() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-cs.ctx.Done():
			return
		case <-t.C:
			cs.mu.Lock()
			l, rx, tx := cs.link, cs.lastRX, cs.lastTX
			cs.mu.Unlock()
			fo := cs.cfg.failover()
			if l != nil && time.Since(rx) > fo && !tx.IsZero() && time.Since(tx) < fo {
				cs.cfg.logf("segment: %v silent %v while sending, re-handshaking", cs.next, fo.Round(time.Millisecond))
				cs.maybeRehandshake()
			}
		}
	}
}

// pumpOut encodes queued payloads and sends them (paced) toward the next hop.
func (cs *clientSegment) pumpOut() {
	for {
		select {
		case <-cs.ctx.Done():
			return
		case app := <-cs.outApp:
			cs.mu.Lock()
			l, tun := cs.link, cs.tun
			if l != nil {
				cs.lastTX = time.Now()
			}
			cs.mu.Unlock()
			if l == nil || tun == nil {
				continue // shed: not connected yet
			}
			wires, err := l.Encode(app)
			if err != nil {
				cs.cfg.logf("segment encode: %v", err)
				continue
			}
			for _, w := range wires {
				if cs.cfg.CC && cs.pacer.Pace(l.PacingRate(), len(w), maxPaceWait) {
					continue // shed: over the paced rate
				}
				if _, err := tun.Write(w); err != nil {
					cs.cfg.logf("segment write: %v", err)
					cs.maybeRehandshake()
					break
				}
			}
		}
	}
}

// pumpWire decodes datagrams from the next hop: data payloads go to ReadApp,
// control frames are handled, and STATUS frames are forwarded downstream one hop
// closer to the client.
func (cs *clientSegment) pumpWire() {
	buf := make([]byte, maxDatagram)
	deliver := func(pkts [][]byte) {
		for _, p := range pkts {
			select {
			case cs.recv <- p:
			default: // shed: downstream is not draining fast enough
			}
		}
	}
	for {
		if cs.ctx.Err() != nil {
			return
		}
		cs.mu.Lock()
		tun, l := cs.tun, cs.link
		cs.mu.Unlock()
		if tun == nil || l == nil {
			select {
			case <-cs.ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		if cs.rb != nil && l.ID() != cs.rbLink {
			cs.rb.Reset()
			cs.rbLink = l.ID()
		}
		readWait := time.Second
		if cs.rb != nil && cs.rb.Pending() > 0 {
			readWait = cs.cfg.reorderHold()
		}
		_ = tun.SetReadDeadline(time.Now().Add(readWait))
		n, err := tun.Read(buf)
		now := time.Now()
		if err != nil {
			if isTimeout(err) {
				if cs.rb != nil {
					deliver(cs.rb.Flush(now))
				}
				continue
			}
			if cs.ctx.Err() != nil {
				return
			}
			cs.cfg.logf("segment read: %v", err)
			cs.maybeRehandshake()
			select {
			case <-cs.ctx.Done():
				return
			case <-time.After(200 * time.Millisecond):
			}
			continue
		}
		evs, err := l.Decode(buf[:n])
		if err != nil {
			if errors.Is(err, crypto.ErrAuth) || errors.Is(err, crypto.ErrWrongSession) {
				cs.strays.note(cs.cfg, "segment", now) // the silence watch decides, not this
			}
			continue
		}
		cs.mu.Lock()
		cs.lastRX = now
		cs.mu.Unlock()
		for _, ev := range evs {
			switch ev.Type {
			case link.EventData:
				if cs.rb != nil && ev.Ordered {
					deliver(cs.rb.Push(ev.Seq, ev.Data, now))
					deliver(cs.rb.Flush(now))
				} else {
					deliver([][]byte{ev.Data})
				}
			case link.EventProbe:
				if cs.cal != nil {
					cs.cal.OnProbe(ev.Gen, ev.ProbeSize)
				}
			case link.EventProbeReq:
				cs.respondProbeReq(tun, l, ev.Gen, ev.Specs)
			case link.EventShapeCfg:
				if err := l.SetWindow(ev.Win, ev.MaxWire); err != nil {
					cs.cfg.logf("segment shapecfg rejected: %v", err)
				}
			case link.EventFecCfg:
				l.SetRedundancy(ev.Redundancy)
				l.SetEgressLoss(ev.LossPPM)
			case link.EventNack:
				for _, w := range l.AnswerNack(ev.Nacks) {
					if _, err := tun.Write(w); err != nil {
						break
					}
				}
			case link.EventStatus:
				if cs.sendDown != nil {
					hs := ev.Status
					hs.Hop++ // one segment further from the node below us
					cs.sendDown(hs)
				}
			}
		}
	}
}

func (cs *clientSegment) respondProbeReq(tun wireConn, l *link.Link, gen uint32, specs []frame.ProbeSpec) {
	if tun == nil {
		return
	}
	for _, sp := range specs {
		for i := 0; i < int(sp.Count); i++ {
			wire, err := l.EncodeProbe(gen, int(sp.Size))
			if err != nil {
				continue
			}
			if _, err := tun.Write(wire); err != nil {
				return
			}
		}
	}
}

func (cs *clientSegment) ackLoop() {
	t := time.NewTicker(pathTick)
	defer t.Stop()
	every := cs.cfg.ackTicks()
	for n := 0; ; n++ {
		select {
		case <-cs.ctx.Done():
			return
		case <-t.C:
			cs.mu.Lock()
			l, tun := cs.link, cs.tun
			cs.mu.Unlock()
			if l == nil || tun == nil {
				continue
			}
			for _, w := range l.PathProbes() {
				_, _ = tun.Write(w)
			}
			if n%every == 0 && l.Received() {
				for _, w := range l.EncodeAcks() {
					_, _ = tun.Write(w)
				}
			}
		}
	}
}

func (cs *clientSegment) fecLoops() {
	flush := time.NewTicker(cs.cfg.FEC.flushInterval())
	adapt := time.NewTicker(cs.cfg.FEC.adaptInterval())
	var fecLog fecAdaptLog
	var announced *link.Link // the link whose peer has heard that we answer NACKs
	defer flush.Stop()
	defer adapt.Stop()
	for {
		select {
		case <-cs.ctx.Done():
			return
		case <-flush.C:
			cs.mu.Lock()
			l, tun := cs.link, cs.tun
			cs.mu.Unlock()
			if l == nil || tun == nil {
				continue
			}
			for _, w := range l.Flush() {
				if _, err := tun.Write(w); err != nil {
					break
				}
			}
			if cs.cfg.FEC.HARQ && l != announced { // tell each new session's peer at once
				announced = l
				_, _ = tun.Write(l.EncodeFecCfg(cs.cfg.FEC.minR(), 0))
			}
			for _, w := range l.NackScan() {
				if _, err := tun.Write(w); err != nil {
					break
				}
			}
		case <-adapt.C:
			cs.mu.Lock()
			l, tun := cs.link, cs.tun
			cs.mu.Unlock()
			if l == nil || tun == nil {
				continue
			}
			loss, symbols := l.InboundLossSample()
			k := cs.cfg.FEC.generationFor(int(l.PeerGenerationSize() + 0.5))
			var r int
			if symbols < 8 {
				r = cs.cfg.FEC.minR()
			} else if symbols < 32 {
				r = min(cs.cfg.FEC.redundancyFor(loss, 0, k, cs.cfg.FEC.minR()), min(2, cs.cfg.FEC.maxR()))
			} else {
				r = cs.cfg.FEC.redundancyFor(loss, symbols, k, cs.cfg.FEC.minR())
			}
			_, _ = tun.Write(l.EncodeFecCfg(r, int(loss*1e6)))
			fecLog.report(cs.cfg, l, "segment", loss, symbols, k, r)
		}
	}
}

// statusLoop periodically emits this segment's own status (Hop 0) downstream.
func (cs *clientSegment) statusLoop() {
	t := time.NewTicker(cs.statusEvery)
	defer t.Stop()
	for {
		select {
		case <-cs.ctx.Done():
			return
		case <-t.C:
			if hs, ok := cs.SegmentStatus(); ok {
				hs.Hop = 0
				cs.sendDown(hs)
			}
		}
	}
}

// sendProbeReq / applyCalibration drive self-calibration toward the next hop.
func (cs *clientSegment) sendProbeReq(gen uint32, specs []frame.ProbeSpec) error {
	cs.mu.Lock()
	l, tun := cs.link, cs.tun
	cs.mu.Unlock()
	if l == nil || tun == nil {
		return errors.New("relay: segment not ready")
	}
	wire, err := l.EncodeProbeReq(gen, specs)
	if err != nil {
		return err
	}
	_, err = tun.Write(wire)
	return err
}

func (cs *clientSegment) applyCalibration(win sizing.Window, maxWire int) {
	cs.mu.Lock()
	cs.haveCalib, cs.calWin, cs.calMaxW = true, win, maxWire
	l, tun := cs.link, cs.tun
	cs.mu.Unlock()
	if l == nil {
		return
	}
	if err := l.SetWindow(win, maxWire); err != nil {
		cs.cfg.logf("segment self-shape rejected: %v", err)
	}
	if tun != nil {
		if _, err := tun.Write(l.EncodeShapeCfg(win, maxWire)); err != nil {
			cs.cfg.logf("segment send shapecfg: %v", err)
		}
	}
	cs.cfg.logf("segment calibrated: shaping wire [%d,%d] mtu %d toward %v",
		win.Lo, win.Hi, maxWire, cs.next)
}
