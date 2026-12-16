// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/tun"
)

// TunMux shares one TUN device among clients, so that a VPN can move to
// another exit without cutting what is under way. The device is read once
// (through the routers, as a TUN client would); each connection -- TCP or UDP,
// by its addresses and ports -- stays with the client that carried its first
// packet, and new ones go to the active client; whatever comes back from any
// client is written to the device. A client that is no longer active keeps
// its connections until they go quiet and is then retired (Retire); a packet
// of a connection whose client has been retired goes to the active one.
//
// A client is built on a Port (NewPacketClient, NewStreamPacketClient), which
// is its device: inactive, it reads nothing.
type TunMux struct {
	app appPort // the device, through the routers

	mu        sync.Mutex
	active    *TunPort
	flows     map[muxFlow]*muxEntry
	lastSweep time.Time

	wmu  sync.Mutex // the routers' inbound side, and the device, one writer at a time
	pool sync.Pool
}

// TunPort is one client's side of a TunMux.
type TunPort struct {
	m       *TunMux
	in      chan *[]byte
	prev    *[]byte // the packet last returned, back to the pool on the next read
	timer   *time.Timer
	retired atomic.Bool
	lastUse atomic.Int64 // unix nanoseconds: the last packet of a connection it carries
}

type muxFlow struct {
	proto    uint8
	src, dst netip.AddrPort
}

type muxEntry struct {
	port    *TunPort
	last    time.Time
	closing bool // a FIN or RST went by
}

const (
	muxQueue       = 1024
	muxBufSize     = 2048 // a TUN packet (its MTU is well under); larger ones get their own
	muxMaxFlows    = 1 << 16
	muxIdleTCP     = 10 * time.Minute
	muxIdleOther   = 2 * time.Minute
	muxClosingTCP  = 30 * time.Second
	muxSweepEvery  = 10 * time.Second
	muxReadTimeout = time.Second
)

// NewTunMux is the shared side of dev for clients configured as cfg (its
// Router and BlockIPv6 apply here, once for all of them).
func NewTunMux(dev *tun.Device, cfg Config) *TunMux {
	var app appPort = newTunApp(dev, cfg)
	if cfg.Router != nil {
		app = &routedApp{inner: app.(*tunApp), r: cfg.Router}
	}
	return newTunMux(app)
}

// NewTunMuxOn is NewTunMux over any packet source: what it reads is shared
// out, and what the ports write goes to it.
func NewTunMuxOn(app PacketIO) *TunMux { return newTunMux(app) }

func newTunMux(app appPort) *TunMux {
	m := &TunMux{app: app, flows: make(map[muxFlow]*muxEntry)}
	m.pool.New = func() any { b := make([]byte, muxBufSize); return &b }
	return m
}

// Port is a new port, inactive until Activate.
func (m *TunMux) Port() *TunPort {
	t := time.NewTimer(time.Hour)
	t.Stop()
	return &TunPort{m: m, in: make(chan *[]byte, muxQueue), timer: t}
}

// Activate sends new connections to p from now on; those under way stay
// where they are.
func (m *TunMux) Activate(p *TunPort) {
	m.mu.Lock()
	m.active = p
	m.mu.Unlock()
}

// Retire takes p out: the connections it carried go to the active port with
// their next packet.
func (m *TunMux) Retire(p *TunPort) {
	p.retired.Store(true)
}

// Run reads the device until ctx ends or the device fails.
func (m *TunMux) Run(ctx context.Context) error {
	for ctx.Err() == nil {
		pkt, err := m.app.ReadPacket()
		if err != nil {
			if errors.Is(err, errUpTimeout) {
				m.maybeSweep(time.Now())
				continue
			}
			return err
		}
		p := m.portFor(pkt, time.Now())
		if p == nil {
			continue // no client yet
		}
		var bp *[]byte
		if len(pkt) <= muxBufSize {
			bp = m.pool.Get().(*[]byte)
			*bp = append((*bp)[:0], pkt...)
		} else {
			b := append([]byte(nil), pkt...)
			bp = &b
		}
		select {
		case p.in <- bp:
		default: // the client is not keeping up: dropped, as a full queue would
			m.put(bp)
		}
	}
	return ctx.Err()
}

func (m *TunMux) put(bp *[]byte) {
	if cap(*bp) == muxBufSize {
		m.pool.Put(bp)
	}
}

// portFor is the port a packet read from the device goes to.
func (m *TunMux) portFor(pkt []byte, now time.Time) *TunPort {
	k, closing, ok := flowOf(pkt)
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.Sub(m.lastSweep) > muxSweepEvery {
		m.sweepLocked(now)
	}
	if !ok {
		if m.active != nil {
			m.active.lastUse.Store(now.UnixNano())
		}
		return m.active // ICMP and the like: no connection to keep
	}
	e := m.flows[k]
	if e == nil || e.port.retired.Load() {
		if m.active == nil {
			return nil
		}
		if e == nil {
			if len(m.flows) >= muxMaxFlows {
				return m.active // too many to remember: new ones are not kept apart
			}
			e = &muxEntry{}
			m.flows[k] = e
		}
		e.port = m.active
	}
	e.last = now
	e.closing = e.closing || closing
	e.port.lastUse.Store(now.UnixNano())
	return e.port
}

func (m *TunMux) maybeSweep(now time.Time) {
	m.mu.Lock()
	if now.Sub(m.lastSweep) > muxSweepEvery {
		m.sweepLocked(now)
	}
	m.mu.Unlock()
}

func (m *TunMux) sweepLocked(now time.Time) {
	m.lastSweep = now
	for k, e := range m.flows {
		idle := now.Sub(e.last)
		limit := muxIdleOther
		if k.proto == 6 {
			limit = muxIdleTCP
			if e.closing {
				limit = muxClosingTCP
			}
		}
		if idle > limit || e.port.retired.Load() {
			delete(m.flows, k)
		}
	}
}

// inbound notes a packet from the tunnel: the answer of a connection p
// carries keeps it from being quiet, and the connection from being
// forgotten. Packets of no such connection -- a router solicitation from
// the far end's device, sent every half minute -- do neither: counted, they
// kept a client moved from alive for good.
func (m *TunMux) inbound(p *TunPort, pkt []byte, now time.Time) {
	k, closing, ok := flowOf(pkt)
	if !ok {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.flows[muxFlow{proto: k.proto, src: k.dst, dst: k.src}]
	if e == nil || e.port != p {
		return
	}
	e.last = now
	e.closing = e.closing || closing
	p.lastUse.Store(now.UnixNano())
}

// Flows counts the connections p carries.
func (m *TunMux) Flows(p *TunPort) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, e := range m.flows {
		if e.port == p {
			n++
		}
	}
	return n
}

// ReadPacket is the next packet for this port's client: none, after a
// second, while the port has none to give.
func (p *TunPort) ReadPacket() ([]byte, error) {
	if p.prev != nil {
		p.m.put(p.prev)
		p.prev = nil
	}
	select {
	case bp := <-p.in:
		p.prev = bp
		return *bp, nil
	default:
	}
	p.timer.Reset(muxReadTimeout)
	select {
	case bp := <-p.in:
		if !p.timer.Stop() {
			<-p.timer.C
		}
		p.prev = bp
		return *bp, nil
	case <-p.timer.C:
		return nil, errUpTimeout
	}
}

// WritePacket hands a packet from the tunnel to the device.
func (p *TunPort) WritePacket(pkt []byte) error {
	p.m.inbound(p, pkt, time.Now())
	p.m.wmu.Lock()
	defer p.m.wmu.Unlock()
	return p.m.app.WritePacket(pkt)
}

// Close does not close the device, which the other ports share.
func (p *TunPort) Close() error { return nil }

// Quiet says whether nothing of p's connections has gone either way for d.
func (p *TunPort) Quiet(d time.Duration) bool {
	return time.Since(time.Unix(0, p.lastUse.Load())) >= d
}

// flowOf reads a packet's connection: the protocol and both ends, for TCP and
// UDP over IPv4 or IPv6 (no extension headers); closing says a TCP FIN or RST.
func flowOf(pkt []byte) (k muxFlow, closing, ok bool) {
	if len(pkt) < 1 {
		return k, false, false
	}
	var off int
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return k, false, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
			return k, false, false // a later fragment has no ports
		}
		k.proto = pkt[9]
		k.src = netip.AddrPortFrom(netip.AddrFrom4([4]byte(pkt[12:16])), 0)
		k.dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte(pkt[16:20])), 0)
		off = ihl
	case 6:
		if len(pkt) < 40 {
			return k, false, false
		}
		k.proto = pkt[6]
		k.src = netip.AddrPortFrom(netip.AddrFrom16([16]byte(pkt[8:24])), 0)
		k.dst = netip.AddrPortFrom(netip.AddrFrom16([16]byte(pkt[24:40])), 0)
		off = 40
	default:
		return k, false, false
	}
	if (k.proto != 6 && k.proto != 17) || len(pkt) < off+4 {
		return k, false, false
	}
	k.src = netip.AddrPortFrom(k.src.Addr(), binary.BigEndian.Uint16(pkt[off:]))
	k.dst = netip.AddrPortFrom(k.dst.Addr(), binary.BigEndian.Uint16(pkt[off+2:]))
	if k.proto == 6 && len(pkt) >= off+14 {
		closing = pkt[off+13]&0x05 != 0 // FIN or RST
	}
	return k, closing, true
}
