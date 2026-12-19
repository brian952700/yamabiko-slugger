// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

// portHopConfig configures zero-drop background UDP port rotation across
// multiWire's paths. Each hop opens a new UDP socket to a fresh random port in
// [lo, hi], swaps it atomically into place, and drains the old socket for
// retiredFor before closing so no in-flight replies are dropped.
type portHopConfig struct {
	base     *net.UDPAddr
	lo, hi   int
	interval time.Duration
	dialPath func(addr *net.UDPAddr) (wireConn, error)
	logf     func(format string, args ...any)
}

func randomPortIn(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	var b [2]byte
	_, _ = rand.Read(b[:])
	return lo + int(binary.BigEndian.Uint16(b[:]))%(hi-lo+1)
}

func hopUDPAddr(base *net.UDPAddr, lo, hi int) *net.UDPAddr {
	if base == nil || lo <= 0 || hi < lo {
		return base
	}
	cp := *base
	cp.Port = randomPortIn(lo, hi)
	return &cp
}

// multiWire is several wires to one server used as one: each is a path of the
// session (link.OpenPaths), on a socket and so a flow of its own. A datagram
// is written to the wire its sealed header names; reads come from all of them.
//
// It sits above the obfuscation: what it is given to write is a sealed packet,
// whose header says the path, and each wire under it obfuscates for itself.
//
// Paths come and go while the session runs (set): a client that looks for
// better flows opens one more, and exchanges the flow of one that carries
// nothing for another. With one wire it is that wire: a read is the wire's
// own, with nothing between. It fans out, a reader for each wire feeding one
// queue, when a second is set.
type multiWire struct {
	paths [crypto.MaxPaths]atomic.Pointer[pathWire] // by path; [0] is the wire the handshake was made on

	fanned atomic.Bool // more than one wire: reads come from in
	direct sync.Mutex  // held across a read of the one wire, while there is one

	in     chan []byte   // datagrams read, each in a buffer from multiReadPool
	failed chan error    // the first wire's read error: without it there is no session
	closed chan struct{} // closed by Close
	once   sync.Once

	mu       sync.Mutex
	deadline time.Time
	all      []*pathWire // every wire not yet closed, those exchanged away and still read among them
}

// pathWire is one wire of a multiWire.
type pathWire struct {
	w    wireConn
	gone atomic.Bool // closed on purpose: its reader ends without a word
}

var multiReadPool = sync.Pool{New: func() any { b := make([]byte, maxDatagram); return &b }}

// retiredFor is how long a wire exchanged for another is still read: what the
// server sent to the old flow before it heard the new one is on its way.
const retiredFor = 2 * time.Second

// newMultiWire takes over the wires. first has made the handshake; the others
// have carried nothing yet.
func newMultiWire(first wireConn, more []wireConn) *multiWire {
	m := &multiWire{
		in:     make(chan []byte, 256),
		failed: make(chan error, 1),
		closed: make(chan struct{}),
	}
	pw := &pathWire{w: first}
	m.paths[0].Store(pw)
	m.all = append(m.all, pw)
	for i, w := range more {
		m.set(uint8(i+1), w)
	}
	return m
}

func (m *multiWire) startPortHop(hop portHopConfig, nPaths int) {
	if hop.lo <= 0 || hop.hi < hop.lo || hop.interval <= 0 || hop.dialPath == nil || nPaths <= 0 {
		return
	}
	go m.hopLoop(hop, min(nPaths, len(m.paths)))
}

func (m *multiWire) hopLoop(hop portHopConfig, nPaths int) {
	nextPath := 0
	for {
		var rb [1]byte
		_, _ = rand.Read(rb[:])
		frac := 0.75 + 0.50*float64(rb[0])/255.0
		wait := time.Duration(float64(hop.interval) * frac)
		if wait < 5*time.Second {
			wait = 5 * time.Second
		}
		t := time.NewTimer(wait)
		select {
		case <-m.closed:
			t.Stop()
			return
		case <-t.C:
		}
		idx := nextPath % nPaths
		nextPath++
		dst := hopUDPAddr(hop.base, hop.lo, hop.hi)
		nw, err := hop.dialPath(dst)
		if err != nil {
			continue
		}
		if m.set(uint8(idx), nw) && hop.logf != nil {
			hop.logf("port-hop: path %d -> %s", idx, dst)
		}
	}
}

// set makes w the wire of a path: of one more path, or in place of the wire
// the path had, which is read for retiredFor more and then closed. It reports
// false, and closes w, when the multiWire is closed.
func (m *multiWire) set(path uint8, w wireConn) bool {
	pw := &pathWire{w: w}
	m.mu.Lock()
	select {
	case <-m.closed:
		m.mu.Unlock()
		_ = w.Close()
		return false
	default:
	}
	m.all = append(m.all, pw)
	m.mu.Unlock()
	old := m.paths[path].Swap(pw)
	m.fan()
	go m.read(path, pw)
	if old != nil {
		time.AfterFunc(retiredFor, func() { m.drop(old) })
	}
	return true
}

// drop closes one wire and forgets it.
func (m *multiWire) drop(pw *pathWire) {
	pw.gone.Store(true)
	_ = pw.w.Close()
	m.mu.Lock()
	for i, x := range m.all {
		if x == pw {
			m.all = append(m.all[:i], m.all[i+1:]...)
			break
		}
	}
	m.mu.Unlock()
}

// fan turns reads over from the one wire to the queue, once. A read of the
// wire that is under way is ended (its caller sees a deadline pass, and reads
// again), so that the wire has one reader at a time.
func (m *multiWire) fan() {
	if m.fanned.Swap(true) {
		return
	}
	first := m.paths[0].Load()
	_ = first.w.SetReadDeadline(time.Now())
	m.direct.Lock()
	_ = first.w.SetReadDeadline(time.Time{})
	m.direct.Unlock()
	go m.read(0, first)
}

func (m *multiWire) read(path uint8, pw *pathWire) {
	for {
		bp := multiReadPool.Get().(*[]byte)
		n, err := pw.w.Read(*bp)
		if err != nil {
			multiReadPool.Put(bp)
			select {
			case <-m.closed:
				return
			default:
			}
			if pw.gone.Load() {
				return
			}
			if isTimeout(err) {
				// A deadline left on the wire from when it was read as itself:
				// the queue has its own.
				_ = pw.w.SetReadDeadline(time.Time{})
				continue
			}
			if path == 0 {
				// The session's first path is where it was made, and where a client
				// learns that its server has gone: its error is the wire's.
				select {
				case m.failed <- err:
				default:
				}
				return
			}
			// Another path's socket refusing is that path failing, which the link
			// sees for itself as reports stop. Not a busy loop on a dead socket.
			select {
			case <-m.closed:
				return
			case <-time.After(200 * time.Millisecond):
			}
			continue
		}
		select {
		case m.in <- (*bp)[:n]:
		case <-m.closed:
			multiReadPool.Put(bp)
			return
		}
	}
}

func (m *multiWire) Read(p []byte) (int, error) {
	if !m.fanned.Load() {
		m.direct.Lock()
		if !m.fanned.Load() {
			defer m.direct.Unlock()
			return m.paths[0].Load().w.Read(p)
		}
		m.direct.Unlock()
	}
	m.mu.Lock()
	deadline := m.deadline
	m.mu.Unlock()
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			// Still take a datagram that is already waiting, as a socket would.
			select {
			case b := <-m.in:
				return m.take(p, b), nil
			default:
				return 0, os.ErrDeadlineExceeded
			}
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case b := <-m.in:
		return m.take(p, b), nil
	case err := <-m.failed:
		return 0, err
	case <-timeout:
		return 0, os.ErrDeadlineExceeded
	case <-m.closed:
		return 0, net.ErrClosed
	}
}

func (m *multiWire) take(p, b []byte) int {
	n := copy(p, b)
	b = b[:cap(b)]
	multiReadPool.Put(&b)
	return n
}

// Write sends a sealed packet on the wire of the path in its header. Anything
// that is not one -- a handshake -- goes on the first, as does a packet for a
// path that has no wire.
func (m *multiWire) Write(p []byte) (int, error) {
	pw := m.paths[0].Load()
	if len(p) >= 12 && p[0]|p[1]|p[2]|p[3] != 0 {
		if q := int(p[4] & 0x7f); q < len(m.paths) {
			if x := m.paths[q].Load(); x != nil {
				pw = x
			}
		}
	}
	return pw.w.Write(p)
}

func (m *multiWire) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.deadline = t
	m.mu.Unlock()
	if !m.fanned.Load() {
		// One wire, read as itself: the deadline is its own. (If it has just
		// fanned out, fan clears what this sets a moment later or has done.)
		return m.paths[0].Load().w.SetReadDeadline(t)
	}
	return nil
}

func (m *multiWire) Close() error {
	var err error
	m.once.Do(func() {
		m.mu.Lock()
		close(m.closed)
		all := m.all
		m.all = nil
		m.mu.Unlock()
		for _, pw := range all {
			pw.gone.Store(true)
			if cerr := pw.w.Close(); cerr != nil && err == nil {
				err = cerr
			}
		}
	})
	return err
}
