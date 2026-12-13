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
)

type wireSlot struct {
	w       wireConn
	retired atomic.Bool
}

// portHopConfig configures zero-drop background UDP port rotation across
// multiWire's paths. Each hop opens a new UDP socket to a fresh random port in
// [lo, hi], swaps it atomically into place, and drains the old socket for 2s
// before closing so no in-flight replies are dropped.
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
// session (link.OpenPaths), on a socket and so a source port of its own. A
// datagram is written to the wire its sealed header names; reads come from all
// of them.
//
// It sits above the obfuscation: what it is given to write is a sealed packet,
// whose header says the path, and each wire under it obfuscates for itself.
type multiWire struct {
	slots []*atomic.Pointer[wireSlot] // by path; [0] is the wire the handshake was made on

	in     chan []byte   // datagrams read, each in a buffer from multiReadPool
	failed chan error    // the first wire's read error: without it there is no session
	closed chan struct{} // closed by Close
	once   sync.Once

	mu       sync.Mutex
	deadline time.Time
	draining map[*wireSlot]struct{}
}

// Use 4 KiB pool buffers instead of 64 KiB maxDatagram: real UDP wire datagrams are
// <= 1500 B, so 256 queued entries use ~1 MiB instead of 16.8 MiB (vital for iOS 50 MiB Jetsam!).
const multiWireBufSize = 4096

var multiReadPool = sync.Pool{New: func() any { b := make([]byte, multiWireBufSize); return &b }}

// newMultiWire takes over the wires. first has made the handshake; the others
// have carried nothing yet. hop may be nil when port hopping is disabled.
func newMultiWire(first wireConn, more []wireConn, hop *portHopConfig) *multiWire {
	all := append([]wireConn{first}, more...)
	m := &multiWire{
		slots:    make([]*atomic.Pointer[wireSlot], len(all)),
		in:       make(chan []byte, 256),
		failed:   make(chan error, 1),
		closed:   make(chan struct{}),
		draining: make(map[*wireSlot]struct{}),
	}
	for i, w := range all {
		slot := &wireSlot{w: w}
		ptr := &atomic.Pointer[wireSlot]{}
		ptr.Store(slot)
		m.slots[i] = ptr
		go m.read(i, slot)
	}
	if hop != nil && hop.lo > 0 && hop.hi >= hop.lo && hop.interval > 0 && hop.dialPath != nil {
		go m.hopLoop(*hop)
	}
	return m
}

func (m *multiWire) hopLoop(hop portHopConfig) {
	nextPath := 0
	for {
		// +/- 25% random jitter around hop.interval so hops aren't periodic.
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

		idx := nextPath % len(m.slots)
		nextPath++
		dst := hopUDPAddr(hop.base, hop.lo, hop.hi)
		nw, err := hop.dialPath(dst)
		if err != nil {
			continue
		}
		newSlot := &wireSlot{w: nw}
		oldSlot := m.slots[idx].Swap(newSlot)
		go m.read(idx, newSlot)

		if oldSlot != nil {
			oldSlot.retired.Store(true)
			m.mu.Lock()
			m.draining[oldSlot] = struct{}{}
			m.mu.Unlock()
			go func(s *wireSlot) {
				dt := time.NewTimer(2 * time.Second)
				defer dt.Stop()
				select {
				case <-m.closed:
				case <-dt.C:
				}
				_ = s.w.Close()
				m.mu.Lock()
				delete(m.draining, s)
				m.mu.Unlock()
			}(oldSlot)
		}
		if hop.logf != nil {
			hop.logf("port-hop: path %d -> %s", idx, dst)
		}
	}
}

func (m *multiWire) read(path int, slot *wireSlot) {
	for {
		bp := multiReadPool.Get().(*[]byte)
		n, err := slot.w.Read(*bp)
		if err != nil {
			multiReadPool.Put(bp)
			if slot.retired.Load() {
				return
			}
			select {
			case <-m.closed:
				return
			default:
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
// that is not one -- a handshake -- goes on the first.
func (m *multiWire) Write(p []byte) (int, error) {
	path := 0
	if len(p) >= 12 && p[0]|p[1]|p[2]|p[3] != 0 {
		if q := int(p[4] & 0x7f); q < len(m.slots) {
			path = q
		}
	}
	return m.slots[path].Load().w.Write(p)
}

func (m *multiWire) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.deadline = t
	m.mu.Unlock()
	return nil
}

func (m *multiWire) Close() error {
	var err error
	m.once.Do(func() {
		close(m.closed)
		for _, ptr := range m.slots {
			if slot := ptr.Load(); slot != nil {
				slot.retired.Store(true)
				if cerr := slot.w.Close(); cerr != nil && err == nil {
					err = cerr
				}
			}
		}
		m.mu.Lock()
		for slot := range m.draining {
			_ = slot.w.Close()
		}
		m.mu.Unlock()
	})
	return err
}
