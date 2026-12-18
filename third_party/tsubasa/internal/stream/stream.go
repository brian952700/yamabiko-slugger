// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"time"
)

// Stream is one reliable, ordered byte stream of a Conn, both ways. It
// satisfies net.Conn (only read deadlines are honoured) and has CloseWrite for
// half-close.
type Stream struct {
	c     *Conn
	id    uint64
	local bool // this end opened it

	mu   sync.Mutex
	cond *sync.Cond

	addr     string // where the opener asked to go
	accepted bool

	// Sending: bytes [sendBase, sendBase+sendQ.len()) are written and not yet
	// acknowledged in full; sendNext is the first never sent.
	sendQ       byteQueue
	sendBase    uint64
	sendNext    uint64
	writeClosed bool
	finSent     bool
	finAcked    bool
	retx        rangeSet
	retxTries   map[uint64]uint8 // how many times the data to send again at an offset has been lost
	acked       rangeSet
	peerMax     uint64
	openSent    bool
	openAcked   bool

	// Receiving: readQ holds bytes in order not yet read; segs, bytes that
	// arrived ahead of a gap.
	readQ      byteQueue
	readClosed bool
	consumed   uint64
	recvNext   uint64
	recvHigh   uint64
	recvMax    uint64
	segs       []segment // by offset
	finRecv    bool
	recvFinOff uint64

	resetSent, resetRecv, resetAcked bool
	wantReset                        bool
	resetCode                        byte
	err                              error
	readDeadline                     time.Time
	deadlineTimer                    *time.Timer

	dgIn [][]byte // datagrams arrived and unread (datagram.go)
}

func newStream(c *Conn, id uint64, addr string, local bool) *Stream {
	s := &Stream{c: c, id: id, addr: addr, local: local,
		peerMax: c.cfg.StreamWindow, recvMax: c.cfg.StreamWindow}
	s.cond = sync.NewCond(&s.mu)
	return s
}

// Addr is where the stream's opener asked to go.
func (s *Stream) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// ID is the stream's number within its connection.
func (s *Stream) ID() uint64 { return s.id }

// Write queues p, blocking while the stream already holds as much as the peer
// has yet to acknowledge as the send buffer allows.
func (s *Stream) Write(p []byte) (int, error) {
	n := 0
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(p) > 0 {
		limit := s.c.sendBufferLimit()
		for s.err == nil && !s.writeClosed && s.sendQ.len() >= limit {
			s.cond.Wait()
			limit = s.c.sendBufferLimit()
		}
		if s.err != nil {
			return n, s.err
		}
		if s.writeClosed {
			return n, net.ErrClosed
		}
		take := limit - s.sendQ.len()
		if take <= 0 {
			continue
		}
		if take > len(p) {
			take = len(p)
		}
		s.sendQ.push(p[:take])
		p = p[take:]
		n += take
		s.c.signal()
	}
	return n, nil
}

// Read reads what has arrived in order; io.EOF once the peer's FIN is reached.
func (s *Stream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if s.readQ.len() > 0 {
			n := s.readQ.read(p)
			s.consumed += uint64(n)
			if s.recvMax-s.consumed < s.c.cfg.StreamWindow/2 {
				s.c.signal() // time to let the peer send more
			}
			return n, nil
		}
		if s.finRecv && s.recvNext >= s.recvFinOff {
			return 0, io.EOF
		}
		if s.err != nil {
			return 0, s.err
		}
		if s.readClosed {
			return 0, net.ErrClosed
		}
		if !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		s.cond.Wait()
	}
}

// CloseWrite sends FIN after what has been written.
func (s *Stream) CloseWrite() error {
	s.mu.Lock()
	s.writeClosed = true
	s.cond.Broadcast()
	s.mu.Unlock()
	s.c.signal()
	return nil
}

// Close ends both directions: FIN after what has been written, and whatever
// still arrives is acknowledged and dropped.
func (s *Stream) Close() error {
	s.mu.Lock()
	s.writeClosed = true
	s.readClosed = true
	s.consumed += uint64(s.readQ.len())
	s.readQ.reset()
	s.cond.Broadcast()
	s.mu.Unlock()
	s.c.signal()
	return nil
}

// Reset aborts the stream both ways; the peer's end fails with ErrReset.
func (s *Stream) Reset(code byte) {
	s.mu.Lock()
	if !s.resetSent && !s.resetRecv {
		s.wantReset, s.resetCode = true, code
	}
	if s.err == nil {
		s.err = ErrReset
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	s.c.signal()
}

func (s *Stream) fail(err error) {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.cond.Broadcast()
	s.mu.Unlock()
}

// SetReadDeadline makes Read give up at t (zero: never).
func (s *Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readDeadline = t
	if s.deadlineTimer != nil {
		s.deadlineTimer.Stop()
		s.deadlineTimer = nil
	}
	if !t.IsZero() {
		s.deadlineTimer = time.AfterFunc(time.Until(t), func() {
			s.mu.Lock()
			s.cond.Broadcast()
			s.mu.Unlock()
		})
	}
	return nil
}

// SetDeadline sets the read deadline (writes are not bounded in time).
func (s *Stream) SetDeadline(t time.Time) error { return s.SetReadDeadline(t) }

// SetWriteDeadline is accepted and ignored.
func (s *Stream) SetWriteDeadline(time.Time) error { return nil }

type streamAddr string

func (a streamAddr) Network() string { return "tsubasa-stream" }
func (a streamAddr) String() string  { return string(a) }

func (s *Stream) LocalAddr() net.Addr  { return streamAddr("local") }
func (s *Stream) RemoteAddr() net.Addr { return streamAddr(s.Addr()) }

// The helpers below are for the connection's goroutine; the caller holds s.mu.

func (s *Stream) finQueued() bool { return s.writeClosed }

func (s *Stream) finOff() uint64 { return s.sendBase + uint64(s.sendQ.len()) }

func (s *Stream) hasSendable(connCredit bool) bool {
	if s.resetSent || s.resetRecv {
		return false
	}
	if s.local && !s.openSent {
		return true
	}
	if !s.retx.empty() {
		return true
	}
	if s.sendNext < s.finOff() && s.sendNext < s.peerMax && connCredit {
		return true
	}
	return s.writeClosed && !s.finSent && s.sendNext == s.finOff()
}

// has says whether bytes [off, off+n) are still in the send buffer (not yet
// acknowledged and released).
func (s *Stream) has(off, n uint64) bool { return off >= s.sendBase && off+n <= s.finOff() }

// appendBytes appends bytes [off, off+n) of the stream to b; has(off, n) must hold.
func (s *Stream) appendBytes(b []byte, off, n uint64) []byte {
	return s.sendQ.appendAt(b, int(off-s.sendBase), int(n))
}

// releaseAcked frees the acknowledged front of the send buffer.
func (s *Stream) releaseAcked() {
	end := s.acked.prefixEnd(s.sendBase)
	if end <= s.sendBase {
		return
	}
	if max := s.finOff(); end > max {
		end = max
	}
	s.sendQ.discard(int(end - s.sendBase))
	s.sendBase = end
	s.acked.trimBelow(end)
	s.retx.trimBelow(end)
	for off := range s.retxTries {
		if off < end {
			delete(s.retxTries, off)
		}
	}
	s.cond.Broadcast()
}

func (s *Stream) consumedTotal() uint64 { return s.consumed }

// segment is bytes that arrived ahead of a gap, kept until the gap fills.
type segment struct {
	off uint64
	b   []byte
}

// keepSegment keeps a copy of data at off, in order of offset: the longest
// copy of what starts at an offset.
func (s *Stream) keepSegment(off uint64, data []byte) {
	i := sort.Search(len(s.segs), func(i int) bool { return s.segs[i].off >= off })
	if i < len(s.segs) && s.segs[i].off == off {
		if len(s.segs[i].b) < len(data) {
			s.segs[i].b = append([]byte(nil), data...)
		}
		return
	}
	s.segs = append(s.segs, segment{})
	copy(s.segs[i+1:], s.segs[i:])
	s.segs[i] = segment{off, append([]byte(nil), data...)}
}

// deliverLocked appends bytes that continue the stream in order.
func (s *Stream) deliverLocked(b []byte) {
	if s.readClosed {
		s.consumed += uint64(len(b))
	} else {
		s.readQ.push(b)
	}
	s.recvNext += uint64(len(b))
}

// finished: nothing more will go either way.
func (s *Stream) finished() bool {
	if s.resetRecv || (s.resetSent && s.resetAcked) {
		return true
	}
	sendDone := s.writeClosed && s.finAcked && s.sendQ.len() == 0
	recvDone := s.finRecv && s.recvNext >= s.recvFinOff && (s.readClosed || s.readQ.len() == 0)
	return sendDone && recvDone
}
