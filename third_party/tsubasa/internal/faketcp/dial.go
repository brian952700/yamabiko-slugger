// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux || windows

package faketcp

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

// The client side of the fake-TCP wire, and what the raw sockets of
// raw_linux.go and raw_windows.go share.

const recvBufLen = 65535

var errClosed = errors.New("faketcp: socket closed")

type recvItem struct {
	data []byte
	peer netip.AddrPort
}

// start launches the read pump once the caller has set its back-reference.
func (s *rawSock) start() { go s.readLoop() }

// take hands a received packet addressed to one of our ports to onPkt.
func (s *rawSock) take(pkt []byte) {
	seg, err := parsePacket(pkt)
	if err != nil || !s.ports.has(seg.dstPort) {
		return
	}
	src := netip.AddrPortFrom(netip.AddrFrom4(seg.srcIP), seg.srcPort)
	s.onPkt(src, seg.dstIP, append([]byte(nil), pkt...))
}

func (s *rawSock) deliver(data []byte, peer netip.AddrPort) {
	select {
	case s.recvCh <- recvItem{data: data, peer: peer}:
	case <-s.closed:
	default: // drop on overflow rather than stall the read loop (unreliable wire)
	}
}

// ---- client Conn (connected, implements the relay's wireConn shape) ----------

// Conn is a client-side fake-TCP wire: it completes a fake handshake to the server
// on Dial, then Read/Write carry tsubasa datagrams as TCP segments.
type Conn struct {
	s         *rawSock
	ep        *Endpoint
	serverIP  [4]byte
	deadline  time.Time
	dmu       sync.Mutex
	closeOnce sync.Once
}

// Dial brings up a fake-TCP connection from localIP:localPort to server. It
// retransmits the SYN until the handshake completes or timeout elapses.
func Dial(localIP netip.Addr, localPort uint16, server netip.AddrPort, isn uint32, timeout time.Duration) (WireConn, error) {
	if !localIP.Is4() || !server.Addr().Is4() {
		return nil, errors.New("faketcp: IPv4 only (v1)")
	}
	lip, sip := localIP.As4(), server.Addr().As4()
	ep := NewEndpoint(lip, localPort, sip, server.Port(), isn, false)
	c := &Conn{ep: ep, serverIP: sip}
	s, err := openRawSock(localPort, server, func(src netip.AddrPort, _ [4]byte, raw []byte) {
		if src != server { // only our server
			return
		}
		send, deliver := ep.OnPacket(raw)
		for _, p := range send {
			_ = c.s.send(p, sip)
		}
		for _, d := range deliver {
			c.s.deliver(d, server)
		}
	})
	if err != nil {
		return nil, err
	}
	c.s = s
	s.start() // safe now: c.s is set, so a fast reply can't hit a nil socket

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if syn := ep.Open(); syn != nil {
			_ = s.send(syn, sip)
		}
		if waitFor(func() bool { return ep.Established() }, 300*time.Millisecond) {
			return c, nil
		}
	}
	s.close()
	return nil, errors.New("faketcp: handshake timed out (path may block TCP too)")
}

func (c *Conn) Write(b []byte) (int, error) {
	if len(b) > MaxPayload {
		return 0, fmt.Errorf("faketcp: datagram %d exceeds max payload %d", len(b), MaxPayload)
	}
	pkt := c.ep.Seal(b)
	if pkt == nil {
		return 0, errors.New("faketcp: not established")
	}
	if err := c.s.send(pkt, c.serverIP); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *Conn) Read(b []byte) (int, error) {
	c.dmu.Lock()
	dl := c.deadline
	c.dmu.Unlock()
	var timer <-chan time.Time
	if !dl.IsZero() {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		timer = t.C
	}
	select {
	case it := <-c.s.recvCh:
		return copy(b, it.data), nil
	case <-timer:
		return 0, timeoutError{}
	case <-c.s.closed:
		return 0, errors.New("faketcp: closed")
	}
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.dmu.Lock()
	c.deadline = t
	c.dmu.Unlock()
	return nil
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		if rst := c.ep.Reset(); rst != nil {
			_ = c.s.send(rst, c.serverIP)
		}
		c.s.close()
	})
	return nil
}

// ---- helpers -----------------------------------------------------------------

type timeoutError struct{}

func (timeoutError) Error() string   { return "faketcp: i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func waitFor(cond func() bool, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}
