// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package faketcp

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// This file is the OS plumbing for the fake-TCP wire on Linux. It drives the
// portable Endpoint engine (faketcp.go / conn.go) over a raw socket:
//
//   - One AF_INET/SOCK_RAW/IPPROTO_TCP socket with IP_HDRINCL does both send
//     (we hand it the full IPv4+TCP packet Endpoint builds) and receive (it gets
//     every inbound TCP packet; a BPF filter narrows it to our port so we don't
//     wake on the box's other TCP traffic).
//   - The local kernel, seeing unsolicited "TCP" to a port it has no socket on,
//     would emit a RST and kill the fake flow; an iptables OUTPUT rule (scoped to
//     our port, RST only, removed on Close only if this process inserted it)
//     suppresses it. Needs CAP_NET_RAW + CAP_NET_ADMIN (root).
//
// NOTE: untested on live hardware yet — build-verified only. Validate in a netns
// with tc/nft before production (RST suppression, conntrack tracking, and NIC
// checksum-offload interactions all need a real kernel).

const recvBufLen = 65535

var errClosed = errors.New("faketcp: socket closed")

type recvItem struct {
	data []byte
	peer netip.AddrPort
}

// rawSock wraps the shared raw socket + its read pump + RST-suppression rule.
type rawSock struct {
	fd      int
	port    uint16 // our local TCP port (filtered + RST-dropped)
	recvCh  chan recvItem
	closed  chan struct{}
	closeMu sync.RWMutex // send holds RLock; the read loop holds Lock to close the fd, so no Sendto races unix.Close (fd reuse)
	once    sync.Once
	rstDrop bool
	onPkt   func(src netip.AddrPort, dstIP [4]byte, raw []byte) // dispatch a parsed-eligible packet
}

func openRawSock(port uint16, onPkt func(netip.AddrPort, [4]byte, []byte)) (*rawSock, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("faketcp: socket (need CAP_NET_RAW/root): %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("faketcp: IP_HDRINCL: %w", err)
	}
	if err := attachPortFilter(fd, port); err != nil {
		unix.Close(fd)
		return nil, err
	}
	rstDrop, err := addRSTDrop(port)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	// readLoop is NOT started here: the onPkt closure dereferences the caller's
	// back-reference (Conn.s / Listener.s), which is set only after we return. The
	// caller wires that up and then calls start(), so a fast reply can't hit a nil.
	return &rawSock{fd: fd, port: port, recvCh: make(chan recvItem, 256), closed: make(chan struct{}), rstDrop: rstDrop, onPkt: onPkt}, nil
}

// start launches the read pump once the caller has set its back-reference.
func (s *rawSock) start() { go s.readLoop() }

// readLoop blocks on the raw socket, parses each packet, and dispatches the ones
// addressed to our port to onPkt (which feeds the right Endpoint). It owns the fd:
// whatever ends it -- close, or a receive error -- it ends the wire and closes the
// fd on the way out, once no send can still be using it.
func (s *rawSock) readLoop() {
	defer func() {
		s.close()
		s.closeMu.Lock()
		_ = unix.Close(s.fd)
		s.closeMu.Unlock()
	}()
	buf := make([]byte, recvBufLen)
	for {
		n, _, err := unix.Recvfrom(s.fd, buf, 0)
		select {
		case <-s.closed:
			return
		default:
		}
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return // fatal
		}
		seg, perr := parsePacket(buf[:n])
		if perr != nil || seg.dstPort != s.port {
			continue
		}
		src := netip.AddrPortFrom(netip.AddrFrom4(seg.srcIP), seg.srcPort)
		s.onPkt(src, seg.dstIP, append([]byte(nil), buf[:n]...))
	}
}

// send writes a full IPv4+TCP packet to dstIP (the IP header already carries the
// real addresses; the sockaddr just routes it). The RLock keeps the fd from being
// closed mid-Sendto (and reused by another goroutine) during a concurrent Close.
func (s *rawSock) send(pkt []byte, dstIP [4]byte) error {
	s.closeMu.RLock()
	defer s.closeMu.RUnlock()
	select {
	case <-s.closed:
		return errClosed
	default:
	}
	return unix.Sendto(s.fd, pkt, 0, &unix.SockaddrInet4{Addr: dstIP})
}

func (s *rawSock) deliver(data []byte, peer netip.AddrPort) {
	select {
	case s.recvCh <- recvItem{data: data, peer: peer}:
	case <-s.closed:
	default: // drop on overflow rather than stall the read loop (unreliable wire)
	}
}

// close ends the wire and wakes the read loop, which closes the fd. Closing the fd
// here instead would not do it: a recvfrom already blocked on an fd is not woken
// when another thread closes it, so the loop would outlive the wire -- holding the
// socket open, still receiving -- and, once a packet did wake it, go on to read
// whatever file had taken the fd number since. Shutdown wakes it.
func (s *rawSock) close() {
	s.once.Do(func() {
		close(s.closed)
		if s.rstDrop {
			_ = delRSTDrop(s.port)
		}
		_ = unix.Shutdown(s.fd, unix.SHUT_RDWR)
	})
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
	s, err := openRawSock(localPort, func(src netip.AddrPort, _ [4]byte, raw []byte) {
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

// ---- server Listener (per-peer, packet-oriented) -----------------------------

// trackedPeer is one fake-TCP peer plus when we last heard from it, so idle peers
// are reclaimed and the table is bounded against a spoofed-source flood.
type trackedPeer struct {
	ep       *Endpoint
	lastSeen time.Time
}

const (
	maxPeers     = 4096            // hard cap on tracked peers (memory-DoS backstop)
	peerTTL      = 5 * time.Minute // reclaim a peer idle this long
	peerSweepGap = 30 * time.Second
)

// Listener is a server-side fake-TCP wire: one raw socket answers fake handshakes
// from many clients and demultiplexes their datagrams by peer address.
type Listener struct {
	s         *rawSock
	mu        sync.Mutex
	peers     map[netip.AddrPort]*trackedPeer
	nextISN   uint32
	deadline  time.Time
	lastSweep time.Time
}

// Listen opens a fake-TCP listener on port.
func Listen(port uint16, baseISN uint32) (WirePacketConn, error) {
	l := &Listener{peers: make(map[netip.AddrPort]*trackedPeer), nextISN: baseISN}
	s, err := openRawSock(port, l.onPacket)
	if err != nil {
		return nil, err
	}
	l.s = s
	s.start() // safe now: l.s is set, so onPacket can dereference it
	return l, nil
}

func (l *Listener) onPacket(src netip.AddrPort, dstIP [4]byte, raw []byte) {
	now := time.Now()
	l.mu.Lock()
	tp := l.peers[src]
	if tp == nil {
		// Only a SYN starts new per-peer state, so a spray of random data segments
		// to our port cannot grow the table; SYNs themselves are capped and reclaimed.
		seg, err := parsePacket(raw)
		if err != nil || seg.flags&flagSYN == 0 {
			l.mu.Unlock()
			return
		}
		if now.Sub(l.lastSweep) > peerSweepGap {
			l.sweepLocked(now)
			l.lastSweep = now
		}
		if len(l.peers) >= maxPeers {
			l.mu.Unlock()
			return // table full: drop the new flow rather than evict a live one
		}
		l.nextISN += 0x01000000 // distinct ISN per peer
		tp = &trackedPeer{ep: NewEndpoint(dstIP, l.s.port, src.Addr().As4(), src.Port(), l.nextISN, true)}
		l.peers[src] = tp
	}
	tp.lastSeen = now
	ep := tp.ep
	l.mu.Unlock()
	send, deliver := ep.OnPacket(raw)
	dip := src.Addr().As4()
	for _, p := range send {
		_ = l.s.send(p, dip)
	}
	for _, d := range deliver {
		l.s.deliver(d, src)
	}
}

// sweepLocked drops peers idle longer than peerTTL. Caller holds l.mu.
func (l *Listener) sweepLocked(now time.Time) {
	for k, tp := range l.peers {
		if now.Sub(tp.lastSeen) > peerTTL {
			delete(l.peers, k)
		}
	}
}

func (l *Listener) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	l.mu.Lock()
	dl := l.deadline
	l.mu.Unlock()
	var timer <-chan time.Time
	if !dl.IsZero() {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		timer = t.C
	}
	select {
	case it := <-l.s.recvCh:
		return copy(b, it.data), it.peer, nil
	case <-timer:
		return 0, netip.AddrPort{}, timeoutError{}
	case <-l.s.closed:
		return 0, netip.AddrPort{}, errors.New("faketcp: closed")
	}
}

func (l *Listener) WriteTo(b []byte, peer netip.AddrPort) (int, error) {
	if len(b) > MaxPayload {
		return 0, fmt.Errorf("faketcp: datagram %d exceeds max payload %d", len(b), MaxPayload)
	}
	l.mu.Lock()
	tp := l.peers[peer]
	l.mu.Unlock()
	if tp == nil {
		return 0, errors.New("faketcp: no such peer")
	}
	pkt := tp.ep.Seal(b)
	if pkt == nil {
		return 0, errors.New("faketcp: peer not established")
	}
	if err := l.s.send(pkt, peer.Addr().As4()); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (l *Listener) SetReadDeadline(t time.Time) error {
	l.mu.Lock()
	l.deadline = t
	l.mu.Unlock()
	return nil
}

func (l *Listener) Close() error { l.s.close(); return nil }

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

// attachPortFilter narrows the raw socket to TCP segments whose dst port == port,
// so we don't wake on the host's other TCP traffic. Classic BPF over the IPv4
// packet: A = IHL*4; A = halfword at [A+2] (TCP dst port); accept iff == port.
func attachPortFilter(fd int, port uint16) error {
	const (
		ldB    = 0x30 // BPF_LD|BPF_B|BPF_ABS
		andK   = 0x54 // BPF_ALU|BPF_AND|BPF_K
		lshK   = 0x64 // BPF_ALU|BPF_LSH|BPF_K
		tax    = 0x07 // BPF_MISC|BPF_TAX
		ldhInd = 0x48 // BPF_LD|BPF_H|BPF_IND
		jeqK   = 0x15 // BPF_JMP|BPF_JEQ|BPF_K
		retK   = 0x06 // BPF_RET|BPF_K
	)
	prog := []unix.SockFilter{
		{Code: ldB, K: 0},     // A = IP[0]
		{Code: andK, K: 0x0f}, // A &= 0x0f
		{Code: lshK, K: 2},    // A <<= 2  (IHL*4)
		{Code: tax},           // X = A
		{Code: ldhInd, K: 2},  // A = [X+2] = TCP dst port
		{Code: jeqK, Jt: 0, Jf: 1, K: uint32(port)},
		{Code: retK, K: 0xFFFFFFFF}, // accept whole packet
		{Code: retK, K: 0},          // drop
	}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
		Len: uint16(len(prog)), Filter: &prog[0],
	})
}
