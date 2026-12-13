// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package nat is a minimal userspace NAT44 for IPv4 TCP/UDP, used by the
// "direct" app bucket of per-app routing: packets an app would otherwise send
// through the tunnel are instead source-NATed onto the physical NIC's address
// and sent out normally, with replies translated back to the app.
//
// It does the error-prone part — connection tracking, header rewriting, and
// checksum fix-ups — in pure, table-driven, unit-testable code. The OS plumbing
// that actually puts bytes on the wire (a raw/bound socket) lives behind the
// Transport interface in the platform layer; this package never touches a
// socket, so it is testable with synthetic packets on any OS.
package nat

import (
	"net/netip"
	"sync"
	"time"
)

// portBase/portTop bound the pool of source ports we hand out for translated
// flows (the ephemeral range, kept away from well-known ports).
const (
	portBase = 20000
	portTop  = 60000
)

type fwdKey struct {
	proto    uint8
	src, dst netip.AddrPort
}

type revKey struct {
	proto uint8
	port  uint16
}

type entry struct {
	proto    uint8
	origSrc  netip.AddrPort // the app's original source endpoint
	dst      netip.AddrPort // the remote peer
	natPort  uint16         // source port we rewrote to
	lastSeen time.Time
}

// Table is a NAT44 connection-tracking table. It SNATs outbound packets to a
// single local (physical) address and reverses replies. Safe for concurrent
// use.
type Table struct {
	mu       sync.Mutex
	localIP  netip.Addr
	fwd      map[fwdKey]*entry
	rev      map[revKey]*entry
	nextPort uint16
	now      func() time.Time // injectable clock for tests
}

// New returns a NAT table that source-NATs to localIP (the physical NIC's
// IPv4 address).
func New(localIP netip.Addr) *Table {
	return &Table{
		localIP:  localIP,
		fwd:      make(map[fwdKey]*entry),
		rev:      make(map[revKey]*entry),
		nextPort: portBase,
		now:      time.Now,
	}
}

// Outbound rewrites an app→internet packet in place: its source becomes the
// table's local address and an allocated port, with IP and L4 checksums fixed.
// It returns false (leaving the packet untouched) for anything that is not an
// IPv4 TCP/UDP packet, or if the local address is unset.
func (t *Table) Outbound(pkt []byte) bool {
	ihl, proto, ok := ipv4Header(pkt)
	if !ok || !t.localIP.Is4() {
		return false
	}
	src := netip.AddrPortFrom(addr4(pkt[12:16]), be16(pkt[ihl:]))
	dst := netip.AddrPortFrom(addr4(pkt[16:20]), be16(pkt[ihl+2:]))

	natPort := t.allocate(proto, src, dst)
	if natPort == 0 {
		return false // pool exhausted
	}

	la := t.localIP.As4()
	copy(pkt[12:16], la[:])
	putBE16(pkt[ihl:], natPort)
	fixIPv4Checksum(pkt, ihl)
	fixL4Checksum(pkt, ihl, proto)
	return true
}

// Inbound rewrites an internet→local reply in place: its destination (the local
// address and a previously-allocated port) is restored to the app's original
// source, checksums fixed. It returns false if there is no matching tracked
// flow (so the caller can drop the packet).
func (t *Table) Inbound(pkt []byte) bool {
	ihl, proto, ok := ipv4Header(pkt)
	if !ok || !t.localIP.Is4() || addr4(pkt[16:20]) != t.localIP {
		return false
	}
	natPort := be16(pkt[ihl+2:])

	src := netip.AddrPortFrom(addr4(pkt[12:16]), be16(pkt[ihl:]))
	t.mu.Lock()
	e, ok := t.rev[revKey{proto, natPort}]
	if !ok {
		t.mu.Unlock()
		return false
	}
	// Only accept a reply from the peer this flow was opened to: the packet source
	// must match the tracked dst. Otherwise an off-path host that guesses natPort
	// could inject a packet the app accepts as the real peer's reply.
	if src != e.dst {
		t.mu.Unlock()
		return false
	}
	e.lastSeen = t.now()
	origSrc := e.origSrc
	t.mu.Unlock()

	oa := origSrc.Addr().As4()
	copy(pkt[16:20], oa[:])
	putBE16(pkt[ihl+2:], origSrc.Port())
	fixIPv4Checksum(pkt, ihl)
	fixL4Checksum(pkt, ihl, proto)
	return true
}

// allocate returns the translated source port for a flow, creating a tracking
// entry on first sight. Returns 0 if the port pool is exhausted.
func (t *Table) allocate(proto uint8, src, dst netip.AddrPort) uint16 {
	t.mu.Lock()
	defer t.mu.Unlock()

	fk := fwdKey{proto, src, dst}
	if e, ok := t.fwd[fk]; ok {
		e.lastSeen = t.now()
		return e.natPort
	}

	port, ok := t.freePort(proto)
	if !ok {
		return 0
	}
	e := &entry{proto: proto, origSrc: src, dst: dst, natPort: port, lastSeen: t.now()}
	t.fwd[fk] = e
	t.rev[revKey{proto, port}] = e
	return port
}

// freePort scans the pool for a port not in use for proto. Caller holds mu.
func (t *Table) freePort(proto uint8) (uint16, bool) {
	for i := 0; i < portTop-portBase; i++ {
		p := t.nextPort
		t.nextPort++
		if t.nextPort >= portTop {
			t.nextPort = portBase
		}
		if _, used := t.rev[revKey{proto, p}]; !used {
			return p, true
		}
	}
	return 0, false
}

// Cleanup drops flows idle for longer than maxIdle and returns how many were
// removed. The router should call it periodically.
func (t *Table) Cleanup(maxIdle time.Duration) int {
	cutoff := t.now().Add(-maxIdle)
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for k, e := range t.fwd {
		if e.lastSeen.Before(cutoff) {
			delete(t.fwd, k)
			delete(t.rev, revKey{e.proto, e.natPort})
			n++
		}
	}
	return n
}

// Len reports the number of tracked flows.
func (t *Table) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.fwd)
}

// ipv4Header validates an IPv4 TCP/UDP packet and returns its header length and
// protocol. Fragmented packets are rejected because rewriting transport ports
// safely requires IP reassembly, which this deliberately small NAT does not do.
func ipv4Header(pkt []byte) (ihl int, proto uint8, ok bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return 0, 0, false
	}
	ihl = int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+4 {
		return 0, 0, false
	}
	total := int(be16(pkt[2:4]))
	if total < ihl+4 || total != len(pkt) {
		return 0, 0, false
	}
	if be16(pkt[6:8])&0x3fff != 0 { // MF flag or non-zero fragment offset
		return 0, 0, false
	}
	proto = pkt[9]
	l4Len := total - ihl
	switch proto {
	case 6: // TCP
		if l4Len < 20 {
			return 0, 0, false
		}
		tcpHeaderLen := int(pkt[ihl+12]>>4) * 4
		if tcpHeaderLen < 20 || tcpHeaderLen > l4Len {
			return 0, 0, false
		}
	case 17: // UDP
		if l4Len < 8 || int(be16(pkt[ihl+4:])) != l4Len {
			return 0, 0, false
		}
	default:
		return 0, 0, false
	}
	return ihl, proto, true
}

func addr4(b []byte) netip.Addr { return netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]}) }
func be16(b []byte) uint16      { return uint16(b[0])<<8 | uint16(b[1]) }
func putBE16(b []byte, v uint16) {
	b[0] = byte(v >> 8)
	b[1] = byte(v)
}
