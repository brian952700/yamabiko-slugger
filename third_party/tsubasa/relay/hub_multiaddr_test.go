// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

// ip6Packet builds a minimal IPv6 packet (no extension headers).
func ip6Packet(src, dst string) []byte {
	p := make([]byte, 40)
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], 0) // payload length 0
	copy(p[8:24], net.ParseIP(src).To16())
	copy(p[24:40], net.ParseIP(dst).To16())
	return p
}

// A client is not a single inner address. A TUN device that has just come up
// emits IPv6 link-local traffic (MLD reports, router solicitations) before the
// application sends any IPv4, so the first packet a session forwards is often
// IPv6. Binding the session's hub route to that first address alone left the
// client's IPv4 address unrouted, and every IPv4 reply was silently dropped
// until the client gave up and re-handshaked (~5 s of a dead tunnel on every
// connect). Each distinct inner source address must get its own route.
func TestRegisterHubRoutesEveryInnerAddress(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	dev := &fakeDevice{reads: make(chan []byte, 8), wrote: make(chan []byte, 8), done: make(chan struct{})}
	defer func() { cancel(); close(dev.done) }()

	s := &Server{hub: newTunHub(dev)}
	got := make(chan []byte, 8)
	ss := &serverSession{done: make(chan struct{}), up: &hubUpstream{h: s.hub}}
	// Stand in for the real deliver closure (which needs a live link+peer).
	register := func(pkt []byte) {
		src, _, ok := innerIPs(pkt)
		if !ok || !ss.addInner(src) {
			return
		}
		s.hub.register(src, ss, func(reply []byte) { got <- reply })
	}
	go s.hub.run(ctx)

	// Exactly the real ordering: IPv6 link-local chatter first, then IPv4.
	register(ip6Packet("fe80::1", "ff02::16"))
	register(ipPacket("10.9.0.2", "223.5.5.5"))

	dev.reads <- ipPacket("223.5.5.5", "10.9.0.2")
	select {
	case p := <-got:
		if _, dst, _ := innerIPs(p); dst != netip.MustParseAddr("10.9.0.2") {
			t.Fatalf("routed reply has dst %v, want 10.9.0.2", dst)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("IPv4 reply was not routed: the session bound only its first (IPv6) inner address")
	}

	// The IPv6 address stays routed too — both are real addresses of this client.
	dev.reads <- ip6Packet("2400::1", "fe80::1")
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("IPv6 reply was not routed")
	}

	// Closing the session must tear down every route it installed.
	s.closeSession(ss)
	dev.reads <- ipPacket("223.5.5.5", "10.9.0.2")
	dev.reads <- ip6Packet("2400::1", "fe80::1")
	select {
	case <-got:
		t.Fatal("a reply was still routed after the session closed")
	case <-time.After(300 * time.Millisecond):
	}
}

// A peer must not be able to grow the hub's table without bound by sourcing
// packets from endless addresses.
func TestSessionInnerAddressesAreCapped(t *testing.T) {
	ss := &serverSession{}
	added := 0
	for i := 0; i < maxInnerAddrs*4; i++ {
		if ss.addInner(netip.AddrFrom4([4]byte{10, 9, byte(i / 256), byte(i % 256)})) {
			added++
		}
	}
	if added != maxInnerAddrs {
		t.Fatalf("accepted %d inner addresses, want the cap %d", added, maxInnerAddrs)
	}
	if got := len(ss.inners()); got != maxInnerAddrs {
		t.Fatalf("session holds %d addresses, want %d", got, maxInnerAddrs)
	}
	// A repeat of an address already held is not a new route.
	first := ss.inners()[0]
	if ss.addInner(first) {
		t.Fatal("addInner reported a duplicate address as new")
	}
}
