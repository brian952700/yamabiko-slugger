// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net/netip"
	"testing"
	"time"
)

// v6Datagram is an IPv6 packet carrying 20 bytes of the given protocol; for TCP
// (6) those are a SYN's header.
func v6Datagram(src, dst string, proto byte) []byte {
	p := make([]byte, 60)
	p[0], p[5], p[6], p[7] = 0x60, 20, proto, 64
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(p[8:24], s[:])
	copy(p[24:40], d[:])
	if proto == 6 {
		p[40+12], p[40+13] = 5<<4, 0x02 // data offset, SYN
	}
	return p
}

func v6TCP(src, dst string) []byte { return v6Datagram(src, dst, 6) }

// A TCP connection attempt over IPv6 is refused with a reset -- every one of
// them, also after the ICMPv6 errors' allowance is spent: an attempt that got
// nothing back would wait out its timeout, which is what the sink is there to
// prevent.
func TestV6SinkResetsEveryTCPAttempt(t *testing.T) {
	var s v6Sink
	now := time.Unix(1000, 0)
	udp := v6Datagram("2001:db8::1", "2606:4700::1111", 17)
	for i := 0; i < 2*v6SinkBurst; i++ { // spend the errors' allowance
		s.refuse(udp, now)
	}
	if s.refuse(udp, now) != nil {
		t.Fatal("the ICMPv6 allowance is not spent, so this test shows nothing")
	}
	for i := 0; i < 500; i++ {
		r := s.refuse(v6TCP("2001:db8::1", "2606:4700::1111"), now)
		if r == nil || r[6] != 6 || r[40+13]&0x04 == 0 {
			t.Fatalf("attempt %d: answered with % x, want a TCP reset", i, r)
		}
	}
}

// Every IPv6 packet from the TUN is refused; the errors sent back are limited to a
// burst that covers what a page opens at once, refilled over a second, and none
// goes out where a router would send none.
func TestV6SinkAnswersWithinItsRate(t *testing.T) {
	var s v6Sink
	now := time.Unix(1000, 0)
	syn := v6Datagram("2001:db8::1", "2606:4700::1111", 17)
	sent := 0
	for i := 0; i < 100; i++ {
		if s.refuse(syn, now) != nil {
			sent++
		}
	}
	if sent != v6SinkBurst {
		t.Fatalf("%d errors for 100 packets at once, want the burst of %d", sent, v6SinkBurst)
	}
	now = now.Add(500 * time.Millisecond)
	sent = 0
	for i := 0; i < 100; i++ {
		if s.refuse(syn, now) != nil {
			sent++
		}
	}
	if sent != v6SinkBurst/2 {
		t.Fatalf("%d errors half a second later, want %d", sent, v6SinkBurst/2)
	}
	// Multicast chatter draws no error and spends none of the allowance.
	now = now.Add(time.Hour)
	for i := 0; i < 1000; i++ {
		if s.refuse(v6TCP("fe80::1", "ff02::1"), now) != nil {
			t.Fatal("an error was sent to a multicast packet's sender")
		}
	}
	if s.refuse(syn, now) == nil {
		t.Fatal("multicast packets used up the allowance")
	}
}
