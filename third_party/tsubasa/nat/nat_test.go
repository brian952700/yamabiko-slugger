// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package nat

import (
	"net/netip"
	"testing"
	"time"
)

// buildTCP / buildUDP assemble a valid IPv4 packet (correct lengths and
// checksums) so tests start from a wire-correct packet and assert the NAT keeps
// it wire-correct.
func buildTCP(src, dst string, sport, dport uint16, payload []byte) []byte {
	const ihl, tcpHdr = 20, 20
	pkt := make([]byte, ihl+tcpHdr+len(payload))
	pkt[0] = 0x45
	pkt[9] = 6
	putBE16(pkt[2:], uint16(len(pkt)))
	copy(pkt[12:16], netip.MustParseAddr(src).AsSlice())
	copy(pkt[16:20], netip.MustParseAddr(dst).AsSlice())
	putBE16(pkt[ihl:], sport)
	putBE16(pkt[ihl+2:], dport)
	pkt[ihl+12] = 0x50 // data offset = 5 words (20 bytes)
	copy(pkt[ihl+20:], payload)
	fixIPv4Checksum(pkt, ihl)
	fixL4Checksum(pkt, ihl, 6)
	return pkt
}

func buildUDP(src, dst string, sport, dport uint16, payload []byte) []byte {
	const ihl, udpHdr = 20, 8
	pkt := make([]byte, ihl+udpHdr+len(payload))
	pkt[0] = 0x45
	pkt[9] = 17
	putBE16(pkt[2:], uint16(len(pkt)))
	copy(pkt[12:16], netip.MustParseAddr(src).AsSlice())
	copy(pkt[16:20], netip.MustParseAddr(dst).AsSlice())
	putBE16(pkt[ihl:], sport)
	putBE16(pkt[ihl+2:], dport)
	putBE16(pkt[ihl+4:], uint16(udpHdr+len(payload)))
	copy(pkt[ihl+8:], payload)
	fixIPv4Checksum(pkt, ihl)
	fixL4Checksum(pkt, ihl, 17)
	return pkt
}

// TestKnownIPChecksum pins the checksum math to a header with a known-correct
// value (0xb861), independent of the NAT code.
func TestKnownIPChecksum(t *testing.T) {
	hdr := []byte{
		0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00,
		0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8, 0x00, 0x01,
		0xc0, 0xa8, 0x00, 0xc7,
	}
	if !verifyIPv4Checksum(hdr, 20) {
		t.Fatal("known-good IPv4 header should verify")
	}
	cp := append([]byte(nil), hdr...)
	fixIPv4Checksum(cp, 20)
	if cp[10] != 0xb8 || cp[11] != 0x61 {
		t.Errorf("recomputed checksum = %02x%02x, want b861", cp[10], cp[11])
	}
}

func TestOutboundInboundRoundTrip(t *testing.T) {
	local := netip.MustParseAddr("192.168.1.228")
	tab := New(local)

	out := buildTCP("10.9.0.2", "1.1.1.1", 51000, 443, []byte("hello")) // odd payload
	if !tab.Outbound(out) {
		t.Fatal("Outbound returned false")
	}
	if got := addr4(out[12:16]); got != local {
		t.Errorf("source IP = %v, want %v (SNAT)", got, local)
	}
	if addr4(out[16:20]) != netip.MustParseAddr("1.1.1.1") {
		t.Error("destination IP must not change")
	}
	natPort := be16(out[20:])
	if natPort < portBase || natPort >= portTop {
		t.Errorf("natPort %d outside pool [%d,%d)", natPort, portBase, portTop)
	}
	if !verifyIPv4Checksum(out, 20) {
		t.Error("IPv4 checksum invalid after Outbound")
	}
	if !verifyL4Checksum(out, 20, 6) {
		t.Error("TCP checksum invalid after Outbound")
	}

	// Reply from the peer to local:natPort must translate back to the app.
	reply := buildTCP("1.1.1.1", "192.168.1.228", 443, natPort, []byte("hi"))
	if !tab.Inbound(reply) {
		t.Fatal("Inbound failed to match the tracked flow")
	}
	if got := addr4(reply[16:20]); got != netip.MustParseAddr("10.9.0.2") {
		t.Errorf("reply dst IP = %v, want 10.9.0.2", got)
	}
	if got := be16(reply[22:]); got != 51000 {
		t.Errorf("reply dst port = %d, want 51000", got)
	}
	if !verifyIPv4Checksum(reply, 20) || !verifyL4Checksum(reply, 20, 6) {
		t.Error("reply checksums invalid after Inbound")
	}
}

func TestUDPRoundTrip(t *testing.T) {
	tab := New(netip.MustParseAddr("100.64.0.1"))
	out := buildUDP("10.9.0.2", "8.8.8.8", 5353, 53, []byte{0xde, 0xad, 0xbe, 0xef})
	if !tab.Outbound(out) {
		t.Fatal("Outbound (UDP) returned false")
	}
	natPort := be16(out[20:])
	if !verifyL4Checksum(out, 20, 17) {
		t.Error("UDP checksum invalid after Outbound")
	}
	reply := buildUDP("8.8.8.8", "100.64.0.1", 53, natPort, []byte{1, 2, 3})
	if !tab.Inbound(reply) {
		t.Fatal("Inbound (UDP) failed to match")
	}
	if be16(reply[22:]) != 5353 || addr4(reply[16:20]) != netip.MustParseAddr("10.9.0.2") {
		t.Error("UDP reply not translated back to the app")
	}
}

func TestStableAndDistinct(t *testing.T) {
	tab := New(netip.MustParseAddr("192.168.1.228"))

	a := buildUDP("10.9.0.2", "8.8.8.8", 53000, 53, []byte{1})
	tab.Outbound(a)
	p1 := be16(a[20:])

	aAgain := buildUDP("10.9.0.2", "8.8.8.8", 53000, 53, []byte{2})
	tab.Outbound(aAgain)
	if be16(aAgain[20:]) != p1 {
		t.Error("same flow must reuse its natPort")
	}

	b := buildUDP("10.9.0.2", "8.8.8.8", 53001, 53, []byte{1})
	tab.Outbound(b)
	if be16(b[20:]) == p1 {
		t.Error("distinct flow must get a distinct natPort")
	}
	if tab.Len() != 2 {
		t.Errorf("Len() = %d, want 2", tab.Len())
	}
}

func TestInboundMiss(t *testing.T) {
	tab := New(netip.MustParseAddr("192.168.1.228"))
	reply := buildTCP("1.1.1.1", "192.168.1.228", 443, 55555, nil)
	if tab.Inbound(reply) {
		t.Error("Inbound must miss when no flow is tracked")
	}
}

func TestInboundRejectsSpoofedSource(t *testing.T) {
	tab := New(netip.MustParseAddr("192.168.1.228"))
	out := buildTCP("10.9.0.2", "1.1.1.1", 51000, 443, []byte("x"))
	if !tab.Outbound(out) {
		t.Fatal("Outbound returned false")
	}
	natPort := be16(out[20:])

	// Right local:natPort but from a peer the flow was never opened to: drop it.
	spoof := buildTCP("9.9.9.9", "192.168.1.228", 443, natPort, []byte("evil"))
	if tab.Inbound(spoof) {
		t.Error("Inbound must reject a reply whose source IP is not the tracked peer")
	}
	// Right peer IP but wrong port: also a mismatch.
	wrongPort := buildTCP("1.1.1.1", "192.168.1.228", 444, natPort, []byte("evil"))
	if tab.Inbound(wrongPort) {
		t.Error("Inbound must reject a reply whose source port is not the tracked peer")
	}
	// The genuine peer's reply is still translated back.
	good := buildTCP("1.1.1.1", "192.168.1.228", 443, natPort, []byte("ok"))
	if !tab.Inbound(good) {
		t.Error("Inbound must accept the real peer's reply")
	}
}

func TestInboundRejectsWrongLocalDestination(t *testing.T) {
	tab := New(netip.MustParseAddr("192.168.1.228"))
	out := buildTCP("10.9.0.2", "1.1.1.1", 51000, 443, nil)
	if !tab.Outbound(out) {
		t.Fatal("Outbound returned false")
	}
	natPort := be16(out[20:])
	wrongLocal := buildTCP("1.1.1.1", "192.168.1.229", 443, natPort, nil)
	if tab.Inbound(wrongLocal) {
		t.Fatal("Inbound accepted a packet addressed to a different local IP")
	}
}

func TestRejectNonTCPUDP(t *testing.T) {
	tab := New(netip.MustParseAddr("192.168.1.228"))
	icmp := make([]byte, 28)
	icmp[0] = 0x45
	icmp[9] = 1 // ICMP
	if tab.Outbound(icmp) {
		t.Error("Outbound must reject non-TCP/UDP")
	}
	short := []byte{0x45, 0, 0, 0}
	if tab.Outbound(short) {
		t.Error("Outbound must reject truncated packets")
	}
}

func TestRejectFragmentsAndInvalidTotalLength(t *testing.T) {
	tab := New(netip.MustParseAddr("192.168.1.228"))
	for name, mutate := range map[string]func([]byte){
		"more fragments":   func(p []byte) { putBE16(p[6:], 0x2000) },
		"fragment offset":  func(p []byte) { putBE16(p[6:], 1) },
		"short total":      func(p []byte) { putBE16(p[2:], uint16(len(p)-1)) },
		"long total":       func(p []byte) { putBE16(p[2:], uint16(len(p)+1)) },
		"short UDP length": func(p []byte) { putBE16(p[24:], 7) },
		"long UDP length":  func(p []byte) { putBE16(p[24:], uint16(len(p))) },
	} {
		t.Run(name, func(t *testing.T) {
			pkt := buildUDP("10.9.0.2", "8.8.8.8", 5353, 53, []byte{1, 2, 3})
			mutate(pkt)
			before := append([]byte(nil), pkt...)
			if tab.Outbound(pkt) {
				t.Fatal("Outbound accepted unsupported packet")
			}
			if string(pkt) != string(before) {
				t.Fatal("rejected packet was modified")
			}
		})
	}
	if tab.Len() != 0 {
		t.Fatalf("rejected packets created %d NAT entries", tab.Len())
	}
}

func TestRejectMalformedTCPHeaderLength(t *testing.T) {
	tab := New(netip.MustParseAddr("192.168.1.228"))
	for _, offset := range []byte{0x40, 0xf0} { // below 20 bytes, then beyond packet
		pkt := buildTCP("10.9.0.2", "1.1.1.1", 51000, 443, nil)
		pkt[32] = offset
		if tab.Outbound(pkt) {
			t.Fatalf("accepted TCP data offset %#x", offset)
		}
	}
}

func TestCleanup(t *testing.T) {
	tab := New(netip.MustParseAddr("192.168.1.228"))
	now := time.Unix(1_000_000, 0)
	tab.now = func() time.Time { return now }

	tab.Outbound(buildUDP("10.9.0.2", "8.8.8.8", 53000, 53, []byte{1}))
	if tab.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", tab.Len())
	}
	now = now.Add(2 * time.Minute)
	if n := tab.Cleanup(time.Minute); n != 1 {
		t.Errorf("Cleanup removed %d, want 1", n)
	}
	if tab.Len() != 0 {
		t.Errorf("Len() = %d after cleanup, want 0", tab.Len())
	}
}
