// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package nat

import (
	"net/netip"
	"testing"
)

func TestDNSSteerRoundTrip(t *testing.T) {
	resolver := netip.MustParseAddr("1.1.1.1")
	s := NewDNSSteer(resolver)

	// App queries its configured (China) resolver 223.5.5.5.
	q := buildUDP("10.9.0.2", "223.5.5.5", 40000, 53, []byte{0x12, 0x34, 0x01, 0x00})
	if !s.Query(q) {
		t.Fatal("Query should steer a :53 packet")
	}
	if got := addr4(q[16:20]); got != resolver {
		t.Errorf("query dst = %v, want %v (steered)", got, resolver)
	}
	if !verifyIPv4Checksum(q, 20) || !verifyL4Checksum(q, 20, 17) {
		t.Error("query checksums invalid after steering")
	}

	// Reply comes back from the overseas resolver to the app.
	r := buildUDP("1.1.1.1", "10.9.0.2", 53, 40000, []byte{0x12, 0x34, 0x81, 0x80})
	if !s.Reply(r) {
		t.Fatal("Reply should restore a steered answer")
	}
	if got := addr4(r[12:16]); got != netip.MustParseAddr("223.5.5.5") {
		t.Errorf("reply src = %v, want 223.5.5.5 (restored)", got)
	}
	if !verifyIPv4Checksum(r, 20) || !verifyL4Checksum(r, 20, 17) {
		t.Error("reply checksums invalid after restore")
	}
	if len(s.orig) != 0 {
		t.Fatalf("completed UDP mapping retained: %d entries", len(s.orig))
	}
}

func TestDNSSteerMappingsAreBounded(t *testing.T) {
	s := NewDNSSteer(netip.MustParseAddr("1.1.1.1"))
	for i := 0; i <= maxDNSMappings; i++ {
		srcPort := uint16(1024 + i%(65535-1024))
		id := uint16(i)
		q := buildUDP("10.9.0.2", "223.5.5.5", srcPort, 53, []byte{byte(id >> 8), byte(id), 1, 0})
		if !s.Query(q) {
			t.Fatalf("query %d was not steered", i)
		}
	}
	if got := len(s.orig); got != maxDNSMappings {
		t.Fatalf("mapping count = %d, want bounded at %d", got, maxDNSMappings)
	}
}

func TestDNSSteerIgnores(t *testing.T) {
	s := NewDNSSteer(netip.MustParseAddr("1.1.1.1"))

	// Non-DNS traffic is left alone.
	web := buildTCP("10.9.0.2", "93.184.216.34", 51000, 443, nil)
	if s.Query(web) {
		t.Error("Query must ignore non-:53 packets")
	}
	// Already addressed to the resolver -> no rewrite, no tracking.
	already := buildUDP("10.9.0.2", "1.1.1.1", 40001, 53, nil)
	if s.Query(already) {
		t.Error("Query must ignore packets already aimed at the resolver")
	}
	// A :53 reply we never steered must not be touched.
	stray := buildUDP("1.1.1.1", "10.9.0.2", 53, 9999, nil)
	if s.Reply(stray) {
		t.Error("Reply must miss for an untracked flow")
	}
}

func TestDNSSteerSeparatesConcurrentUDPQueries(t *testing.T) {
	s := NewDNSSteer(netip.MustParseAddr("1.1.1.1"))
	// The same app socket sends the same DNS ID to two different configured
	// resolvers before either reply arrives. The second query must get a unique
	// on-wire ID, and both replies must restore their own source and original ID.
	q1 := buildUDP("10.9.0.2", "223.5.5.5", 40000, 53, []byte{0x12, 0x34, 0x01, 0x00})
	q2 := buildUDP("10.9.0.2", "114.114.114.114", 40000, 53, []byte{0x12, 0x34, 0x01, 0x00})
	if !s.Query(q1) || !s.Query(q2) {
		t.Fatal("both DNS queries should be steered")
	}
	id1, id2 := be16(q1[28:30]), be16(q2[28:30])
	if id1 == id2 {
		t.Fatalf("concurrent wire IDs collide: %04x", id1)
	}

	r2 := buildUDP("1.1.1.1", "10.9.0.2", 53, 40000, []byte{byte(id2 >> 8), byte(id2), 0x81, 0x80})
	r1 := buildUDP("1.1.1.1", "10.9.0.2", 53, 40000, []byte{byte(id1 >> 8), byte(id1), 0x81, 0x80})
	if !s.Reply(r2) || !s.Reply(r1) {
		t.Fatal("both DNS replies should match their query")
	}
	if got := addr4(r1[12:16]); got != netip.MustParseAddr("223.5.5.5") {
		t.Errorf("first reply source = %v", got)
	}
	if got := addr4(r2[12:16]); got != netip.MustParseAddr("114.114.114.114") {
		t.Errorf("second reply source = %v", got)
	}
	if got := be16(r1[28:30]); got != 0x1234 {
		t.Errorf("first reply ID = %04x, want 1234", got)
	}
	if got := be16(r2[28:30]); got != 0x1234 {
		t.Errorf("second reply ID = %04x, want 1234", got)
	}
	for i, pkt := range [][]byte{r1, r2} {
		if !verifyIPv4Checksum(pkt, 20) || !verifyL4Checksum(pkt, 20, 17) {
			t.Errorf("reply %d checksums invalid after restore", i+1)
		}
	}
}
