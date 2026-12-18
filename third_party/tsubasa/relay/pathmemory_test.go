// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net/netip"
	"testing"
	"time"

	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
)

// A client back from another address of its network finds its path
// remembered, scaled down by half for each step wider the match; another
// client, or another network, finds nothing; a memory that overstated a path
// is forgotten at the width it was found at.
func TestPathMemoryGoesByTheNarrowestMatch(t *testing.T) {
	s := &Server{}
	alice, bob := &serverKey{}, &serverKey{}
	now := time.Unix(1_000_000, 0)
	st := rstream.Stats{Filled: true, Bandwidth: 8e6, MinRTT: 200 * time.Millisecond, Loss: 0.05}
	s.rememberPath(alice, netip.MustParseAddr("203.0.113.7"), st, now)
	s.rememberPath(alice, netip.MustParseAddr("2001:db8:1:2::5"), st, now)

	for _, c := range []struct {
		key   *serverKey
		addr  string
		level int
		bw    float64
	}{
		{alice, "203.0.113.7", 0, 8e6},
		{alice, "::ffff:203.0.113.7", 0, 8e6}, // as a dual-stack socket sees it
		{alice, "203.0.113.99", 1, 4e6},
		{alice, "203.0.200.1", 2, 2e6},
		{alice, "198.51.100.1", -1, 0},
		{bob, "203.0.113.7", -1, 0},
		{alice, "2001:db8:1:2::5", 0, 8e6},
		{alice, "2001:db8:1:ffff::1", 1, 4e6},
		{alice, "2001:db8:ffff::1", 2, 2e6},
		{alice, "2001:db9::1", -1, 0},
	} {
		r, level := s.recallPath(c.key, netip.MustParseAddr(c.addr), now.Add(time.Minute))
		if level != c.level || (r == nil) != (c.level < 0) || (r != nil && (r.Bandwidth != c.bw || r.MinRTT != st.MinRTT)) {
			t.Errorf("%s: level %d, %+v; want level %d, %v", c.addr, level, r, c.level, c.bw)
		}
	}
	if r, _ := s.recallPath(alice, netip.MustParseAddr("203.0.113.7"), now.Add(pathMemoryLife+time.Second)); r != nil {
		t.Error("a memory past its life was recalled")
	}

	// The /24 match overstated another address's path: forgotten there, the
	// /16 is what is left for the next one.
	s.forgetPath(alice, netip.MustParseAddr("203.0.113.99"), 1)
	if _, level := s.recallPath(alice, netip.MustParseAddr("203.0.113.50"), now); level != 2 {
		t.Errorf("after forgetting the /24: level %d, want 2", level)
	}
	if _, level := s.recallPath(alice, netip.MustParseAddr("203.0.113.7"), now); level != 0 {
		t.Errorf("forgetting the /24 took the address's own memory: level %d", level)
	}
	// A connection that never filled its pipe measured nothing.
	s.rememberPath(bob, netip.MustParseAddr("192.0.2.1"), rstream.Stats{Bandwidth: 1e6, MinRTT: time.Millisecond}, now)
	if r, _ := s.recallPath(bob, netip.MustParseAddr("192.0.2.1"), now); r != nil {
		t.Error("a path never measured full was remembered")
	}
}

// What is remembered of a path's loss: the random loss when the connection
// had measured it (none otherwise), and the share of packets it lost lately
// whatever lost them, which the next connection's start is judged against.
func TestPathMemoryKeepsTheLossThatWasSeen(t *testing.T) {
	s := &Server{}
	k := &serverKey{}
	now := time.Unix(1_000_000, 0)
	a := netip.MustParseAddr("203.0.113.7")
	s.rememberPath(k, a, rstream.Stats{Filled: true, Bandwidth: 8e6, MinRTT: 200 * time.Millisecond, Loss: -1, PacketLoss: 0.18}, now)
	r, _ := s.recallPath(k, a, now)
	if r == nil || r.Loss != 0 || r.Seen != 0.18 {
		t.Fatalf("random loss not measured, 18%% of packets lost: remembered %+v, want Loss 0 and Seen 0.18", r)
	}
	s.rememberPath(k, a, rstream.Stats{Filled: true, Bandwidth: 8e6, MinRTT: 200 * time.Millisecond, Loss: 0.15, PacketLoss: 0.18}, now)
	if r, _ = s.recallPath(k, a, now); r == nil || r.Loss != 0.15 || r.Seen != 0.18 {
		t.Fatalf("random loss 15%%, 18%% of packets lost: remembered %+v", r)
	}
}

// Low/stalled exits (e.g. 0.91 Mbps) must not poison CGNAT /24 & /16 memory,
// and a slower session on another IP must not overwrite a faster shared prefix.
func TestPathMemoryIgnoresLowRateAndProtectsCGNATPrefixes(t *testing.T) {
	s := &Server{}
	k := &serverKey{}
	now := time.Unix(2_000_000, 0)
	// 0.91 Mbps (~114 KB/s) stalled sample is ignored completely.
	s.rememberPath(k, netip.MustParseAddr("198.51.100.10"), rstream.Stats{
		Filled: true, Bandwidth: 114 << 10, MinRTT: 80 * time.Millisecond,
	}, now)
	if r, _ := s.recallPath(k, netip.MustParseAddr("198.51.100.10"), now); r != nil {
		t.Fatalf("tiny stalled rate should not be remembered, got %+v", r)
	}
	// Fast 100 Mbps (12.5 MB/s) measurement populates /32, /24, /16.
	s.rememberPath(k, netip.MustParseAddr("198.51.100.10"), rstream.Stats{
		Filled: true, Bandwidth: 12.5e6, MinRTT: 80 * time.Millisecond,
	}, now)
	// A slower 10 Mbps (1.25 MB/s) session from another IP updates its own /32
	// without downgrading the shared /24 or /16 CGNAT entries.
	s.rememberPath(k, netip.MustParseAddr("198.51.100.20"), rstream.Stats{
		Filled: true, Bandwidth: 1.25e6, MinRTT: 80 * time.Millisecond,
	}, now.Add(time.Minute))
	if r, lvl := s.recallPath(k, netip.MustParseAddr("198.51.100.30"), now.Add(2*time.Minute)); lvl != 1 || r == nil || r.Bandwidth != 6.25e6 {
		t.Fatalf("/24 CGNAT memory was poisoned by slower sibling: lvl=%d r=%+v", lvl, r)
	}
}
