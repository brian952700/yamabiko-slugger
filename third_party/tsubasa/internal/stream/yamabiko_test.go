// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckStartupQueueGuards5GAppLimitedAndSmallRounds(t *testing.T) {
	b := newBBR(1200)
	b.minRTT = 50 * time.Millisecond

	// App-limited rounds with inflated RTT (5G DRX wakeup jitter) must not exit Startup.
	for i := 0; i < 5; i++ {
		b.roundMinRTT = 120 * time.Millisecond
		b.checkStartupQueueOnAck(true, 10*1200)
	}
	if b.filled || b.inflatedRound != 0 || b.pacingGain != bbrHighGain {
		t.Fatalf("app-limited jitter affected Startup: filled=%v inflated=%d gain=%.3f", b.filled, b.inflatedRound, b.pacingGain)
	}

	// Tiny rounds (< 4*mss delivered) must also reset inflatedRound.
	for i := 0; i < 5; i++ {
		b.roundMinRTT = 120 * time.Millisecond
		b.checkStartupQueueOnAck(false, 2*1200)
	}
	if b.filled || b.inflatedRound != 0 || b.pacingGain != bbrHighGain {
		t.Fatalf("tiny round affected Startup: filled=%v inflated=%d gain=%.3f", b.filled, b.inflatedRound, b.pacingGain)
	}

	// Three consecutive non-app-limited rounds >= 4*mss with real queue exit Startup.
	for i := 0; i < startupQueueRounds; i++ {
		b.roundMinRTT = 120 * time.Millisecond
		b.checkStartupQueueOnAck(false, 8*1200)
	}
	if !b.filled {
		t.Fatal("real standing queue did not exit Startup after startupQueueRounds")
	}
}

func TestCarefulResumeSkipsBelowInitWindowAndSetsMinAt(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := newConn(Config{
		Client: false,
		Send:   func([]byte) error { return nil },
		Resume: &Resume{
			Bandwidth: 100 << 10, // 50 KiB/s after 0.5x jump < 32*1200 / 0.1s (384 KB/s)
			MinRTT:    100 * time.Millisecond,
		},
	})
	c.minRTT = 100 * time.Millisecond
	c.backlog = uint64(c.cc.initCwnd * 2)
	c.crCheck(now)
	if c.cr.outcome != "not used: remembered rate below initial window" {
		t.Fatalf("crCheck outcome = %q, want below initial window skip", c.cr.outcome)
	}

	// Valid jump initializes b.minAt = now and validated crJudge imposes no hard ceiling.
	c2 := newConn(Config{
		Client: false,
		Send:   func([]byte) error { return nil },
		Resume: &Resume{
			Bandwidth: 10 << 20,
			MinRTT:    100 * time.Millisecond,
			Loss:      0.02,
		},
	})
	c2.minRTT = 100 * time.Millisecond
	c2.backlog = uint64(c2.cc.initCwnd * 4)
	c2.crCheck(now)
	if c2.cr.state != crUnvalidated || c2.cc.minAt != now {
		t.Fatalf("jump state=%v minAt=%v, want crUnvalidated and %v", c2.cr.state, c2.cc.minAt, now)
	}
	c2.cr.state = crValidating
	c2.cr.sent = 64 << 10
	c2.cr.fate = phaseFate{delivered: 64 << 10, lost: 0}
	c2.crJudge()
	if c2.cr.outcome != "validated" || c2.cc.ceiling != 10<<20 || c2.cc.filled {
		t.Fatalf("validated crJudge outcome=%q ceiling=%v filled=%v", c2.cr.outcome, c2.cc.ceiling, c2.cc.filled)
	}
	// When actual delivery exceeds 1.15*ceiling (halved/quartered CGNAT memory),
	// checkFullPipe clears ceiling=0 instead of truncating Startup!
	c2.cc.bw.update(c2.cc.round, 14<<20)
	c2.cc.checkFullPipe(rateSample{rate: 14 << 20})
	if c2.cc.filled || c2.cc.ceiling != 0 {
		t.Fatalf("quartered CGNAT memory truncated Startup: filled=%v ceiling=%v, want false/0", c2.cc.filled, c2.cc.ceiling)
	}
}

func TestCarefulResumeQuarteredCGNATReachesFullBottleneck(t *testing.T) {
	if underRace {
		t.Skip("timing test skipped under -race")
	}
	// Quartered /16 CGNAT memory (1.25e6 B/s = 10 Mbps) on a 40 Mbps (5e6 B/s) path:
	// must NOT truncate Startup at 10 Mbps; must probe upward to >= 3.5e6 B/s (28+ Mbps) within 2.5s!
	mbps, st := startWindow(t, resumePath, &Resume{Bandwidth: 1.25e6, MinRTT: 230 * time.Millisecond, Loss: 0.075})
	t.Logf("quartered CGNAT 10 Mbps memory on 40 Mbps path: first 2.5s=%.1f Mbit/s, final BtlBw=%.2f MB/s (%s)", mbps, st.Bandwidth/1e6, st.Resume)
	if st.Resume != "validated" {
		t.Fatalf("resume outcome = %q, want validated", st.Resume)
	}
	if st.Bandwidth < 3.5e6 {
		t.Fatalf("quartered CGNAT memory truncated bottleneck estimate at %.2f MB/s, want >= 3.50 MB/s (40 Mbps link)", st.Bandwidth/1e6)
	}
}

func TestDynamicSendBufferFunc(t *testing.T) {
	var seen atomic.Int32
	c := New(Config{
		Client:     true,
		Send:       func([]byte) error { return nil },
		SendBuffer: 8 << 20,
		SendBufferFunc: func(active int) int {
			seen.Store(int32(active))
			if active >= 3 {
				return 2 << 20
			}
			return 4 << 20
		},
	})
	defer c.Close()

	for i := 0; i < 3; i++ {
		if _, err := c.Open("example.com:443"); err != nil {
			t.Fatal(err)
		}
	}
	if got := c.sendBufferLimit(); got != 2<<20 || seen.Load() != 3 {
		t.Fatalf("sendBufferLimit() = %d (active=%d), want %d (active=3)", got, seen.Load(), 2<<20)
	}
}
