// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"testing"
	"time"
)

// However low the rate estimate, pacing lets the smallest window through each
// round trip: the samples that correct the estimate keep coming.
func TestPacingNeverStarvesBelowTheSmallestWindow(t *testing.T) {
	b := newBBR(1200)
	b.bw.update(1, 15) // an estimate gone wrong: 15 bytes a second
	b.minRTT = 10 * time.Millisecond
	floor := float64(minCwndPackets*1200) / 0.010
	for _, g := range []float64{bbrHighGain, 1 / bbrHighGain, 1, 0.75, 1.25} {
		b.pacingGain = g
		if r := b.pacingRate(10 * time.Millisecond); r < floor {
			t.Fatalf("gain %.2f: pacing %.0f B/s, under the smallest window per round trip %.0f", g, r, floor)
		}
	}
	b.bw.update(2, 50e6)
	b.pacingGain = 1
	if r := b.pacingRate(10 * time.Millisecond); r != 50e6 {
		t.Fatalf("pacing %.0f B/s at an estimate of 50e6 and gain 1", r)
	}
}

// fold runs n cycles of fates through the controller, packet by packet: per
// cycle a megabyte sent while draining and one while cruising, lost at the
// given rates, interleaved as on a path.
func fold(b *bbr, n int, downLoss, cruiseLoss float64) {
	const pkt = 1200
	var dAcc, cAcc float64
	for i := 0; i < n; i++ {
		for j := 0; j < (1<<20)/pkt; j++ {
			dAcc += downLoss
			b.fateOf(0, pkt, dAcc >= 1)
			if dAcc >= 1 {
				dAcc--
			}
			cAcc += cruiseLoss
			b.fateOf(1, pkt, cAcc >= 1)
			if cAcc >= 1 {
				cAcc--
			}
			b.fateOf(2, pkt, true) // probing above the rate: overflow there is expected, and not counted
		}
	}
}

// Loss that is the same whether the sender drains or cruises is the path's:
// the rate makes up for it. Loss that rises when cruising is not: nothing is
// made up for.
func TestRandomLossIsMadeUpForAndCongestionIsNot(t *testing.T) {
	b := newBBR(1200)
	if f := b.lossFactor(); f != 1 {
		t.Fatalf("factor %.3f before anything was measured", f)
	}
	fold(b, 6, 0.10, 0.10)
	if f := b.lossFactor(); f < 1/(1-0.10)-0.01 || f > 1/(1-0.10)+0.01 {
		t.Fatalf("10%% random loss: factor %.3f, want %.3f", f, 1/(1-0.10))
	}
	c := newBBR(1200)
	fold(c, 6, 0.02, 0.15)
	if f := c.lossFactor(); f != 1 {
		t.Fatalf("loss rising with the rate (2%% draining, 15%% cruising): factor %.3f, want 1", f)
	}
	d := newBBR(1200)
	fold(d, 6, 0.60, 0.60)
	if f := d.lossFactor(); f > 1/(1-maxRandomLoss)+1e-9 {
		t.Fatalf("60%% loss: factor %.3f, beyond the cap %.3f", f, 1/(1-maxRandomLoss))
	}
	b.bw.update(1, 1e6)
	b.minRTT = 100 * time.Millisecond
	b.pacingGain = 1
	if r := b.pacingRate(100 * time.Millisecond); r < 1e6/(1-0.10)*0.99 {
		t.Fatalf("pacing %.0f under 10%% random loss at an estimate of 1e6", r)
	}
}

// Startup slows to a quarter of its growth on a round that shows a queue,
// resumes full growth if the queue subsides, ends after three such rounds in
// a row, and never on loss alone.
func TestStartupEndsOnAQueueNotOnLoss(t *testing.T) {
	b := newBBR(1200)
	b.minRTT = 100 * time.Millisecond
	round := func(rtt time.Duration) { b.roundMinRTT = rtt; b.checkStartupQueue() }
	for i := 0; i < 6; i++ {
		round(101 * time.Millisecond) // no queue, whatever is lost
	}
	if b.filled || b.pacingGain != bbrHighGain {
		t.Fatalf("startup changed with no queue in sight (gain %.2f)", b.pacingGain)
	}
	round(140 * time.Millisecond)
	if b.filled || b.pacingGain != cssGain {
		t.Fatalf("after a round with a queue: filled %v gain %.2f, want gain %.2f", b.filled, b.pacingGain, cssGain)
	}
	round(101 * time.Millisecond)
	if b.pacingGain != bbrHighGain {
		t.Fatalf("a queue that subsided left the gain at %.2f", b.pacingGain)
	}
	round(140 * time.Millisecond)
	round(140 * time.Millisecond)
	if b.filled {
		t.Fatal("startup ended after two rounds with a queue")
	}
	round(140 * time.Millisecond)
	if !b.filled {
		t.Fatal("startup went on after three rounds with a queue")
	}
}

func TestProbeRTTKeepsHalfThePath(t *testing.T) {
	b := newBBR(1200)
	b.bw.update(1, 5e6)
	b.minRTT = 200 * time.Millisecond
	b.mode = bbrProbeRTT
	if w, want := b.cwnd(), int(0.5*5e6*0.2); w != want {
		t.Fatalf("ProbeRTT window %d, want half the path, %d", w, want)
	}
}

// The repairs a round of tail packets gets: enough that the round seldom
// fails as a whole, by the binomial chances of packets and repairs lost.
func TestRepairsForAWholeRound(t *testing.T) {
	for _, c := range []struct {
		p    float64
		k    int
		want [2]int // at least, at most
	}{
		{0.03, 52, [2]int{4, 6}},
		{0.075, 52, [2]int{8, 12}},
		{0.2, 32, [2]int{12, 20}},
		{0.01, 1, [2]int{1, 1}},
	} {
		r := repairsFor(c.p, c.k)
		if r < c.want[0] || r > c.want[1] {
			t.Errorf("p %.3f k %d: %d pairs, want %d..%d (fails %.3f)", c.p, c.k, r, c.want[0], c.want[1], roundFails(c.p, c.k, r))
		}
		if r < c.k && roundFails(c.p, c.k, r) > tailFail {
			t.Errorf("p %.3f k %d: %d pairs fail %.3f of the time", c.p, c.k, r, roundFails(c.p, c.k, r))
		}
		if r > 1 && roundFails(c.p, c.k, r-1) <= tailFail {
			t.Errorf("p %.3f k %d: %d pairs, one fewer would do", c.p, c.k, r)
		}
	}
}

// repairsFor against its definition, one count of repairs tried after
// another with roundFails, for every size of round and losses from the least
// that are protected to more than half; and more packets never need fewer
// repairs, which the budget's search for the round it can afford relies on.
func TestRepairsForIsTheFewestThatDo(t *testing.T) {
	slow := func(p float64, k int) int {
		for r := 1; r < k; r++ {
			if roundFails(p, k, r) <= tailFail {
				return r
			}
		}
		return k
	}
	for _, p := range []float64{tailMinLoss, 0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.133, 0.15, 0.2, 0.25, 0.3, 0.35, 0.4, 0.5, 0.566, 0.61, 0.75, 0.9} {
		prev := 0
		for k := 1; k <= tailMax; k++ {
			got, want := repairsFor(p, k), slow(p, k)
			if got != want {
				t.Fatalf("p %.3f k %d: %d pairs, the definition gives %d", p, k, got, want)
			}
			if got < prev {
				t.Fatalf("p %.3f: %d packets need %d pairs, %d packets %d", p, k-1, prev, k, got)
			}
			prev = got
			if r := max(got/2, 1); k > 1 {
				a, b := roundFailsOf(binomRow(k, p), p, r), roundFails(p, k, r)
				if d := a - b; d > 1e-9 || d < -1e-9 {
					t.Fatalf("p %.3f k %d r %d: the round fails with chance %v, the definition gives %v", p, k, r, a, b)
				}
			}
		}
	}
	if repairsFor(0, 20) != 1 || repairsFor(1, 20) != 20 || repairsFor(0.2, 1) != 1 || repairsFor(0.2, 0) != 0 {
		t.Fatal("the edges: no loss, all lost, one packet, none")
	}
}

// A first sample from a packet or two with nothing behind them -- 414 bytes
// a second, as a lone datagram's ACK gave -- is application-limited and
// leaves the window where it started; one that measured the path, however
// small, sets it, down to the smallest window.
func TestAnApplicationLimitedEstimateDoesNotShrinkTheWindow(t *testing.T) {
	b := newBBR(1300)
	b.onAck(time.Now(), 1300, rateSample{rate: 414, appLimited: true, rtt: 46 * time.Millisecond}, 0)
	if w := b.cwnd(); w < b.initCwnd {
		t.Fatalf("window %d after an application-limited 414 B/s sample, under the initial %d", w, b.initCwnd)
	}
	c := newBBR(1300)
	c.onAck(time.Now(), 1300, rateSample{rate: 414, rtt: 46 * time.Millisecond}, 0)
	if w := c.cwnd(); w >= c.initCwnd {
		t.Fatalf("window %d after a 414 B/s sample that measured the path: it should follow the estimate down", w)
	}
}
