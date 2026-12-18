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
// a row, and never on loss alone or on application-limited/idle jitter.
func TestStartupEndsOnAQueueNotOnLoss(t *testing.T) {
	b := newBBR(1200)
	b.minRTT = 100 * time.Millisecond
	fullBytes := float64(minCwndPackets * b.mss)
	round := func(rtt time.Duration) { b.roundMinRTT = rtt; b.checkStartupQueue(rateSample{}, fullBytes) }
	for i := 0; i < 6; i++ {
		round(101 * time.Millisecond) // no queue, whatever is lost
	}
	if b.filled || b.pacingGain != bbrHighGain {
		t.Fatalf("startup changed with no queue in sight (gain %.2f)", b.pacingGain)
	}
	// App-limited or tiny-round 5G RTT jitter must NOT exit startup.
	for i := 0; i < 5; i++ {
		b.roundMinRTT = 250 * time.Millisecond
		b.checkStartupQueue(rateSample{appLimited: true}, fullBytes)
	}
	if b.filled || b.pacingGain != bbrHighGain {
		t.Fatalf("app-limited RTT jitter exited startup or reduced gain (filled=%v gain=%.2f)", b.filled, b.pacingGain)
	}
	for i := 0; i < 5; i++ {
		b.roundMinRTT = 250 * time.Millisecond
		b.checkStartupQueue(rateSample{}, 35) // 35-byte idle packet round
	}
	if b.filled || b.pacingGain != bbrHighGain {
		t.Fatalf("tiny idle round RTT jitter exited startup (filled=%v gain=%.2f)", b.filled, b.pacingGain)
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

// probing returns a controller in ProbeBW whose estimate is est.
func probing(est float64) *bbr {
	b := newBBR(1200)
	b.filled = true
	b.enterProbeBW(time.Unix(1000, 0))
	b.minRTT = 100 * time.Millisecond
	b.bw.update(b.round, est)
	return b
}

// rounds feeds n rounds of acknowledgements to b, each a round trip of 100 ms
// that delivers at rate (bytes per second) and loses lost of every hundred
// packets sent.
func rounds(b *bbr, now *time.Time, delivered *uint64, n int, rate float64, lost int) {
	const pkt = 1200
	for r := 0; r < n; r++ {
		prior := *delivered
		acked := int(rate / 10 / pkt)           // what a round of 100 ms delivers
		gone := acked * lost / max(100-lost, 1) // and loses with it
		step := 100 * time.Millisecond / time.Duration(acked)
		for i := 0; i < acked; i++ {
			b.fateOf(phaseUncounted, pkt, false)
			*delivered += pkt
			*now = now.Add(step)
			b.onAck(*now, *delivered, rateSample{rate: rate, priorDelivered: prior, rtt: 100 * time.Millisecond}, 50*pkt)
			if i == 0 {
				for j := 0; j < gone; j++ {
					b.fateOf(phaseUncounted, pkt, true) // after the round's first acknowledgement: counted in this round
				}
			}
		}
	}
}

// Startup doubles what it sends each round. Rounds that lose more than they
// deliver and deliver alike are a path that passes a rate and no more:
// startup is over and the estimate is what they delivered, not the burst
// before them. Rounds whose deliveries double with the sending are a path
// that loses at random, however much; and after startup rounds alone bring
// nothing down.
func TestStartupOverALimiterEndsAtWhatWasDelivered(t *testing.T) {
	start := func() (*bbr, *time.Time, *uint64) {
		b := newBBR(1200)
		now, delivered := time.Unix(1000, 0), uint64(0)
		rounds(b, &now, &delivered, 1, 10e6, 0)
		rounds(b, &now, &delivered, 1, 20e6, 0)
		rounds(b, &now, &delivered, 1, 40e6, 60) // the burst ends in this round
		return b, &now, &delivered
	}
	b, now, delivered := start()
	rounds(b, now, delivered, 2, 9e6, 60)
	if b.filled || !near(b.bw.get(), 40e6) {
		t.Fatalf("two rounds delivering 9e6 after the burst, one of them counted with the burst's: filled %v, estimate %.3g; want startup going on at 4e7", b.filled, b.bw.get())
	}
	rounds(b, now, delivered, 1, 9e6, 60)
	if !b.filled || !near(b.bw.get(), 9e6) {
		t.Errorf("two rounds running that lost more than they delivered and delivered alike: filled %v, estimate %.3g; want startup over at 9e6", b.filled, b.bw.get())
	}

	// What arrives doubles with what is sent: random loss, however much.
	b, now, delivered = start()
	for _, rate := range []float64{80e6, 160e6, 320e6, 640e6} {
		rounds(b, now, delivered, 1, rate, 60)
	}
	if b.filled {
		t.Errorf("rounds losing six in ten whose deliveries doubled with the sending: startup ended at %.3g", b.bw.get())
	}

	// A round that lost little between them: not two running.
	b, now, delivered = start()
	rounds(b, now, delivered, 1, 9e6, 60)
	rounds(b, now, delivered, 1, 9e6, 5)
	rounds(b, now, delivered, 2, 9e6, 60)
	if !near(b.bw.get(), 40e6) {
		t.Errorf("rounds losing more than they delivered, not two running when looked at: estimate %.3g, want it left at 4e7", b.bw.get())
	}

	// Rounds of a few packets, most of them lost: too few to say that.
	b, now, delivered = start()
	for r := 0; r < 5; r++ {
		prior := *delivered
		for i := 0; i < 3; i++ {
			b.fateOf(phaseUncounted, 1200, false)
			*delivered += 1200
			*now = now.Add(time.Millisecond)
			b.onAck(*now, *delivered, rateSample{rate: 9e6, priorDelivered: prior, rtt: 100 * time.Millisecond}, 50*1200)
		}
		for i := 0; i < 9; i++ {
			b.fateOf(phaseUncounted, 1200, true)
		}
	}
	if !near(b.bw.get(), 40e6) {
		t.Errorf("five rounds of twelve packets, nine of them lost: estimate %.3g, want it left at 4e7", b.bw.get())
	}

	// A jump onto a remembered rate is judged by its own rule (Careful
	// Resume), and startup's is held until it has been.
	b, now, delivered = start()
	b.hold = true
	rounds(b, now, delivered, 4, 9e6, 60)
	if b.filled || !near(b.bw.get(), 40e6) {
		t.Errorf("a jump being validated, rounds losing more than they delivered: filled %v, estimate %.3g; want neither touched", b.filled, b.bw.get())
	}

	// After startup, rounds alone bring nothing down: a stretch of loss on a
	// path that was measured is not a new measure of it.
	p := probing(40e6)
	tm, dl := time.Unix(1000, 0), uint64(0)
	rounds(p, &tm, &dl, 6, 9e6, 60)
	if !near(p.bw.get(), 40e6) {
		t.Errorf("after startup, six rounds losing more than they delivered: the estimate went from 4e7 to %.3g", p.bw.get())
	}
}

// near reports whether got is within a hundredth of want.
func near(got, want float64) bool { return got > 0.99*want && got < 1.01*want }

// ProbeRTT ends: 200 ms and a round after what is in flight is down to its
// window, a sender with data to send is back in ProbeBW.
func TestProbeRTTEndsForASenderWithData(t *testing.T) {
	b := probing(5e6)
	b.minRTT = 200 * time.Millisecond
	now := time.Now()
	b.minAt = now.Add(-minRTTWindow - time.Second)
	delivered := uint64(1 << 20)
	b.onAck(now, delivered, rateSample{rate: 5e6, priorDelivered: delivered - 1200}, b.bdp())
	if b.mode != bbrProbeRTT {
		t.Fatalf("ten seconds without a look at the minimum: mode %v, want probe-rtt", b.mode)
	}
	half := b.cwnd()
	for i := 0; i < 60 && b.mode == bbrProbeRTT; i++ { // 600 ms of acknowledgements, the window kept full
		now = now.Add(10 * time.Millisecond)
		prior := delivered
		delivered += 25000
		b.onAck(now, delivered, rateSample{rate: 2.5e6, priorDelivered: prior, rtt: 200 * time.Millisecond}, half)
	}
	if b.mode != bbrProbeBW {
		t.Fatalf("600 ms with the window of ProbeRTT full: mode %v, want probe-bw", b.mode)
	}
}

// In ProbeBW, when a 1.25x probe uncovers >=15% more bandwidth with zero loss,
// no queue, and no congestion, BBR continues probing at bounded 1.25x / cwndGain=2
// for at most 3 rounds (never escalating to 1.5x/2.5x overshoot), and exits
// immediately to Drain (0.75x) on plateau, streak cap, or any probe loss.
func TestProbeBWFastRampContinuesWhenBandwidthGrows(t *testing.T) {
	b := probing(6e6)
	b.minRTT = 60 * time.Millisecond
	now := time.Unix(2000, 0)
	b.cycleIdx = 0
	b.pacingGain = 1.25
	b.cwndGain = 2
	b.probeStartBw = 6e6
	b.probeStreak = 0
	b.cycleAt = now

	// Rounds 1..3: bw grows +25% each round with zero loss and flat RTT ->
	// continues probing strictly at 1.25x / cwndGain=2.
	for step, nextBw := range []float64{7.5e6, 9.5e6, 12.0e6} {
		now = now.Add(65 * time.Millisecond)
		b.bw.update(uint64(step+1), nextBw)
		b.roundMinRTT = 62 * time.Millisecond
		b.advanceCycle(now, b.bdpGain(1.25))
		if b.pacingGain != 1.25 || b.cwndGain != 2 || b.probeStreak != step+1 {
			t.Fatalf("step %d: gain=%.2f cwndGain=%.2f streak=%d, want 1.25 / 2.00 / %d",
				step+1, b.pacingGain, b.cwndGain, b.probeStreak, step+1)
		}
	}

	// Round 4: streak cap reached (probeStreak == 3) -> must exit to Drain (0.75x).
	now = now.Add(65 * time.Millisecond)
	b.bw.update(4, 15.0e6)
	b.advanceCycle(now, b.bdpGain(1.25))
	if b.pacingGain != 0.75 || b.cwndGain != 2 || b.probeStreak != 0 {
		t.Fatalf("after streak cap: gain=%.2f cwndGain=%.2f streak=%d, want 0.75 / 2.00 / 0",
			b.pacingGain, b.cwndGain, b.probeStreak)
	}

	// Any loss during PROBE_UP must immediately stop continuation and enter Drain.
	b2 := probing(6e6)
	b2.minRTT = 60 * time.Millisecond
	t2 := time.Unix(3000, 0)
	b2.cycleIdx = 0
	b2.pacingGain = 1.25
	b2.cwndGain = 2
	b2.probeStartBw = 6e6
	b2.cycleAt = t2
	b2.fateOf(2, 1200, true) // 1 packet lost in probe round
	t2 = t2.Add(65 * time.Millisecond)
	b2.bw.update(1, 8.0e6)
	b2.roundMinRTT = 61 * time.Millisecond
	b2.advanceCycle(t2, b2.bdpGain(1.25))
	if b2.pacingGain != 0.75 || b2.probeStreak != 0 {
		t.Fatalf("probe round with loss did not exit to Drain: gain=%.2f streak=%d", b2.pacingGain, b2.probeStreak)
	}
}

// Spurious loss from reordering rolled back via unrecordLoss must undo false
// loss bytes in both open fate buckets and folded lossUp/congested state.
func TestUnrecordLossRollsBackSpuriousFate(t *testing.T) {
	b := newBBR(1200)
	b.bw.update(1, 10e6)
	b.minRTT = 80 * time.Millisecond
	// Open bucket rollback: 20 packets falsely declared lost in cruising phase.
	for i := 0; i < 20; i++ {
		b.fateOf(1, 1200, true)
	}
	if b.fate[1].lost != 24000 || b.roundFate.lost != 24000 {
		t.Fatalf("before rollback: fate[1].lost=%.0f roundFate.lost=%.0f", b.fate[1].lost, b.roundFate.lost)
	}
	for i := 0; i < 20; i++ {
		b.unrecordLoss(1, 1200)
	}
	if b.fate[1].lost != 0 || b.fate[1].delivered != 24000 || b.roundFate.lost != 0 {
		t.Fatalf("after open rollback: fate[1]=%+v roundFate=%+v", b.fate[1], b.roundFate)
	}

	// Folded rollback: baseline 0% draining loss, then a folded 10% spurious cruise burst.
	fold(b, 2, 0.0, 0.0)
	b.lossUp = 0.08
	b.cruiseRuns = 1
	b.congested = true
	// Rolling back the entire bucket worth of spurious cruise loss clears congestion.
	minBytes := min(max(64<<10, b.bdp()/2), 512<<10)
	b.unrecordLoss(1, minBytes/10)
	if b.congested {
		t.Fatalf("expected folded spurious rollback to clear congestion: lossDown=%.3f lossUp=%.3f", b.lossDown, b.lossUp)
	}
}

// When minRTTWindow expires during a sustained download and the arriving ACK
// carries a queue-inflated RTT sample (> prevMinRTT), BBR must still enter
// ProbeRTT instead of silently overwriting minAt and skipping ProbeRTT.
func TestProbeRTTTriggersWhenMinRTTExpiresWithQueuedSample(t *testing.T) {
	b := probing(10e6)
	b.minRTT = 70 * time.Millisecond
	now := time.Unix(4000, 0)
	b.minAt = now.Add(-minRTTWindow - time.Second)
	delivered := uint64(1 << 20)

	// Queued sample (120ms > 70ms) after expiry must enter ProbeRTT.
	b.onAck(now, delivered, rateSample{rate: 10e6, priorDelivered: delivered - 1200, rtt: 120 * time.Millisecond}, b.bdp())
	if b.mode != bbrProbeRTT {
		t.Fatalf("expired minRTT with queued sample 120ms: mode=%v, want probe-rtt", b.mode)
	}

	// Fresh minimum sample (65ms <= 70ms) after expiry renews minRTT without ProbeRTT.
	b2 := probing(10e6)
	b2.minRTT = 70 * time.Millisecond
	b2.minAt = now.Add(-minRTTWindow - time.Second)
	b2.onAck(now, delivered, rateSample{rate: 10e6, priorDelivered: delivered - 1200, rtt: 65 * time.Millisecond}, b2.bdp())
	if b2.mode != bbrProbeBW || b2.minRTT != 65*time.Millisecond {
		t.Fatalf("expired minRTT with fresh lower sample 65ms: mode=%v minRTT=%v, want probe-bw / 65ms", b2.mode, b2.minRTT)
	}
}

// Careful Resume must skip slow remembered rates below the cold-start initial
// window rate and must not impose a hard Startup ceiling after validation.
func TestResumeSkipsSlowMemoryAndLeavesStartupUncapped(t *testing.T) {
	c := newConn(Config{
		Client: true,
		Send:   func([]byte) error { return nil },
		Resume: &Resume{Bandwidth: 114 << 10, MinRTT: 80 * time.Millisecond}, // ~0.91 Mbps
	})
	c.minRTT = 80 * time.Millisecond
	c.backlog = 1 << 20
	c.crCheck(time.Now())
	if c.cr.outcome != "not used: remembered rate below initial window" || c.cc.hold {
		t.Fatalf("slow memory should be skipped: outcome=%q hold=%v", c.cr.outcome, c.cc.hold)
	}

	// Validated jump must set minAt (avoiding spurious ProbeRTT) and leave Startup uncapped.
	b := newBBR(1200)
	t0 := time.Unix(5000, 0)
	b.jump(Resume{Bandwidth: 5e6, MinRTT: 100 * time.Millisecond}, 100*time.Millisecond, t0)
	if b.minAt.IsZero() {
		t.Fatal("jump left minAt zero, which would falsely trigger ProbeRTT")
	}
	b.onAck(t0.Add(100*time.Millisecond), 1200, rateSample{rate: 2.5e6, rtt: 120 * time.Millisecond}, 1200)
	if b.mode == bbrProbeRTT {
		t.Fatal("first ACK after jump spuriously entered ProbeRTT")
	}
	b.resumeStartup(0)
	if b.ceiling != 0 || b.hold || b.filled {
		t.Fatalf("validated resume should leave Startup uncapped: ceiling=%.0f hold=%v filled=%v", b.ceiling, b.hold, b.filled)
	}
}
