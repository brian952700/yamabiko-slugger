// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"testing"
	"time"
)

// However low the rate estimate, pacing lets the smallest window through each
// round trip: the samples that correct the estimate keep coming.
// onePacket records what became of one packet.
func (b *bbr) onePacket(phase uint8, bytes int, lost bool) {
	if lost {
		b.fateOf(phase, 0, float64(bytes))
	} else {
		b.fateOf(phase, float64(bytes), 0)
	}
}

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
			b.onePacket(0, pkt, dAcc >= 1)
			if dAcc >= 1 {
				dAcc--
			}
			cAcc += cruiseLoss
			b.onePacket(1, pkt, cAcc >= 1)
			if cAcc >= 1 {
				cAcc--
			}
			b.onePacket(2, pkt, true) // probing above the rate: overflow there is expected, and not counted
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
	if f := d.lossFactor(); f < 1/(1-0.60)-0.05 || f > 1/(1-0.60)+0.05 {
		t.Fatalf("60%% random loss: factor %.3f, want %.3f: there is no most that is made up for", f, 1/(1-0.60))
	}
	if d.lossDown = 1; d.lossFactor() != 1 {
		t.Fatalf("a path that delivers nothing: factor %.3f, want 1", d.lossFactor())
	}
	e := newBBR(1200)
	fold(e, 6, 0.45, 0.45)
	if f := e.lossFactor(); f < 1/(1-0.45)-0.05 {
		t.Fatalf("45%% random loss: factor %.3f, want %.3f: with less, each round delivers less than the estimate and the estimate follows it down", f, 1/(1-0.45))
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
			b.onePacket(phaseUncounted, pkt, false)
			*delivered += pkt
			*now = now.Add(step)
			b.onAck(*now, *delivered, rateSample{rate: rate, priorDelivered: prior, rtt: 100 * time.Millisecond}, 50*pkt)
			if i == 0 {
				for j := 0; j < gone; j++ {
					b.onePacket(phaseUncounted, pkt, true) // after the round's first acknowledgement: counted in this round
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
			b.onePacket(phaseUncounted, 1200, false)
			*delivered += 1200
			*now = now.Add(time.Millisecond)
			b.onAck(*now, *delivered, rateSample{rate: 9e6, priorDelivered: prior, rtt: 100 * time.Millisecond}, 50*1200)
		}
		for i := 0; i < 9; i++ {
			b.onePacket(phaseUncounted, 1200, true)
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

// The shortest round trip is not replaced by whatever a sender that fills the
// path measures when it has gone unconfirmed for its window: that sample has
// the sender's own queue in it. The sender empties its share and measures;
// what it then finds is the path's length, longer than before if the path
// is. A sample of a packet sent with nothing to fill the path with is taken
// as it comes: after a pause there is no queue to empty.
func TestAStaleShortestRoundTripIsMeasuredNotAssumed(t *testing.T) {
	const ms = time.Millisecond
	start := time.Unix(1_700_000_000, 0)
	begin := func() (*bbr, time.Time) {
		b := newBBR(1200)
		b.bw.update(1, 5e6)
		b.filled = true
		b.enterProbeBW(start)
		b.onAck(start, 1200, rateSample{rate: 5e6, rtt: 100 * ms}, 100_000)
		return b, start.Add(minRTTWindow + time.Second)
	}

	b, late := begin()
	b.onAck(late, 2400, rateSample{rate: 5e6, priorDelivered: 1200, rtt: 160 * ms}, 400_000)
	if b.mode != bbrProbeRTT || b.minRTT != 100*ms {
		t.Fatalf("a sample of 160 ms from a sender filling the path, the minimum of 100 ms eleven seconds old: mode %v, minimum %v; want probe-rtt and 100ms", b.mode, b.minRTT)
	}
	// Its share comes out; the path is 130 ms long now.
	delivered := uint64(2400)
	for at := late; b.mode == bbrProbeRTT; at = at.Add(50 * ms) {
		if at.Sub(late) > 3*time.Second {
			t.Fatal("ProbeRTT did not end")
		}
		prior := delivered
		delivered += 1200
		b.onAck(at, delivered, rateSample{rate: 5e6, priorDelivered: prior, rtt: 130 * ms, appLimited: true}, 1200)
	}
	if b.minRTT != 130*ms {
		t.Fatalf("after emptying its share on a path now 130 ms long, the minimum is %v", b.minRTT)
	}

	b, late = begin()
	b.onAck(late, 2400, rateSample{rate: 1e5, priorDelivered: 1200, rtt: 140 * ms, appLimited: true}, 1200)
	if b.mode == bbrProbeRTT || b.minRTT != 140*ms {
		t.Fatalf("the first sample after a pause, 140 ms: mode %v, minimum %v; want it taken, and no ProbeRTT", b.mode, b.minRTT)
	}

	// A sample as short as the minimum confirms it, however old it is.
	b, late = begin()
	b.onAck(late, 2400, rateSample{rate: 5e6, priorDelivered: 1200, rtt: 100 * ms}, 400_000)
	if b.mode == bbrProbeRTT {
		t.Fatal("a sample as short as the minimum, and ProbeRTT all the same")
	}
}

// Draining, the sender paces below the rate with random loss made up for,
// and what it then has in flight is 1/(1-p) of what the path holds of what
// is delivered. Past two thirds lost that is more than the path's worth
// itself: drain ends when what is in flight has come down to the path's
// worth as sent, or it does not end.
func TestDrainEndsWhereMostOfWhatIsSentIsLost(t *testing.T) {
	const (
		rtt  = 160 * time.Millisecond
		rate = 12.5e6
		loss = 0.70
	)
	b := newBBR(1200)
	b.minRTT, b.minAt = rtt, time.Unix(1_700_000_000, 0)
	b.bw.update(1, rate)
	b.pathSampled, b.filled = true, true
	b.mode, b.pacingGain, b.cwndGain = bbrDrain, 1/bbrHighGain, bbrHighGain
	fold(b, 4, loss, loss)
	if f := b.lossFactor(); f < 3 {
		t.Fatalf("loss made up for by %.2f; the test wants a path that loses %.0f%% at random", f, loss*100)
	}
	now, delivered := b.minAt, uint64(0)
	for round := 0; round < 5 && b.mode == bbrDrain; round++ {
		inflight := int(b.pacingRate(rtt) * rtt.Seconds()) // a round trip's worth at the pace of drain
		prior := delivered
		delivered += uint64(float64(inflight) * (1 - loss))
		now = now.Add(rtt)
		b.onAck(now, delivered, rateSample{rate: float64(delivered-prior) / rtt.Seconds(), priorDelivered: prior, rtt: rtt}, inflight)
	}
	if b.mode != bbrProbeBW {
		t.Fatalf("still in %v after five round trips of draining (the path's worth %d bytes, made up for by %.2f)", b.mode, b.bdp(), b.lossFactor())
	}
	// With nothing lost the mark is where it was: the path's worth.
	c := newBBR(1200)
	c.minRTT, c.minAt = rtt, now
	c.bw.update(1, rate)
	c.pathSampled, c.filled = true, true
	c.mode, c.pacingGain, c.cwndGain = bbrDrain, 1/bbrHighGain, bbrHighGain
	c.onAck(now.Add(rtt), 1, rateSample{rate: rate, rtt: rtt}, c.bdp()+1200)
	if c.mode != bbrDrain {
		t.Fatal("drain ended with more in flight than the path holds, and nothing lost")
	}
	c.onAck(now.Add(2*rtt), 2, rateSample{rate: rate, priorDelivered: 1, rtt: rtt}, c.bdp())
	if c.mode != bbrProbeBW {
		t.Fatalf("drain did not end at the path's worth in flight: %v", c.mode)
	}
}
