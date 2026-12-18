// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"math/rand"
	"time"
)

// bbr decides how fast a connection sends, after BBR (Cardwell et al., 2016):
// it models the path as a bottleneck rate and a minimum round trip, measured
// from the rate at which packets are delivered, and paces at a gain over that
// rate. Loss is not the signal; on a path that drops at random, which loses a
// share of every rate alike, that is what keeps it from slowing down.
type bbr struct {
	mss      int
	initCwnd int

	mode       bbrMode
	pacingGain float64
	cwndGain   float64

	bw     maxFilter // bytes per second, over the last bwRounds rounds
	minRTT time.Duration
	minAt  time.Time

	round         uint64
	nextRoundAt   uint64 // delivered bytes that end the current round
	fullBw        float64
	fullBwRounds  int
	filled        bool
	pathSampled   bool // the estimate holds a sample that was not application-limited
	cycleIdx      int
	cycleAt       time.Time
	probeStartBw  float64 // bw when the current ProbeBW probe-up phase began
	probeStreak   int     // consecutive successful probe-up rounds
	probeLost     float64 // bytes lost during the current ProbeBW probe-up round
	probeRTTUntil time.Time
	probeRTTFrom  uint64 // the round its time began in
	rng           *rand.Rand

	// Startup ends early when the round trip grows: a queue is building, and
	// what startup sends beyond it would overflow the bottleneck's buffer.
	roundMinRTT     time.Duration // the shortest sample of the round under way
	lastRoundMinRTT time.Duration // shortest sample of the round that just ended
	inflatedRound   int           // consecutive rounds whose shortest sample showed a queue
	hold          bool          // a Careful Resume jump is being validated: startup's exits wait
	ceiling       float64       // after a validated jump: the remembered rate, where startup stops

	// Loss that does not depend on the sending rate is the path's, not a queue's
	// (fate, below): the rate is raised to make up for it.
	fate       [3]phaseFate // by the gain a packet was sent under: below 1, 1, above 1
	lossDown   float64      // loss of packets sent while draining (below the estimate): EWMA
	lossUp     float64      // and of those sent while cruising at it
	fateRuns   int          // samples of the draining loss folded in
	cruiseRuns int          // and of the cruising loss
	congested  bool         // loss rose with the rate when last folded

	// Startup that has overrun a limiter (overrun, below): what became of
	// every packet in the round under way, what the last two rounds that
	// ended delivered, and how many rounds running lost more than they
	// delivered.
	roundFate  phaseFate
	roundAt    time.Time // when the round under way began
	lastRound  float64   // bytes per second the round that ended last delivered
	prevRound  float64   // and the one before it
	lossRounds int
}

// phaseFate counts the bytes sent under one gain that arrived and were lost.
type phaseFate struct{ delivered, lost float64 }

type bbrMode int

const (
	bbrStartup bbrMode = iota
	bbrDrain
	bbrProbeBW
	bbrProbeRTT
)

const (
	bbrHighGain   = 2.885 // 2/ln 2: the gain that doubles the rate each round
	maxRandomLoss = 0.40  // the most random loss the rate makes up for (1.67x max; still 1.0x when congested)
	// A round that loses more than it delivers, of this many packets at
	// least, is beyond any loss the rate makes up for; startup is over its
	// path when lossRoundsOver such rounds running delivered alike.
	lossRoundPackets = 32
	lossRoundsOver   = 2
	alikeShare       = 0.6
	startupQueueRTT  = 1.25 // a round's shortest sample this far over the minimum shows a queue
	// After a round that shows a queue, startup grows at a quarter of its rate
	// (HyStart++'s conservative slow start, RFC 9406): a queue that then
	// subsides was noise, and full growth resumes; one that lasts startupQueueRounds
	// rounds ends startup.
	cssGain            = 1 + (bbrHighGain-1)/4
	startupQueueRounds = 3
	bwRounds           = 10
	minRTTWindow       = 10 * time.Second
	probeRTTTime       = 200 * time.Millisecond
	minCwndPackets     = 4
	initCwndPackets    = 32
)

func (m bbrMode) String() string {
	switch m {
	case bbrStartup:
		return "startup"
	case bbrDrain:
		return "drain"
	case bbrProbeBW:
		return "probe-bw"
	case bbrProbeRTT:
		return "probe-rtt"
	}
	return "?"
}

var probeBWGains = [8]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

func newBBR(mss int) *bbr {
	b := &bbr{mss: mss, initCwnd: initCwndPackets * mss, rng: rand.New(rand.NewSource(time.Now().UnixNano()))}
	b.enterStartup()
	return b
}

func (b *bbr) enterStartup() {
	b.mode, b.pacingGain, b.cwndGain = bbrStartup, bbrHighGain, bbrHighGain
}

// rateSample is what one ACK says about delivery.
type rateSample struct {
	rate           float64 // bytes per second; 0 when no sample
	priorDelivered uint64  // delivered when the newest acknowledged packet was sent
	appLimited     bool
	rtt            time.Duration // 0 when none
}

// onAck folds in an ACK: delivered is the connection's delivered bytes after it,
// inflight the bytes still unacknowledged.
func (b *bbr) onAck(now time.Time, delivered uint64, rs rateSample, inflight int) {
	if rs.rtt > 0 && (b.roundMinRTT == 0 || rs.rtt < b.roundMinRTT) {
		b.roundMinRTT = rs.rtt
	}
	if rs.priorDelivered >= b.nextRoundAt {
		b.round++
		b.nextRoundAt = delivered
		b.checkFullPipe(rs)
		b.checkStartupQueue(rs, b.roundFate.delivered)
		b.lastRoundMinRTT = b.roundMinRTT
		b.roundMinRTT = 0
		f := b.roundFate
		b.prevRound, b.lastRound = b.lastRound, 0
		if d := now.Sub(b.roundAt); !b.roundAt.IsZero() && d > 0 {
			b.lastRound = f.delivered / d.Seconds()
		}
		if f.delivered+f.lost >= float64(lossRoundPackets*b.mss) && f.lost > f.delivered {
			b.lossRounds++
		} else {
			b.lossRounds = 0 // a round that says too little says nothing, of the rounds before it either
		}
		b.roundFate, b.roundAt = phaseFate{}, now
		b.overrun()
	}
	if rs.rate > 0 && (!rs.appLimited || rs.rate > b.bw.get()) {
		b.bw.update(b.round, rs.rate)
		b.pathSampled = b.pathSampled || !rs.appLimited
	}
	prevMinRTT := b.minRTT
	minRTTExpired := b.minRTT > 0 && !b.minAt.IsZero() && now.Sub(b.minAt) > minRTTWindow
	if rs.rtt > 0 && (b.minRTT == 0 || rs.rtt <= b.minRTT || minRTTExpired) {
		b.minRTT, b.minAt = rs.rtt, now
	}
	wasProbeRTT := b.mode == bbrProbeRTT
	switch b.mode {
	case bbrStartup:
		if b.filled {
			b.mode, b.pacingGain, b.cwndGain = bbrDrain, 1/bbrHighGain, bbrHighGain
		}
	case bbrDrain:
		if inflight <= b.bdp() {
			b.enterProbeBW(now)
		}
	case bbrProbeBW:
		b.advanceCycle(now, inflight)
	case bbrProbeRTT:
		// Its time counts from when what is in flight is down to its window,
		// and it ends that time and a round later. (Counted from four
		// packets in flight, as when that was its window: with the window at
		// half the path's worth a sender with data never got there. And the
		// round was looked for after the round count above had moved its
		// mark, where it could not be found. Either way ProbeRTT, once
		// entered, kept a sender at half its window for good -- seen as a
		// stream sent at a twentieth of the path's rate whose records, after
		// ten seconds, arrived 800 ms late.)
		if b.probeRTTUntil.IsZero() && inflight <= b.cwnd() {
			b.probeRTTUntil = now.Add(probeRTTTime)
			b.probeRTTFrom = b.round
		} else if !b.probeRTTUntil.IsZero() && b.round > b.probeRTTFrom && now.After(b.probeRTTUntil) {
			b.minAt = now
			if b.filled {
				b.enterProbeBW(now)
			} else {
				b.enterStartup()
			}
		}
	}
	if !wasProbeRTT && b.mode != bbrProbeRTT && minRTTExpired && (rs.rtt == 0 || rs.rtt > prevMinRTT) {
		b.mode, b.pacingGain, b.cwndGain = bbrProbeRTT, 1, 1
		b.probeRTTUntil = time.Time{}
	}
}

// checkStartupQueue ends startup after startupQueueRounds rounds in a row
// whose every round trip shows a queue: the pipe is full, whatever the rate
// samples still say. Random loss leaves round trips alone, so unlike a
// loss-based exit this does not end startup early on a path that merely drops
// packets. Application-limited / tiny idle rounds (e.g. mobile 5G baseband
// jitter on keepalives before a transfer starts) never end startup, because
// the sender is not filling a queue of its own.
func (b *bbr) checkStartupQueue(rs rateSample, roundDelivered float64) {
	if b.mode != bbrStartup || b.filled || b.hold || b.minRTT == 0 || b.roundMinRTT == 0 {
		return
	}
	if rs.appLimited || roundDelivered < float64(minCwndPackets*b.mss) {
		b.inflatedRound = 0
		b.pacingGain = bbrHighGain
		return
	}
	limit := time.Duration(float64(b.minRTT)*startupQueueRTT) + 2*time.Millisecond
	if b.roundMinRTT > limit {
		b.inflatedRound++
	} else {
		b.inflatedRound = 0
	}
	switch {
	case b.inflatedRound >= startupQueueRounds:
		b.filled = true
	case b.inflatedRound > 0:
		b.pacingGain = cssGain
	default:
		b.pacingGain = bbrHighGain
	}
}

// phase is the bucket a packet sent now falls in, for fate. appLimited says
// the sender had no more to send: it is not filling the pipe, so it builds no
// queue of its own, and what of its packets is lost the path lost.
// phaseUncounted is the bucket of packets whose fate says nothing of the
// path's loss.
const phaseUncounted = 3

func (b *bbr) phase(appLimited bool) uint8 {
	switch {
	case appLimited:
		return 0
	case b.mode == bbrDrain:
		return 0 // emptying the queue startup built: what is lost now, the path lost
	case b.mode != bbrProbeBW:
		return phaseUncounted // startup, ProbeRTT
	case b.pacingGain < 1:
		return 0
	case b.pacingGain > 1:
		return 2
	}
	return 1
}

// fateOf records what became of a packet sent in phase: delivered or lost.
func (b *bbr) fateOf(phase uint8, bytes int, lost bool) {
	if lost {
		b.roundFate.lost += float64(bytes)
		if b.mode == bbrProbeBW && b.pacingGain > 1 {
			b.probeLost += float64(bytes)
		}
	} else {
		b.roundFate.delivered += float64(bytes)
	}
	if phase > 2 {
		return
	}
	if lost {
		b.fate[phase].lost += float64(bytes)
	} else {
		b.fate[phase].delivered += float64(bytes)
	}
	b.foldFate()
}

// unrecordLoss rolls back bytes previously counted as lost when a reordered
// packet is acknowledged after all, preventing spurious loss from tripping
// overdriven/congested or aborting ProbeBW upward probing.
func (b *bbr) unrecordLoss(phase uint8, bytes int) {
	if bytes <= 0 {
		return
	}
	fb := float64(bytes)
	if b.roundFate.lost > 0 {
		d := min(b.roundFate.lost, fb)
		b.roundFate.lost -= d
		b.roundFate.delivered += d
	}
	if b.probeLost > 0 {
		b.probeLost = max(0, b.probeLost-fb)
	}
	if phase > 2 {
		return
	}
	taken := min(b.fate[phase].lost, fb)
	b.fate[phase].lost -= taken
	b.fate[phase].delivered += taken
	if rem := fb - taken; rem > 0 {
		// Part or all of this spurious loss had already folded into lossDown/lossUp.
		minBytes := float64(min(max(64<<10, b.bdp()/2), 512<<10))
		delta := rem / minBytes
		switch phase {
		case 0:
			if b.fateRuns > 0 {
				w := 0.25
				if b.fateRuns == 1 {
					w = 1.0
				}
				b.lossDown = max(0, b.lossDown-delta*w)
			}
		case 1:
			if b.cruiseRuns > 0 {
				w := 0.25
				if b.cruiseRuns == 1 {
					w = 1.0
				}
				b.lossUp = max(0, b.lossUp-delta*w)
			}
		}
	}
	b.foldFate()
}

// foldFate turns the counts into the loss estimates, each bucket as soon as
// it holds enough to say something. Packets sent while draining, or while the
// application had no more to send, went into a queue that was emptying or
// that the sender was not filling: what of them is lost, the path lost.
// Packets sent while cruising go out at the rate meant to fill the bottleneck
// exactly, the loss made up for included; when they are lost markedly more
// often, that rate overdrives something -- a queue overflowing, a policer,
// loss that is not random after all -- and nothing is made up for until it
// stops. (The probe above the rate is left out: there, a queue overflowing is
// how the ceiling is found.)
func (b *bbr) foldFate() {
	// Scale the folding bucket with BDP (64 KiB floor, 512 KiB cap) so high-rate
	// paths (~50-200 Mbit/s) average across ~0.5 RTT instead of 5 ms micro-bursts
	// that falsely trip `congested` on bursty WAN/cellular random loss.
	minBytes := float64(min(max(64<<10, b.bdp()/2), 512<<10))
	if d := b.fate[0]; d.delivered+d.lost >= minBytes {
		ld := d.lost / (d.delivered + d.lost)
		if b.fateRuns == 0 {
			b.lossDown = ld
		} else {
			b.lossDown += (ld - b.lossDown) / 4
		}
		b.fateRuns++
		b.fate[0] = phaseFate{}
	}
	if u := b.fate[1]; u.delivered+u.lost >= minBytes {
		lu := u.lost / (u.delivered + u.lost)
		if b.cruiseRuns == 0 {
			b.lossUp = lu
		} else {
			b.lossUp += (lu - b.lossUp) / 4
		}
		b.cruiseRuns++
		b.fate[1] = phaseFate{}
	}
	b.fate[2] = phaseFate{}
	b.congested = b.cruiseRuns > 0 && b.fateRuns > 0 && b.lossUp > b.lossDown+max(0.02, b.lossDown/2)
}

// overrun ends a startup that has run over its path. The estimate is the
// highest rate the last ten rounds measured, which on a path with a queue is
// what the path carries. Behind a limiter that queues nothing -- it passes a
// rate, lets through at once what went unused before, and drops the rest --
// it is the rate of that burst, several times the limiter's, and startup's
// own rule (no growth for three rounds) leaves it standing: for ten rounds
// after, four packets in five were sent to be dropped.
//
// Loss alone does not say so: on the paths this is for it is the path's own,
// and it comes and goes. What says so is that more is sent and no more
// arrives. Startup doubles what it sends each round, and on a path that loses
// at random what arrives doubles with it; rounds that lose more than they
// deliver and deliver alike are a path that passes a rate and no more.
// Startup is then over, and the estimate is what those rounds delivered.
func (b *bbr) overrun() {
	if b.mode != bbrStartup || b.hold || b.lossRounds < lossRoundsOver {
		return
	}
	hi, lo := max(b.lastRound, b.prevRound), min(b.lastRound, b.prevRound)
	if lo <= 0 || lo < alikeShare*hi {
		return // the rounds did not deliver alike: a stretch of loss, or the burst still ending
	}
	if hi < b.bw.get() {
		b.bw.reset(b.round, hi)
	}
	b.filled = true
}

// lossFactor is how much more than the estimated rate to send so that the
// estimate arrives: 1/(1-p) for the random loss p, or 1 when loss looks
// congestive or is not yet measured.
func (b *bbr) lossFactor() float64 {
	if b.fateRuns < 1 || b.congested {
		return 1
	}
	p := min(b.lossDown, maxRandomLoss)
	return 1 / (1 - p)
}

func (b *bbr) checkFullPipe(rs rateSample) {
	if b.filled || b.hold || rs.appLimited {
		return
	}
	if b.ceiling > 0 && b.bw.get() >= crCeiling*b.ceiling {
		// Back at the rate this path carried last time: the pipe is as full as
		// it was then, and going on doubling would only overflow its queue.
		// ProbeBW goes on looking above it, a quarter at a time.
		b.filled = true
		return
	}
	if bw := b.bw.get(); bw >= b.fullBw*1.25 {
		b.fullBw, b.fullBwRounds = bw, 0
		return
	}
	b.fullBwRounds++
	if b.fullBwRounds >= 3 {
		b.filled = true
	}
}

func (b *bbr) enterProbeBW(now time.Time) {
	b.mode, b.cwndGain = bbrProbeBW, 2
	// Cruise 1-3 RTTs (indices 5..7) to fold initial fate samples before the first
	// upward probe, rather than waiting up to 6 RTTs after an early startup exit.
	b.cycleIdx = 5 + b.rng.Intn(3)
	b.pacingGain = probeBWGains[b.cycleIdx]
	b.probeStartBw = 0
	b.probeStreak = 0
	b.probeLost = 0
	b.cycleAt = now
}

func (b *bbr) advanceCycle(now time.Time, inflight int) {
	elapsed := now.Sub(b.cycleAt) > b.minRTT
	switch {
	case b.pacingGain > 1:
		if !elapsed || inflight < b.bdpGain(b.pacingGain) {
			return
		}
		// Bounded PROBE_UP continuation: if probing at 1.25x uncovered >=15% more
		// bandwidth with zero loss in the probe round, no congestion, and no
		// growing queue, allow up to 3 consecutive 1.25x probe rounds (cwndGain=2)
		// without escalating to 1.5x/2.5x overshoot that floods bottleneck buffers.
		rttSample := b.roundMinRTT
		if rttSample == 0 {
			rttSample = b.lastRoundMinRTT
		}
		queueOK := b.minRTT == 0 || rttSample == 0 ||
			rttSample <= time.Duration(float64(b.minRTT)*startupQueueRTT)+2*time.Millisecond
		if !b.congested && queueOK && b.probeLost == 0 && b.roundFate.lost == 0 &&
			b.probeStartBw > 0 && b.bw.get() >= b.probeStartBw*1.15 && b.probeStreak < 3 {
			b.probeStreak++
			b.probeStartBw = b.bw.get()
			b.probeLost = 0
			b.pacingGain = 1.25
			b.cwndGain = 2
			b.cycleAt = now
			return
		}
		b.probeStreak = 0
		b.probeStartBw = 0
		b.probeLost = 0
		b.cwndGain = 2
	case b.pacingGain < 1:
		if !elapsed && inflight > b.bdp() {
			return
		}
	default:
		if !elapsed {
			return
		}
	}
	b.cycleIdx = (b.cycleIdx + 1) % len(probeBWGains)
	b.pacingGain = probeBWGains[b.cycleIdx]
	b.cwndGain = 2
	if b.cycleIdx == 0 {
		b.probeStartBw = b.bw.get()
		b.probeStreak = 0
		b.probeLost = 0
	}
	b.cycleAt = now
}

func (b *bbr) bdp() int { return b.bdpGain(1) }

func (b *bbr) bdpGain(g float64) int {
	bw := b.bw.get()
	if bw == 0 || b.minRTT == 0 {
		return b.initCwnd
	}
	return int(g * bw * b.minRTT.Seconds())
}

// cwnd is how many bytes may be in flight.
func (b *bbr) cwnd() int {
	if b.mode == bbrProbeRTT {
		// Half the path's worth, as BBRv2 does: enough to drain the queue so the
		// minimum shows, without the near-stop of a window of four packets.
		return max(minCwndPackets*b.mss, b.bdpGain(0.5))
	}
	w := int(float64(b.bdpGain(b.cwndGain))*b.lossFactor()) + 3*b.mss
	if b.bw.get() == 0 || (!b.pathSampled && w < b.initCwnd) {
		// An estimate made only of application-limited samples says how
		// fast the sender was, not the path: until one sample has measured
		// the path, the window does not fall below the initial one. The
		// first sample can come from a packet or two sent with nothing
		// behind them -- a few hundred bytes a second -- and the window it
		// gave, the minimum, held datagrams sent right after for a round
		// trip, where the 50 ms they may wait ran out. (Holding it there
		// until the pipe was seen full instead overflowed a path whose
		// window and queue hold less than the initial window, all through
		// startup.)
		w = b.initCwnd
	}
	if min := minCwndPackets * b.mss; w < min {
		w = min
	}
	return w
}

// pacingRate is bytes per second; srtt is used until the path's rate is known.
// It never falls below the smallest window per round trip: an estimate gone
// wrong (too low) is then still corrected by what the next round delivers,
// where pacing at it would starve the samples that could correct it.
func (b *bbr) pacingRate(srtt time.Duration) float64 {
	if srtt <= 0 {
		srtt = 100 * time.Millisecond
	}
	floor := float64(minCwndPackets*b.mss) / srtt.Seconds()
	initial := b.pacingGain * float64(b.initCwnd) / srtt.Seconds()
	if bw := b.bw.get(); bw > 0 {
		if !b.filled {
			// Until the pipe has been seen full the rate only rises, as
			// Linux's BBR has it: a first sample from a packet or two sent
			// with nothing behind them would otherwise set it to a few kB/s,
			// and what came next -- datagrams at 8 Mbit/s on a 40 Mbit/s
			// path -- waited behind it and was dropped.
			floor = max(floor, initial)
		}
		return max(b.pacingGain*bw*b.lossFactor(), floor)
	}
	return max(initial, floor)
}

// maxFilter keeps the highest value seen over the last bwRounds rounds. The
// answer is kept, not worked out on every read: the window and the pacing
// read it for every packet.
type maxFilter struct {
	slots [bwRounds]struct {
		round uint64
		v     float64
		set   bool
	}
	max float64
}

func (f *maxFilter) update(round uint64, v float64) {
	s := &f.slots[round%bwRounds]
	if !s.set || s.round != round {
		s.round, s.v, s.set = round, v, true
	} else if v > s.v {
		s.v = v
	}
	f.max = 0
	for _, s := range f.slots {
		if s.set && round-s.round < bwRounds && s.v > f.max {
			f.max = s.v
		}
	}
}

func (f *maxFilter) get() float64 { return f.max }

// reset forgets what was measured and starts again from v.
func (f *maxFilter) reset(round uint64, v float64) {
	*f = maxFilter{}
	f.update(round, v)
}
