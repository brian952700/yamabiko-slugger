// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import "time"

// Careful Resume (RFC 9959). A connection over a path that an earlier one
// measured need not find the path's rate again from the initial window, one
// doubling a round trip: on a 230 ms path losing a fifth of its packets that
// took the first two seconds of every transfer. It starts near the rate it was
// told of instead -- carefully:
//
//   - Reconnaissance: it starts as any connection does, until it has a round
//     trip sample and more to send than the initial window allows. A round trip
//     outside half to twice the remembered one says the path is another: the
//     memory is not used.
//   - Unvalidated: for one round trip it paces at half the remembered rate
//     (RFC 9959's jump to half the saved window), the random loss it was told
//     of made up for.
//   - Validating: when what it sent unvalidated has been acknowledged or found
//     lost, it judges it. Loss well above the remembered random loss, or round
//     trips that grew a queue, mean the path cannot carry that: it retreats to
//     half of what was delivered and starts over from there (RFC 9959's safe
//     retreat). Otherwise it goes on probing upward from where it is, as
//     startup does, and the plateau or queue that ends startup ends it.
//
// What is remembered, and where, is the caller's: the relay server keeps it per
// client address (relay/streams.go).

// Resume is what an earlier connection measured of the path.
type Resume struct {
	Bandwidth float64       // bytes per second delivered
	MinRTT    time.Duration // the shortest round trip
	Loss      float64       // random loss, 0..1; 0 when it was not measured
	// Seen is the share of its packets the earlier connection lost towards
	// its end, whatever lost them. The jump is judged against it: a
	// connection that ended before it had told the path's own loss from the
	// rest remembers no random loss, and judged against none, a jump on a
	// path that loses a fifth of everything retreated every time.
	Seen float64
}

type crState uint8

const (
	crOff crState = iota
	crRecon
	crUnvalidated
	crValidating
	crDone
)

// careful is a connection's Careful Resume state; the loop owns it.
type careful struct {
	state    crState
	hint     Resume
	until    time.Time // the unvalidated round trip ends
	lastPN   uint64    // the last packet sent unvalidated
	sent     float64   // bytes sent unvalidated
	fate     phaseFate // what became of them
	maxRTT   time.Duration
	outcome  string // for Dump and Stats: "jumped", "retreated", "not used: ..."
	jumpedAt time.Time
}

const (
	crRTTLow       = 0.5 // a round trip below this share of the remembered one: another path
	crRTTHigh      = 2.0 // or above this multiple
	crQueueRTT     = 1.5 // validating round trips this far over the minimum grew a queue
	crExcessLoss   = 0.05
	crPhase        = 4 // the fate bucket of packets sent unvalidated
	crRetreatShare = 0.5
	crCeiling      = 0.9 // a validated jump's startup ends at this share of the remembered rate
)

// crStart arms Careful Resume with what the caller remembers.
func (c *Conn) crStart(r *Resume) {
	if r == nil || r.Bandwidth <= 0 || r.MinRTT <= 0 {
		return
	}
	c.cr = careful{state: crRecon, hint: *r, outcome: "waiting"}
	c.loss.remember(max(r.Seen, r.Loss))
}

// crCheck moves Careful Resume along; the loop calls it at the start of each
// turn, after backlog is counted.
func (c *Conn) crCheck(now time.Time) {
	cr := &c.cr
	switch cr.state {
	case crRecon:
		if c.minRTT == 0 || c.backlog <= uint64(c.cc.initCwnd) {
			return // no round trip yet, or no more to send than the start allows anyway
		}
		lo := time.Duration(float64(cr.hint.MinRTT) * crRTTLow)
		hi := time.Duration(float64(cr.hint.MinRTT) * crRTTHigh)
		if c.minRTT < lo || c.minRTT > hi {
			cr.state, cr.outcome = crDone, "not used: the round trip differs"
			return
		}
		if initRate := float64(c.cc.initCwnd) / c.minRTT.Seconds(); crRetreatShare*cr.hint.Bandwidth <= initRate {
			cr.state, cr.outcome = crDone, "not used: remembered rate below initial window"
			return
		}
		c.cc.jump(cr.hint, c.minRTT, now)
		cr.state, cr.until, cr.jumpedAt, cr.outcome = crUnvalidated, now.Add(c.minRTT), now, "jumped"
	case crUnvalidated:
		if !now.Before(cr.until) {
			cr.state, cr.lastPN = crValidating, c.pn
		}
	}
}

// crSent counts a packet sent unvalidated; crPhaseNow says which fate
// bucket it goes in.
func (c *Conn) crPhaseNow(limited bool) uint8 {
	if c.cr.state == crUnvalidated {
		return crPhase
	}
	return c.cc.phase(limited)
}

// crFate records what became of a packet sent unvalidated -- so much of it
// delivered, so much lost, as its share of what a report settled -- and,
// once all of them are accounted for, judges the jump.
func (c *Conn) crFate(p *sentPacket, delivered, lost float64) {
	cr := &c.cr
	if p.phase != crPhase {
		return
	}
	cr.fate.lost += lost
	cr.fate.delivered += delivered
	c.crJudge()
}

// crJudge judges the jump once every packet sent unvalidated is accounted
// for.
func (c *Conn) crJudge() {
	cr := &c.cr
	if cr.state != crValidating || cr.fate.lost+cr.fate.delivered < cr.sent-0.5 || cr.fate.lost+cr.fate.delivered == 0 {
		return
	}
	loss := cr.fate.lost / (cr.fate.lost + cr.fate.delivered)
	queue := c.minRTT > 0 && cr.maxRTT > time.Duration(float64(c.minRTT)*crQueueRTT)+10*time.Millisecond
	usual := max(cr.hint.Loss, cr.hint.Seen)
	if loss > usual+max(crExcessLoss, usual/2) || queue {
		c.cc.retreat(crRetreatShare * cr.fate.delivered / max(cr.until.Sub(cr.jumpedAt), c.minRTT).Seconds())
		cr.outcome = "retreated"
	} else {
		// Soft-gain Startup convergence: pass the remembered bandwidth so BBR
		// tapers Startup to cssGain/cwndGain=2 near crCeiling*hint without
		// hard-setting filled=true (allowing halved/quartered CGNAT memories
		// to continue exponential probing up to the true bottleneck).
		c.cc.resumeStartup(cr.hint.Bandwidth)
		cr.outcome = "validated"
	}
	cr.state = crDone
}

// crRTT notes a round trip sample while the jump is being validated.
func (c *Conn) crRTT(rtt time.Duration) {
	if c.cr.state == crUnvalidated || c.cr.state == crValidating {
		c.cr.maxRTT = max(c.cr.maxRTT, rtt)
	}
}

// jump starts the controller at half the remembered rate, its random loss
// made up for, pacing at that rate (gain 1) for the unvalidated round trip.
func (b *bbr) jump(r Resume, rtt time.Duration, now time.Time) {
	b.bw.update(b.round, crRetreatShare*r.Bandwidth)
	if b.minRTT == 0 || rtt < b.minRTT {
		b.minRTT, b.minAt = rtt, now
	} else if b.minAt.IsZero() {
		b.minAt = now
	}
	if r.Loss > 0 && b.fateRuns == 0 {
		b.lossDown, b.fateRuns = r.Loss, 1
	}
	b.mode, b.pacingGain, b.cwndGain = bbrStartup, 1, 2
	b.hold = true
}

// resumeStartup goes on from a validated jump probing upward, as startup does.
func (b *bbr) resumeStartup(ceiling float64) {
	b.mode, b.pacingGain, b.cwndGain = bbrStartup, bbrHighGain, bbrHighGain
	b.fullBw, b.fullBwRounds, b.inflatedRound, b.hold = 0, 0, 0, false
	b.ceiling = ceiling
}

// retreat drops what the jump assumed and starts over from rate.
func (b *bbr) retreat(rate float64) {
	b.bw = maxFilter{}
	if rate > 0 {
		b.bw.update(b.round, rate)
	}
	b.enterStartup()
	b.fullBw, b.fullBwRounds, b.inflatedRound, b.filled, b.hold = 0, 0, 0, false, false
	b.ceiling = 0
}
