// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/cc"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
)

// Several paths under one session.
//
// A path is one flow on the network: for a client with several sockets, each
// socket's address pair. Routers spread flows over parallel links by hashing
// those addresses, so two sockets of one client to one server can cross
// different links, lose differently, and take different times. A link numbers
// its paths; a packet says in its header which it was sent on, and each end
// measures every path it sends on from the other end's reports (cc.Estimator).
//
// Each end chooses for its own sending. Traffic goes round the active paths in
// turn: the measured path that loses least, and every other that loses within a
// margin of it and is not much slower. The rest are kept measured with
// keepalives, so a path that improves is seen to, and one that dies is seen to.
//
// The two ways of a flow have nothing to do with each other: the routers that
// carry it back are others, and hash it anew. (Measured on a real path, sixteen
// and twenty-four pairs of ports: nothing lost on the way out of any, 17 to
// 26 % on the way back, by the pair, the same for minutes.) So a path is
// judged by the way this end sends on it and no other: its loss as the peer
// reports it, and its delay on the way out, not its round trip. The peer may
// well carry its own traffic on other paths than this end does.
//
// A session whose client looks for better flows (the relay's explorer) says
// how many paths may carry traffic, and holds one more than carry it: a fresh
// flow on trial. Then the choice is not every path that is good enough but the
// best few, and a path on trial takes the place of one of them only once it
// has been measured well and is clearly better.
const (
	// A path joins the active ones when its loss is within this of the best
	// path's -- two points, or a quarter of the best's own loss if that is more --
	// and stays until it is past twice that. Below the margin the difference is
	// not worth the traffic's reordering; the wider band for leaving keeps a path
	// at the edge from being switched in and out.
	lossMarginAbs = 0.02
	lossMarginRel = 0.25

	// A path much slower than the best one would put its share of the packets
	// behind everyone else's. It joins if its shortest round trip is within
	// rttJoin of the best path's and stays within rttStay.
	rttJoin = 15 * time.Millisecond
	rttStay = 25 * time.Millisecond

	// A path sent on this many times with no report back for deadAfter is dead
	// until one comes.
	deadPackets = 20
	deadAfter   = time.Second
	// Reports are lost as anything is, on the way back, which is not the way
	// this end sends: a path may be the best there is one way and lose three
	// in ten the other. An end reports at least every ReportEvery on a path
	// it is sent on, so at that loss four reports in a row are lost once in a
	// hundred seconds, and a path dead by the clock alone would be a good one
	// put down every two minutes. The silence that makes a path dead is
	// therefore as long as the loss of the way back -- which this end sees
	// arrive (cc.Tally) -- would explain once in deadChance, and deadAfter at
	// the least. Beyond lossInMost the way back says nothing either way.
	ReportEvery = 250 * time.Millisecond
	deadChance  = 1e-6
	lossInMost  = 0.75

	// How often a path that carries none of the traffic is sent a keepalive: while
	// the link is carrying traffic, so that its loss is known when it is wanted;
	// when it is not; and when the path is dead.
	probeBusy = 100 * time.Millisecond
	probeIdle = 5 * time.Second
	probeDead = time.Second
	// A path not measured yet is sent them faster, so that it is, in a second or
	// two rather than ten.
	probeNew = 10 * time.Millisecond
	// The caller comes round every ten milliseconds or so, a moment early as
	// often as late: a keepalive due within this is sent now, or a path sent
	// one every round would get one every other.
	probeSlack = 3 * time.Millisecond

	// A path that carries none of the traffic is measured by keepalives alone, a
	// few hundred of them: its loss figure is good to a couple of points, which is
	// the size of the margin. So a path is compared by the low end of what its
	// loss may be -- the figure less this many standard errors -- and one that may
	// be as good as the best is let in. With traffic on it the figure sharpens,
	// and it stays or goes on what it really is.
	joinDoubt = 1.5

	// A path's loss is not compared at all on fewer packets than this.
	joinSamples = 60

	// A path is judged -- measured well enough to take another's place, or to
	// be given up -- on this many: at a fifth lost, good to a point and a
	// half. Until it has been, once, it is sent keepalives as a new path is,
	// a hundred a second: some ten seconds.
	judgeSamples = 800

	// The link counts as carrying traffic for this long after an application
	// datagram, sent or received.
	busyFor = 2 * time.Second

	// The active paths are chosen again this often.
	evalEvery      = 250 * time.Millisecond
	steadyCooldown = 10 * time.Second
)

// PathStat is what a link knows of one path.
type PathStat struct {
	ID     uint8
	Active bool          // carries the session's traffic from this end
	Dead   bool          // sent on, and not heard of
	Loss   float64       // of what this end sent on it; meaningful when Known
	Known  bool          // enough has been sent to say
	Judged bool          // and enough, once, to judge it by
	MinRTT time.Duration // shortest round trip seen; 0 before the first report
	Sent   uint64        // datagrams this end sent on it, not counting its reports
	Recv   uint64        // and received

	// The way back, as this end sees it arrive: what the peer chooses by.
	LossIn   float64 // of what the peer sent on it; meaningful when InKnown
	InOn     float64 // the packets LossIn rests on, as its decay counts them
	InKnown  bool    //
	InJudged bool    // on enough packets to judge it by
	// DataIn is how long before the peer's traffic last arrived at all it
	// last arrived on this path: nothing for a path the peer sends on, and
	// growing for one it has left. Not counted from now: what the peer chose
	// while there was traffic stands while there is none. Negative if never.
	DataIn time.Duration
	Age    time.Duration // since its flow was opened, or exchanged for another
}

// pathSend is the sending side of one path's state. The plain fields are under
// pathSet.mu.
type pathSend struct {
	open      atomic.Bool
	judged    bool          // measured on judgeSamples once since its flow was opened
	quiet     atomic.Int64  // how long without a report makes it dead (quietFor); 0 for deadAfter
	lastProbe time.Time
	ackedSent atomic.Uint64 // sent, when the last report for the path arrived
	// A path taken up for what it lost while it carried nothing is held to
	// that until it has carried enough to say what it loses with the
	// traffic on it (pathSet.load).
	onTrust  bool
	promised float64

	// Of the datagrams that call for a report from the other end (everything but
	// reports themselves):
	sent         atomic.Uint64 // how many were sent on the path
	lastSend     atomic.Int64  // when the last went, unix nanoseconds
	lastDataSend atomic.Int64  // when the last application/stream datagram went, unix nanoseconds
	unackedSince atomic.Int64  // when the first went that no report has followed; 0 if none
}

// pathSet is a link's choice among its paths.
type pathSet struct {
	mu         sync.Mutex
	send       [crypto.MaxPaths]pathSend
	active     atomic.Pointer[[]uint8] // never empty
	steady     atomic.Uint32           // the one path a stream connection's packets keep to (pickSteady)
	steadyAt   time.Time               // when steady last switched (under mu)
	turn       atomic.Uint32
	multi      atomic.Bool  // more than one path is open
	carry      atomic.Int32 // the most paths that carry traffic; 0: every one that is good enough
	judgeOn    atomic.Int32 // packets a path is judged on, in judgeSamples' place (JudgeOn): 0 for that
	heard      [crypto.MaxPaths]atomic.Bool
	lastEval   time.Time
	lastData   atomic.Int64 // unix nanoseconds of the last application datagram
	createdAt  int64        // unix nanoseconds when pathSet was initialized
	quietAfter atomic.Int64 // nanoseconds of data silence after which idle PathProbes stop (0 = off)

	// What carrying the session's traffic costs a path, as it was last seen
	// to: of what a path taken up had delivered with nothing on it, the
	// share it lost with the traffic on it. Behind a limiter every path
	// loses what is sent past the limit and an idle one loses little of it;
	// taken at its word, the idle one took the traffic, lost as much, and
	// was left for the next -- three times in forty seconds on a real path
	// limited to 5 Mbit/s and sent 8. A path that carries nothing is
	// compared as it would be with the traffic on it: what gets through it
	// now, less this share. It was measured at the rate the session then
	// sent at, and counts in proportion while the session sends less. All
	// under mu.
	load     float64
	loadRate float64 // datagrams a second when it was measured
	rate     float64 // and now, over the last evaluations
	rateSent uint64
	rateAt   time.Time
}

func (ps *pathSet) init() {
	ps.send[0].open.Store(true)
	ps.createdAt = time.Now().UnixNano()
	first := []uint8{0}
	ps.active.Store(&first)
}

// judge is how many packets a path is judged on.
func (ps *pathSet) judge() float64 {
	if n := ps.judgeOn.Load(); n > 0 {
		return float64(n)
	}
	return judgeSamples
}

// JudgeOn sets how many packets a path is judged on, in judgeSamples' place:
// for tests, which cannot wait ten seconds for each path they try.
func (l *Link) JudgeOn(n int) { l.ps.judgeOn.Store(int32(n)) }

// watched says that what crosses each path is to be kept track of: there is
// more than one, or there may come to be (Carry).
func (ps *pathSet) watched() bool { return ps.multi.Load() || ps.carry.Load() > 0 }

// pick is the path the next datagram of the session's traffic goes on.
func (ps *pathSet) pick() uint8 {
	a := *ps.active.Load()
	if len(a) == 1 {
		return a[0]
	}
	return a[int(ps.turn.Add(1))%len(a)]
}

// pickSteady is the path a stream connection's packets go on: one, not each
// active path in turn. A stream connection has one congestion controller and
// one round trip: spread over paths of different delay, its packets arrived
// out of their order and took its measures with them -- over four source
// ports of a real path, 220 to 234 ms apart, it carried half the rate of one
// port and 64 kB responses took 650-710 ms against 290. The path is the best
// measured one, kept while it stays active (steadyLocked).
func (ps *pathSet) pickSteady() uint8 {
	return uint8(ps.steady.Load())
}

// isPathUsable reports whether path is open and not currently declared dead.
// Lock-free so EncodeStreamOn can pin packets on the hot path.
func (ps *pathSet) isPathUsable(path uint8, now time.Time) bool {
	if int(path) >= len(ps.send) {
		return false
	}
	return ps.send[path].open.Load() && !ps.deadLocked(int(path), now)
}

// steadyLocked chooses the steady path again from the candidates and the new
// active set: the one in use while it is still active, else the active one
// that loses least, then has the shortest round trip.
func (ps *pathSet) steadyLocked(cands []candidate, active []uint8) {
	ps.steadyLockedAt(cands, active, time.Time{})
}

func (ps *pathSet) steadyLockedAt(cands []candidate, active []uint8, now time.Time) {
	cur := uint8(ps.steady.Load())
	if isActive(active, cur) {
		return
	}
	curAlive := false
	for _, c := range cands {
		if c.id == cur {
			curAlive = !c.dead
			break
		}
	}
	if curAlive && !now.IsZero() && !ps.steadyAt.IsZero() && now.Sub(ps.steadyAt) < steadyCooldown {
		return
	}
	best, found := active[0], false
	var bc candidate
	for _, c := range cands {
		if !isActive(active, c.id) || !c.known {
			continue
		}
		if !found || c.loss < bc.loss || (c.loss == bc.loss && c.rtt < bc.rtt) {
			best, bc, found = c.id, c, true
		}
	}
	ps.steady.Store(uint32(best))
	if !now.IsZero() {
		ps.steadyAt = now
	}
}

func isActive(active []uint8, id uint8) bool {
	for _, a := range active {
		if a == id {
			return true
		}
	}
	return false
}

// candidate is one path as the choice sees it.
type candidate struct {
	id    uint8
	loss  float64
	n     float64 // packets behind loss
	known bool    // loss is measured
	// rtt is the path's delay: on the way out, as the link gives it (with the
	// constant by which the ends' clocks differ, the same for every path), so
	// only its differences mean anything.
	rtt     time.Duration
	dead    bool
	hasData bool // carried application/stream traffic recently (not keepalive-only)
	judged  bool // measured well enough, once, to take another's place (judgeSamples)
	// onTrust: taken up for what it lost carrying nothing, and not yet
	// measured with the traffic on it: it keeps its place until it is, for
	// what it is being compared with has no traffic on it either.
	onTrust bool
	// since[j] is the path's loss, and the packets it rests on, since path
	// j's flow began (cc.Estimator.LossSince); paired says they are filled in.
	paired bool
	since  [crypto.MaxPaths]struct{ loss, n float64 }
}

// An estimator counts its loss from the beginning of each other path's flow.
var _ [cc.Marks - crypto.MaxPaths]struct{}

// clearlyBetter says that a is a better path to send on than b, beyond what
// chance would show: its loss is less by more than half the margin and two
// standard errors of the difference, or it loses no more and is quicker by
// more than rttJoin. The two are compared over the same time, the time since
// the younger flow of the two began: a path's loss moves by the second, all
// its flows together, and a flow five seconds old that has seen only the
// better of those seconds is not the better flow.
func clearlyBetter(a, b candidate) bool {
	la, na, lb, nb := a.loss, a.n, b.loss, b.n
	if a.paired && b.paired {
		la, na = a.since[b.id].loss, a.since[b.id].n
		lb, nb = b.since[a.id].loss, b.since[a.id].n
	}
	if na < joinSamples || nb < joinSamples {
		return false
	}
	if LessLoss(la, na, lb, nb) {
		return true
	}
	return la <= lb+lossMarginAbs/2 && a.rtt+rttJoin < b.rtt
}

// LessLoss says that a loss of la measured on na packets is less than lb on
// nb beyond what chance would show: by more than half the margin and two
// standard errors of the difference. A path is taken up by it.
func LessLoss(la, na, lb, nb float64) bool {
	return lb-la > lossMarginAbs/2+2*math.Sqrt(la*(1-la)/na+lb*(1-lb)/nb)
}

// atBest is the least the candidate's loss may be, given how little it was
// measured on.
func (c candidate) atBest() float64 {
	if c.n <= 0 {
		return c.loss
	}
	return c.loss - joinDoubt*math.Sqrt(c.loss*(1-c.loss)/c.n)
}

// loaded is the candidate as it would be with the session's traffic on it:
// of what it delivers carrying nothing, the share cost is lost besides.
func (c candidate) loaded(cost float64) candidate {
	c.loss = 1 - (1-c.loss)*(1-cost)
	for j := range c.since {
		c.since[j].loss = 1 - (1-c.since[j].loss)*(1-cost)
	}
	return c
}

// choose is the active paths given what is known of each open one, and which
// are active now. It never returns none. carry is the most it may return, 0
// for no limit; load is what carrying the traffic costs a path
// (pathSet.load).
func choose(cands []candidate, current []uint8, carry int, load float64) []uint8 {
	isCurrent := func(id uint8) bool { return isActive(current, id) }
	var measured []candidate
	for _, c := range cands {
		if c.known && !c.dead {
			measured = append(measured, c)
		}
	}
	if len(measured) == 0 {
		// Nothing to choose by yet: stay on what carries the traffic now, less what
		// has died, or failing that on the first path that has not.
		var keep []uint8
		for _, c := range cands {
			if !c.dead && isCurrent(c.id) {
				keep = append(keep, c.id)
			}
		}
		if len(keep) == 0 {
			for _, c := range cands {
				if !c.dead {
					return []uint8{c.id}
				}
			}
			return append([]uint8(nil), current...) // all dead: nothing better to do than go on trying
		}
		return keep
	}
	sort.Slice(measured, func(i, j int) bool {
		a, b := measured[i], measured[j]
		if a.loss != b.loss {
			return a.loss < b.loss
		}
		if a.rtt != b.rtt {
			return a.rtt < b.rtt
		}
		return a.id < b.id
	})
	best := measured[0]
	margin := lossMarginAbs
	if m := lossMarginRel * best.loss; m > margin {
		margin = m
	}
	if carry > 0 {
		// A path that carries now and is not measured yet -- the session has
		// just begun, or the path's flow was exchanged under it -- keeps its
		// place until it is: nothing is known against it.
		var held []uint8
		for _, c := range cands {
			if !c.known && !c.dead && isCurrent(c.id) && len(held) < carry {
				held = append(held, c.id)
			}
		}
		return chooseFew(measured, held, isCurrent, margin, carry, load)
	}
	var bestData candidate
	hasBestData := false
	for _, c := range measured {
		if c.hasData {
			bestData = c
			hasBestData = true
			break
		}
	}
	dataMargin := lossMarginAbs
	if hasBestData {
		if m := lossMarginRel * bestData.loss; m > dataMargin {
			dataMargin = m
		}
	}
	out := []uint8{best.id}
	for _, c := range measured[1:] {
		ref, refMargin := best, margin
		if c.hasData && isCurrent(c.id) && hasBestData && !best.hasData {
			ref, refMargin = bestData, dataMargin
		}
		lossLimit, rttLimit := refMargin, rttJoin
		if isCurrent(c.id) {
			lossLimit, rttLimit = 2*refMargin, rttStay
		}
		if c.atBest() <= ref.loss+lossLimit && c.rtt <= ref.rtt+rttLimit {
			out = append(out, c.id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// chooseFew is the choice of at most carry paths among the measured ones,
// least loss first; held are the paths that carry now and are not measured,
// which stay and take their places of the carry. The paths that carry now
// stay unless another is clearly better (clearlyBetter), and has been judged:
// to take up a path that only looked better is to put down one that was. A
// path that is merely as good waits its turn. The path that would take a
// place carries nothing, and is compared as it would be carrying (loaded).
func chooseFew(measured []candidate, held []uint8, isCurrent func(uint8) bool, margin float64, carry int, load float64) []uint8 {
	carry -= len(held)
	var kept, rest []candidate
	for _, c := range measured {
		if isCurrent(c.id) {
			kept = append(kept, c)
		} else {
			rest = append(rest, c)
		}
	}
	for len(kept) > carry { // the limit came down: the worst go
		kept = kept[:len(kept)-1]
	}
	for _, c := range rest {
		if len(kept) < carry {
			// Room: as without a limit, a path that may be as good is let in.
			if len(kept) == 0 || (c.atBest() <= kept[0].loss+margin && c.rtt <= kept[0].rtt+rttJoin) {
				kept = append(kept, c)
			}
			continue
		}
		if !c.judged || len(kept) == 0 {
			continue
		}
		out := -1 // the worst of those this path is clearly better than
		for i := range kept {
			if !kept[i].onTrust && clearlyBetter(c.loaded(load), kept[i]) && (out < 0 || kept[i].loss > kept[out].loss ||
				(kept[i].loss == kept[out].loss && kept[i].rtt > kept[out].rtt)) {
				out = i
			}
		}
		if out >= 0 {
			kept[out] = c
		}
	}
	out := append([]uint8(nil), held...)
	for _, c := range kept {
		out = append(out, c.id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// OpenPaths says that this end may send on paths 0 to n-1: for the end that
// made them. The other end opens a path when a packet arrives on it.
func (l *Link) OpenPaths(n int) {
	if n > crypto.MaxPaths {
		n = crypto.MaxPaths
	}
	l.ps.mu.Lock()
	for i := 1; i < n; i++ {
		l.ps.send[i].open.Store(true)
	}
	if n > 1 {
		l.ps.severalLocked()
	}
	l.ps.mu.Unlock()
	if n > 1 {
		l.acksOn.Store(true)
		l.timed.Store(true)
	}
}

// severalLocked is called when a path is opened: the session has, or now comes
// to have, more than one. While it had one, no reports were owed and none
// came, so that a first path that has carried the session for an hour has
// been "sent on and not heard of" all that time and would be taken for dead
// at the first look, and its traffic moved to a path nothing is known of. Its
// count of the unanswered begins when the second path does. Caller holds
// ps.mu.
func (ps *pathSet) severalLocked() {
	if ps.multi.Load() {
		return
	}
	for i := range ps.send {
		s := &ps.send[i]
		s.ackedSent.Store(s.sent.Load())
		s.unackedSince.Store(0)
	}
	ps.multi.Store(true)
}

// Multipath reports whether the session has more than one path.
func (l *Link) Multipath() bool { return l.ps.multi.Load() }

// LastDataTime reports when an application or stream datagram was last sent or
// received on this link (zero time if none has crossed yet).
func (l *Link) LastDataTime() time.Time {
	if ns := l.ps.lastData.Load(); ns != 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

// SetQuietIdle suspends unsolicited server PathProbes once no application/stream
// datagram has crossed the link for at least after (0 disables).
func (l *Link) SetQuietIdle(after time.Duration) {
	if after < 0 {
		after = 0
	}
	l.ps.quietAfter.Store(int64(after))
}

// pathHeard notes a packet that arrived on a path: this end may now answer on
// it.
func (l *Link) pathHeard(path uint8) {
	if path == 0 || l.ps.heard[path].Load() {
		return
	}
	l.ps.mu.Lock()
	l.ps.send[path].open.Store(true)
	l.ps.severalLocked()
	l.ps.mu.Unlock()
	l.ps.heard[path].Store(true)
	l.acksOn.Store(true) // the other end chooses by this end's reports
	l.timed.Store(true)
}

// pathReporting is called when a report for a path has arrived and before it is
// measured: if the path was dead, the report is the first of a new count.
func (l *Link) pathReporting(path uint8, now time.Time) {
	l.ps.mu.Lock()
	wasDead := l.ps.deadLocked(int(path), now)
	l.ps.mu.Unlock()
	if wasDead {
		l.paths[path].est.SkipOutage() // what was sent into the outage is not the path's loss
	}
}

// pathAcked notes a report for a path, once measured, and chooses the active
// paths again if it is time.
func (l *Link) pathAcked(path uint8, now time.Time) {
	ps := &l.ps
	s := &ps.send[path]
	s.ackedSent.Store(s.sent.Load())
	s.unackedSince.Store(0)
	l.evaluatePaths(now)
}

// evaluatePaths chooses the active paths again, at most every evalEvery.
func (l *Link) evaluatePaths(now time.Time) {
	ps := &l.ps
	if !ps.multi.Load() {
		return
	}
	if now.UnixNano()-ps.lastData.Load() >= int64(busyFor) {
		// Nothing of the application's is crossing, so the paths are measured on a
		// keepalive every few seconds: too little to choose by. What was chosen
		// while there was traffic stands until there is traffic again.
		return
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if now.Sub(ps.lastEval) < evalEvery {
		return
	}
	ps.lastEval = now
	l.rmu.Lock()
	for i := range ps.send {
		if ps.send[i].open.Load() {
			// What the way back lost when it was last known stands while it is
			// not: after a pause it is the first reports that would say.
			if lossIn, _, known := l.paths[i].in.Loss(); known {
				ps.send[i].quiet.Store(int64(quietFor(lossIn, true)))
			}
		}
	}
	l.rmu.Unlock()
	nowNS := now.UnixNano()
	current := *ps.active.Load()
	var cands []candidate
	for i := range ps.send {
		if !ps.send[i].open.Load() {
			continue
		}
		ld := ps.send[i].lastDataSend.Load()
		c := candidate{id: uint8(i), dead: ps.deadLocked(i, now), hasData: ld != 0 && nowNS-ld < int64(busyFor)}
		c.loss, c.known = l.paths[i].est.Loss()
		c.n = l.paths[i].est.LossSamples()
		out, timed := l.paths[i].est.Out()
		c.rtt = out
		c.known = c.known && timed && c.n >= joinSamples
		if l.paths[i].est.LossCounted() >= ps.judge() {
			ps.send[i].judged = true
		}
		c.judged, c.onTrust = ps.send[i].judged, ps.send[i].onTrust
		c.paired = true
		for j := range ps.send {
			if j != i && ps.send[j].open.Load() {
				c.since[j].loss, c.since[j].n = l.paths[i].est.LossSince(j)
			}
		}
		cands = append(cands, c)
	}
	// The rate the session sends at, for what carrying was seen to add.
	var sent uint64
	for i := range ps.send {
		sent += ps.send[i].sent.Load()
	}
	if dt := now.Sub(ps.rateAt).Seconds(); !ps.rateAt.IsZero() && dt > 0 {
		ps.rate += (float64(sent-ps.rateSent)/dt - ps.rate) / 4
	}
	ps.rateSent, ps.rateAt = sent, now
	next := choose(cands, current, int(ps.carry.Load()), ps.loadNow())
	for _, c := range cands {
		s := &ps.send[c.id]
		switch {
		case !isActive(next, c.id):
			s.onTrust = false
		case !isActive(current, c.id) && c.known:
			// Taken up on what it lost carrying nothing: counted from here.
			s.onTrust, s.promised = true, c.loss
			l.paths[c.id].est.Mark(int(c.id))
		case s.onTrust:
			if with, n := l.paths[c.id].est.LossSince(int(c.id)); n >= ps.judge() {
				// Of what it delivered without the traffic, the share it
				// loses with it: what the next path to look better is held
				// to. As measured, with nothing taken off for chance: a
				// path's loss without traffic rests on a few keepalives, and
				// with the doubt of those taken off, half of what a real
				// limiter cost was left, and the traffic went from path to
				// path as before.
				ps.load, ps.loadRate = max(1-(1-with)/max(1-s.promised, 1e-9), 0), ps.rate
				s.onTrust = false
			}
		}
	}
	ps.active.Store(&next)
	ps.steadyLockedAt(cands, next, now)
}

// loadNow is what carrying the session's traffic costs a path at the rate
// the session sends at now: what it was seen to cost, in proportion while
// the session sends less than it did then.
func (ps *pathSet) loadNow() float64 {
	if ps.loadRate > 0 && ps.rate < ps.loadRate {
		return ps.load * ps.rate / ps.loadRate
	}
	return ps.load
}

// deadLocked reports whether a path has been sent on and not heard of: enough
// datagrams, over long enough, with no report for any of them. Safe for
// concurrent lock-free reads via atomic fields.
func (ps *pathSet) deadLocked(i int, now time.Time) bool {
	s := &ps.send[i]
	since := s.unackedSince.Load()
	if since == 0 {
		return false
	}
	acked := s.ackedSent.Load()
	sent := s.sent.Load()
	quiet := max(deadAfter, time.Duration(s.quiet.Load()))
	return sent >= acked && sent-acked >= deadPackets && now.UnixNano()-since > int64(quiet)
}

// quietFor is how long a path may go without a report before it is taken for
// dead, given the loss of the way its reports come by: see deadChance.
func quietFor(lossIn float64, known bool) time.Duration {
	if !known || lossIn <= 0 {
		return deadAfter
	}
	reports := math.Ceil(math.Log(deadChance) / math.Log(math.Min(lossIn, lossInMost)))
	return max(deadAfter, time.Duration(reports)*ReportEvery)
}

// noteSend counts a datagram sent on a path.
func (ps *pathSet) noteSend(path uint8, now time.Time, isData bool) {
	s := &ps.send[path]
	s.sent.Add(1)
	n := now.UnixNano()
	if isData {
		s.lastDataSend.Store(n)
	}
	last := s.lastSend.Swap(n)
	switch since := s.unackedSince.Load(); {
	case since == 0:
		s.unackedSince.CompareAndSwap(0, n)
	case n-last > int64(busyFor):
		// The first datagram after a pause. The one before it -- a keepalive
		// of an idle link, whose report was lost -- left the path unanswered
		// since then, and twenty datagrams into the traffic that is a second
		// of silence and a dead path, before a report of them could be here.
		// A silence is counted while this end sends.
		s.unackedSince.Store(n)
	}
}

// activeStates is the measurement state of each active path.
func (l *Link) activeStates() []*pathState {
	a := *l.ps.active.Load()
	out := make([]*pathState, len(a))
	for i, id := range a {
		out[i] = l.paths[id]
	}
	return out
}

// PathProbes returns the keepalives due now: on every open path that the
// traffic is not keeping measured. Call it every probeBusy or so; it returns
// nothing on a link with one path.
func (l *Link) PathProbes() [][]byte {
	ps := &l.ps
	if !ps.multi.Load() {
		return nil
	}
	now := time.Now()
	l.evaluatePaths(now)
	lastData := ps.lastData.Load()
	busy := lastData != 0 && now.UnixNano()-lastData < int64(busyFor)
	if !busy {
		if qa := ps.quietAfter.Load(); qa > 0 {
			ref := lastData
			if ref == 0 {
				ref = ps.createdAt
			}
			if now.UnixNano()-ref >= qa {
				return nil
			}
		}
	}
	active := *ps.active.Load()
	var due []uint8
	ps.mu.Lock()
	for i := range ps.send {
		s := &ps.send[i]
		if !s.open.Load() {
			continue
		}
		every := probeIdle
		on := isActive(active, uint8(i))
		switch {
		case ps.deadLocked(i, now):
			every = probeDead
		case busy && !on && (l.paths[i].est.LossSamples() < joinSamples || (ps.carry.Load() > 0 && !s.judged)):
			// Not measured yet; or, where paths are tried and exchanged, not
			// yet well enough to be judged.
			every = probeNew
		case busy:
			every = probeBusy
		}
		last := s.lastProbe
		if on {
			// Traffic on the path is as good as a probe -- traffic that calls for a
			// report, that is. An end that is only receiving sends reports on its
			// active paths and nothing else, and those are answered by nothing.
			if t := time.Unix(0, s.lastSend.Load()); t.After(last) {
				last = t
			}
		}
		if now.Sub(last) >= every-probeSlack {
			s.lastProbe = now
			due = append(due, uint8(i))
		}
	}
	ps.mu.Unlock()
	out := make([][]byte, len(due))
	for i, p := range due {
		out[i] = l.sealOn(p, frame.BuildKeepalive(1))
	}
	return out
}

// Paths is what the link knows of each path it may send on.
func (l *Link) Paths() []PathStat {
	ps := &l.ps
	now := time.Now()
	active := *ps.active.Load()
	var out []PathStat
	ps.mu.Lock()
	for i := range ps.send {
		if !ps.send[i].open.Load() {
			continue
		}
		st := PathStat{ID: uint8(i), Dead: ps.deadLocked(i, now), MinRTT: l.paths[i].est.MinRTT(), Sent: ps.send[i].sent.Load()}
		st.Loss, st.Known = l.paths[i].est.Loss()
		st.Judged = ps.send[i].judged
		st.Active = isActive(active, uint8(i))
		out = append(out, st)
	}
	ps.mu.Unlock()
	l.rmu.Lock()
	var latest time.Time // the peer's traffic last arrived, on whichever path
	for _, p := range l.paths {
		if p.dataAt.After(latest) {
			latest = p.dataAt
		}
	}
	for i := range out {
		p := l.paths[out[i].ID]
		out[i].Recv = p.pkts
		out[i].LossIn, out[i].InOn, out[i].InKnown = p.in.Loss()
		out[i].InJudged = p.in.Counted() >= l.ps.judge()
		out[i].DataIn = -1
		if !p.dataAt.IsZero() {
			out[i].DataIn = latest.Sub(p.dataAt)
		}
		out[i].Age = now.Sub(p.born)
	}
	l.rmu.Unlock()
	return out
}

// Busy says whether something of the application's has crossed the link, either
// way, in the last moments: only then are paths measured well enough to choose
// among. It knows on a link with several paths, or one given Carry.
func (l *Link) Busy() bool {
	return time.Now().UnixNano()-l.ps.lastData.Load() < int64(busyFor)
}

// Carry sets the most paths that carry this end's traffic, 0 for every one
// that is good enough: see the head of this file.
func (l *Link) Carry(n int) {
	if n < 0 {
		n = 0
	}
	l.ps.carry.Store(int32(n))
}

// OpenPath says that this end may send on one more path, and returns its
// number: the lowest not open. ok is false when every number is.
func (l *Link) OpenPath() (path uint8, ok bool) {
	ps := &l.ps
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for i := 1; i < len(ps.send); i++ {
		if !ps.send[i].open.Load() {
			l.resetPathLocked(uint8(i))
			ps.send[i].open.Store(true)
			ps.severalLocked()
			l.acksOn.Store(true)
			l.timed.Store(true)
			return uint8(i), true
		}
	}
	return 0, false
}

// PathMoved says that a path's flow has been exchanged for another -- other
// ports, so another way through the network -- and what was measured of the
// old one is not the new one's. An end that exchanges a flow calls it; the
// other calls it when the path's packets come from elsewhere than they did.
func (l *Link) PathMoved(path uint8) {
	if path >= crypto.MaxPaths {
		return
	}
	l.ps.mu.Lock()
	l.resetPathLocked(path)
	l.ps.mu.Unlock()
}

// resetPathLocked forgets what is known of a path's flow, each way. A path
// that carried traffic stops until it is measured again: the choice is made
// again at once. Caller holds ps.mu.
func (l *Link) resetPathLocked(path uint8) {
	ps := &l.ps
	s := &ps.send[path]
	s.judged, s.lastProbe, s.onTrust = false, time.Time{}, false
	s.quiet.Store(0)
	s.lastDataSend.Store(0)
	s.ackedSent.Store(s.sent.Load())
	s.unackedSince.Store(0)
	l.paths[path].est.Reset()
	for j := range l.paths {
		if j != int(path) {
			l.paths[j].est.Mark(int(path)) // the others are compared with this flow from here
		}
	}
	now := time.Now()
	l.rmu.Lock()
	p := l.paths[path]
	p.in.Reset()
	p.dataAt, p.born = time.Time{}, now
	l.rmu.Unlock()
	if cur := *ps.active.Load(); isActive(cur, path) && len(cur) > 1 {
		next := make([]uint8, 0, len(cur)-1)
		for _, id := range cur {
			if id != path {
				next = append(next, id)
			}
		}
		ps.active.Store(&next)
		if uint8(ps.steady.Load()) == path {
			ps.steady.Store(uint32(next[0]))
		}
	}
}

// ClosePath ends this end's use of a path: nothing more is sent on it, nor
// keepalives. The first path is not closed.
func (l *Link) ClosePath(path uint8) {
	if path == 0 || path >= crypto.MaxPaths {
		return
	}
	ps := &l.ps
	ps.mu.Lock()
	l.resetPathLocked(path)
	ps.send[path].open.Store(false)
	ps.mu.Unlock()
}
