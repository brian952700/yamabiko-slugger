// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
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
	deadPackets = 30
	deadAfter   = 2 * time.Second

	// How often a path that carries none of the traffic is sent a keepalive: while
	// the link is carrying traffic, so that its loss is known when it is wanted;
	// when it is not; and when the path is dead.
	probeBusy = 100 * time.Millisecond
	probeIdle = 5 * time.Second
	probeDead = time.Second
	// A path not measured yet is sent them faster, so that it is, in a second or
	// two rather than ten.
	probeNew = 25 * time.Millisecond

	// A path that carries none of the traffic is measured by keepalives alone, a
	// few hundred of them: its loss figure is good to a couple of points, which is
	// the size of the margin. So a path is compared by the low end of what its
	// loss may be -- the figure less this many standard errors -- and one that may
	// be as good as the best is let in. With traffic on it the figure sharpens,
	// and it stays or goes on what it really is.
	joinDoubt = 1.5

	// A path's loss is not compared at all on fewer packets than this.
	joinSamples = 60

	// The link counts as carrying traffic for this long after an application
	// datagram, sent or received.
	busyFor = 2 * time.Second

	// The active paths are chosen again this often.
	evalEvery = 250 * time.Millisecond

	// Minimum time a live steady path is held before switching away from it,
	// preventing path thrashing between data-carrying and keepalive-only paths.
	steadyCooldown = 10 * time.Second
)

// PathStat is what a link knows of one path.
type PathStat struct {
	ID     uint8
	Active bool          // carries the session's traffic from this end
	Dead   bool          // sent on, and not heard of
	Loss   float64       // of what this end sent on it; meaningful when Known
	Known  bool          // enough has been sent to say
	MinRTT time.Duration // shortest round trip seen; 0 before the first report
	Sent   uint64        // datagrams this end sent on it, not counting its reports
	Recv   uint64        // and received
}

// pathSend is the sending side of one path's state. Plain fields are under
// pathSet.mu; atomic fields are read on the packet send/receive hot path.
type pathSend struct {
	open      atomic.Bool
	lastProbe time.Time
	ackedSent atomic.Uint64 // sent, when the last report for the path arrived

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
	multi      atomic.Bool // more than one path is open
	heard      [crypto.MaxPaths]atomic.Bool
	lastEval   time.Time
	lastData   atomic.Int64 // unix nanoseconds of the last application datagram
	createdAt  int64        // unix nanoseconds when pathSet was initialized
	quietAfter atomic.Int64 // nanoseconds of data silence after which idle PathProbes stop (0 = off)
}

func (ps *pathSet) init() {
	ps.send[0].open.Store(true)
	ps.createdAt = time.Now().UnixNano()
	first := []uint8{0}
	ps.active.Store(&first)
}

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
	s := &ps.send[path]
	return s.open.Load() && !ps.deadLocked(int(path), now)
}

// steadyLocked chooses the steady path again from the candidates and the new
// active set: the one in use while it is still active, or while it is alive
// within steadyCooldown of the last switch, else the active one that loses
// least, then has the shortest round trip. A dead path is left immediately.
func (ps *pathSet) steadyLocked(cands []candidate, active []uint8, now time.Time) {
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
	if curAlive && !ps.steadyAt.IsZero() && now.Sub(ps.steadyAt) < steadyCooldown {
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
	ps.steadyAt = now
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
	id      uint8
	loss    float64
	n       float64 // packets behind loss
	known   bool    // loss is measured
	rtt     time.Duration
	dead    bool
	hasData bool // carried application/stream traffic recently (not keepalive-only)
}

// atBest is the least the candidate's loss may be, given how little it was
// measured on.
func (c candidate) atBest() float64 {
	if c.n <= 0 {
		return c.loss
	}
	return c.loss - joinDoubt*math.Sqrt(c.loss*(1-c.loss)/c.n)
}

// choose is the active paths given what is known of each open one, and which
// are active now. It never returns none.
func choose(cands []candidate, current []uint8) []uint8 {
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
	// Never let an idle keepalive-only path (which sends tiny 46B probes that
	// rarely trigger queue/policer drops) evict a currently active path carrying
	// real data traffic. Compare active data-carrying paths against the best
	// data-carrying path instead, while still allowing clean probe paths to join.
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
	l.ps.mu.Unlock()
	if n > 1 {
		l.ps.multi.Store(true)
		l.acksOn.Store(true)
	}
}

// Multipath reports whether the session has more than one path.
func (l *Link) Multipath() bool { return l.ps.multi.Load() }

// LastDataTime reports when an application datagram was last sent or received
// on this link (zero time if none has crossed yet).
func (l *Link) LastDataTime() time.Time {
	ns := l.ps.lastData.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// SetQuietIdle suppresses unsolicited PathProbes once the link has carried no
// application data for after (0 disables suppression). Used by servers so idle
// mobile clients can drop to cellular RRC_IDLE instead of being woken every
// 1-5 seconds by server-originated probes.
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
	l.ps.mu.Unlock()
	l.ps.heard[path].Store(true)
	l.ps.multi.Store(true)
	l.acksOn.Store(true) // the other end chooses by this end's reports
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
	current := *ps.active.Load()
	nowNS := now.UnixNano()
	var cands []candidate
	for i := range ps.send {
		if !ps.send[i].open.Load() {
			continue
		}
		ld := ps.send[i].lastDataSend.Load()
		c := candidate{
			id:      uint8(i),
			dead:    ps.deadLocked(i, now),
			rtt:     l.paths[i].est.MinRTT(),
			hasData: ld != 0 && nowNS-ld < int64(busyFor),
		}
		c.loss, c.known = l.paths[i].est.Loss()
		c.n = l.paths[i].est.LossSamples()
		c.known = c.known && c.n >= joinSamples
		cands = append(cands, c)
	}
	next := choose(cands, current)
	ps.active.Store(&next)
	ps.steadyLocked(cands, next, now)
}

// deadLocked reports whether a path has been sent on and not heard of: enough
// datagrams, over long enough, with no report for any of them.
func (ps *pathSet) deadLocked(i int, now time.Time) bool {
	s := &ps.send[i]
	since := s.unackedSince.Load()
	if since == 0 {
		return false
	}
	acked := s.ackedSent.Load()
	sent := s.sent.Load()
	return sent >= acked && sent-acked >= deadPackets && now.UnixNano()-since > int64(deadAfter)
}

// noteSend counts a datagram sent on a path.
func (ps *pathSet) noteSend(path uint8, now time.Time, isData bool) {
	s := &ps.send[path]
	s.sent.Add(1)
	n := now.UnixNano()
	s.lastSend.Store(n)
	if isData {
		s.lastDataSend.Store(n)
	}
	if s.unackedSince.Load() == 0 {
		s.unackedSince.CompareAndSwap(0, n)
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
		case busy && !on && l.paths[i].est.LossSamples() < joinSamples:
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
		if now.Sub(last) >= every {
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
		st.Active = isActive(active, uint8(i))
		out = append(out, st)
	}
	ps.mu.Unlock()
	l.rmu.Lock()
	for i := range out {
		out[i].Recv = l.paths[out[i].ID].pkts
	}
	l.rmu.Unlock()
	return out
}
