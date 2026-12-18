// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"encoding/binary"
	"math"
	"math/bits"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/fec"
)

// Tail protection. Loss in the middle of a burst is found within a round
// trip, by the packets that follow it; loss at the end of one has nothing
// after it, and waits for the time threshold or the probe timeout -- and so
// does the application on the far side, for the last bytes of a response. When
// a burst ends (the sender has nothing more to send), the last packets with
// stream data in them (up to tailMax, within tailSpan packet numbers) are
// protected by a few repair symbols: random linear combinations of them
// (internal/fec), as many as the measured loss calls for. A receiver missing
// some of them rebuilds them from the rest and the repairs, a one-way trip
// after the burst instead of a round trip and more.
//
// Each packet is coded as two halves, so that a repair symbol and its header
// fit in a packet however full the packets it covers were.
//
// When a burst has ended is a guess: data may resume a moment later (a server
// writing a response in pieces). The sender waits a quiet time before calling
// it the end, and learns that time: repairs that fresh data followed within a
// quarter round trip were early, and the wait doubles; repairs that nothing
// followed were in time, and it halves. What repairs may cost is bounded by
// a budget of half the data sent, so that a sender whose bursts end often --
// a stream at less than the path's rate -- spends no more than that, while
// short responses get the protection they need: a 64 kB response on a path
// losing a fifth of its packets takes some 30 kB of repairs to be whole in
// one round trip.

const (
	tailMax      = 64                   // packets one round of repairs covers, at most
	tailSpan     = 64                   // within this many packet numbers (a bitmap names them)
	tailRing     = 128                  // packets sent, kept for coding
	recvRing     = 256                  // packets received, kept to decode with
	tailMinLoss  = 0.003                // below this loss, tails go unprotected
	tailFail     = 0.03                 // chance that a round of repairs rebuilds nothing, at most
	tailBudget   = 0.50                 // repair bytes, as a share of the data sent
	tailStart    = 16                   // packets' worth of budget a connection starts with
	tailTauMin   = time.Millisecond     // the quiet time that ends a burst, at least
	tailTauStart = 2 * time.Millisecond // and to begin with
	maxTailSets  = 16                   // repair sets a receiver holds at once
	// A burst of one small packet -- a request, a keystroke -- is protected
	// outside the budget, which a sender of little data never earns: up to
	// smallPerSec of them a second.
	smallPacket = 512
	smallPerSec = 50
	// repairHeader is the most a repair packet takes besides its symbol:
	// packet number, frame type, first, bitmap, seed, length.
	repairHeader = 10 + 1 + 10 + 8 + 4 + 3
)

type sentRecord struct {
	pn   uint64
	b    []byte
	sent *sentPacket
}

// tailSender is the sending side's state; the connection's goroutine owns it.
type tailSender struct {
	ring     [tailRing]sentRecord
	pns      []uint64      // the group: packets with stream data since the last repairs
	due      time.Time     // when the burst is taken to have ended
	tau      time.Duration // the quiet time that says so
	sentAt   time.Time     // when repairs last went out
	budget   float64       // bytes repairs may still take
	lossEWMA float64       // share of packets lost, by count
	lossSeen int           // packets it rests on, up to lossSpan
	repairs  uint64        // repair packets sent
	rounds   uint64        // rounds of them
	early    uint64        // of those, ones the burst went on after
	small    float64       // small bursts that may still be protected outside the budget
	smallAt  time.Time     // when small was last refilled
}

// tailSet is a round of repairs a receiver has seen part of.
type tailSet struct {
	first, bitmap uint64
	e             int
	repairs       []tailRepair
}

type tailRepair struct {
	seed  uint32
	coded []byte
}

func (t *tailSender) init(mss int) {
	t.tau = tailTauStart
	t.budget = tailStart * float64(mss)
}

// tailOnSent records a packet sent with stream data in it: it joins the
// group, and earns repair budget. fresh says some of its data was never sent
// before -- the burst goes on, where a retransmission is the end of one being
// repaired.
func (c *Conn) tailOnSent(p *sentPacket, b []byte, fresh bool, now time.Time) {
	t, pn := &c.tail, p.pn
	t.ring[pn%tailRing] = sentRecord{pn: pn, b: b, sent: p}
	t.pns = append(t.pns, pn)
	for len(t.pns) > tailMax || pn-t.pns[0] >= tailSpan {
		t.pns = t.pns[1:]
	}
	t.budget = min(t.budget+tailBudget*float64(len(b)), 64*float64(len(b)))
	if !fresh {
		return
	}
	t.due = time.Time{} // more data: the burst goes on
	if !t.sentAt.IsZero() {
		quarter := max(c.srtt/4, 2*time.Millisecond)
		if now.Sub(t.sentAt) < quarter {
			t.tau = min(2*t.tau, quarter) // the repairs went out before the burst was over
			t.early++
		}
		t.sentAt = time.Time{}
	}
}

// lossSpan is how many packets the share of packets lost is taken over.
const lossSpan = 512

// tailOnFate tracks the share of packets lost: over all of them until there
// have been lossSpan, then over about the last lossSpan.
//
// The repairs a burst gets are sized by it. It began at nothing and moved a
// 512th of the way with each packet, so a connection on a path losing a tenth
// believed in 1 % after a first response of fifty packets and in 4 % after
// five: those responses went with too few repairs, lost packets no repair
// rebuilt, and waited a round trip and a probe timeout for them -- 570 to
// 620 ms for 64 kB on a 220 ms path where a protected response takes 275.
// The mean of what has been seen is the estimate while that is little: after
// the first response it is the path's loss as fifty packets show it.
func (c *Conn) tailOnFate(lost bool) {
	t := &c.tail
	x := 0.0
	if lost {
		x = 1
	}
	if t.lossSeen < lossSpan {
		t.lossSeen++
	}
	t.lossEWMA += (x - t.lossEWMA) / float64(t.lossSeen)
}

// tailOnSpurious rolls back a false loss previously recorded by tailOnFate(true)
// when a reordered packet is acknowledged after all.
func (c *Conn) tailOnSpurious() {
	t := &c.tail
	if t.lossSeen <= 0 {
		return
	}
	t.lossEWMA = max(0, t.lossEWMA-1.0/float64(t.lossSeen))
}

// tailRemembered starts the share of packets lost from what an earlier
// connection over the path saw, as much as lossHint packets of this one's
// would say: its first response is then protected as the path calls for, and
// what this connection sees takes over within a response or two.
func (c *Conn) tailRemembered(loss float64) {
	if loss > 0 && c.tail.lossSeen == 0 {
		c.tail.lossEWMA, c.tail.lossSeen = min(loss, 1), lossHint
	}
}

// lossHint is how many packets a remembered loss counts for.
const lossHint = 64

// tailOnIdle notes that the sender ran out of data with room to send more: the
// burst may have ended.
func (c *Conn) tailOnIdle(now time.Time) {
	t := &c.tail
	if c.cfg.TailRepair && len(t.pns) > 0 && t.due.IsZero() {
		t.due = now.Add(t.tau)
	}
}

// tailOnTimer sends the repairs for a burst that has stayed ended.
func (c *Conn) tailOnTimer(now time.Time, maxPacket int) {
	t := &c.tail
	if t.due.IsZero() || now.Before(t.due) {
		return
	}
	t.due = time.Time{}
	if !t.sentAt.IsZero() {
		t.tau = max(t.tau/2, tailTauMin) // the last repairs were in time: nothing followed them
	}
	pns := t.pns
	t.pns = nil
	if t.lossEWMA < tailMinLoss || len(pns) == 0 {
		return
	}
	p := t.lossEWMA
	for _, pn := range pns {
		if r := t.ring[pn%tailRing]; r.pn != pn || r.b == nil {
			return // no longer kept
		}
	}
	e := 0 // the coded symbol: the largest half and its length
	for _, pn := range pns {
		e = max(e, (len(t.ring[pn%tailRing].b)+1)/2+fec.SymOverhead)
	}
	t.small = min(t.small+now.Sub(t.smallAt).Seconds()*smallPerSec, smallPerSec)
	t.smallAt = now
	k := len(pns)
	n := repairsFor(p, k)
	if k == 1 && 2*e <= smallPacket && t.small >= 1 {
		t.small-- // one small packet: protected whatever the budget says
	} else {
		// Repairs too few for the packets they cover rebuild none of them:
		// cover only the last packets that what the budget affords can protect.
		afford := int(t.budget / float64(2*(e+repairHeader)))
		if repairsFor(p, k) > afford {
			// The largest round the budget covers: more packets never need
			// fewer repairs, so it is found by halving.
			lo, hi := 0, k-1
			for lo < hi {
				mid := (lo + hi + 1) / 2
				if repairsFor(p, mid) <= afford {
					lo = mid
				} else {
					hi = mid - 1
				}
			}
			k = lo
		}
		if k == 0 {
			c.note("tail of %d packets: no budget (%.0f bytes)", len(pns), t.budget)
			return
		}
		pns = pns[len(pns)-k:]
		n = repairsFor(p, k)
	}
	first := pns[0]
	var bitmap uint64
	srcs := make([][]byte, 0, 2*k)
	for _, pn := range pns {
		r := &t.ring[pn%tailRing]
		// The receiver may rebuild it: it is found lost by the repairs' time
		// from here on, and its acknowledgement, if it was found lost
		// already, is no sign of reordering. (Both were asked of this ring
		// by packet number, and a slot that had gone to a later packet
		// answered yes: with more than tailRing packets to a round trip
		// every packet found lost counted as covered, and reordering was
		// never seen.)
		r.sent.repairedAt = now
		c.reo.covered(pn)
		b := r.b
		bitmap |= 1 << (pn - first)
		h := (len(b) + 1) / 2
		srcs = append(srcs, b[:h], b[h:])
	}
	enc := fec.NewEncoder()
	enc.Mixed = true // a round may need a hundred repairs: see fec.genCoeffs
	for _, s := range srcs {
		enc.AddSource(s)
	}
	metas, coded := enc.Seal(2 * n) // two halves to a packet: two repairs to a lost one
	for i := range metas {
		c.pn++
		b := binary.AppendUvarint(make([]byte, 0, maxPacket), c.pn)
		b = appendRepair(b, first, bitmap, metas[i].Seed, coded[i])
		if len(b) > maxPacket {
			continue
		}
		t.budget -= float64(len(b))
		t.repairs++
		c.emit(now, c.pn, b)
	}
	t.sentAt = now
	t.rounds++
}

// repairsFor is how many pairs of repairs k packets need for the round to
// fail -- leave a packet unrebuilt, so that the response waits a round trip
// for it -- with chance at most tailFail, when packets and repairs are each
// lost with chance p. A response is done when its last packet is: what
// matters is the whole round, not the share of packets rebuilt. Each lost
// packet takes two repairs (its halves).
//
// The chance falls as repairs are added, so the fewest that do are found by
// halving, and each chance is summed from the two distributions laid out
// once. (Tried one count after another, term by term, a round of 64 packets
// on a path losing a fifth took a tenth of a second to size, and the budget
// below asks for every smaller round in turn: a busy sender stood still.)
func repairsFor(p float64, k int) int {
	if k <= 1 || p >= 1 {
		return k
	}
	if p <= 0 {
		return 1
	}
	lostOfK := binomRow(k, p)
	lo, hi := 1, k
	for lo < hi {
		r := (lo + hi) / 2
		if roundFailsOf(lostOfK, p, r) <= tailFail {
			hi = r
		} else {
			lo = r + 1
		}
	}
	return lo
}

// roundFailsOf is roundFails with the chances of each count of packets lost
// given (binomRow(k, p)).
func roundFailsOf(lostOfK []float64, p float64, r int) float64 {
	row := binomRow(2*r, p)
	// more[m]: the chance that more than m of the 2r repairs are lost.
	more := row // reused: more[m] = row[m+1] + ... + row[2r]
	sum := 0.0
	for m := 2 * r; m >= 0; m-- {
		x := row[m]
		more[m] = sum
		sum += x
	}
	fail := 0.0
	for d := 1; d < len(lostOfK); d++ {
		pd := lostOfK[d]
		if pd < 1e-12 {
			continue
		}
		if m := 2*r - 2*d; m < 0 {
			fail += pd
		} else {
			fail += pd * more[m]
		}
	}
	return fail
}

// binomRow is the chance of each count 0..n of n things lost, each with
// chance p (0 < p < 1), from one count to the next in logarithms.
func binomRow(n int, p float64) []float64 {
	row := make([]float64, n+1)
	step := math.Log(p) - math.Log1p(-p)
	lg := float64(n) * math.Log1p(-p)
	row[0] = math.Exp(lg)
	for i := 0; i < n; i++ {
		lg += math.Log(float64(n-i)/float64(i+1)) + step
		row[i+1] = math.Exp(lg)
	}
	return row
}

// roundFails is the chance that of k packets and 2r repairs, the repairs that
// arrive are fewer than twice the packets lost.
func roundFails(p float64, k, r int) float64 {
	fail := 0.0
	for d := 1; d <= k; d++ {
		pd := binomPMF(k, d, p)
		if pd < 1e-12 {
			continue
		}
		// The round fails when more than 2r-2d of the 2r repairs are lost.
		lostMax := 2*r - 2*d
		if lostMax < 0 {
			fail += pd
			continue
		}
		tail := 0.0
		for l := lostMax + 1; l <= 2*r; l++ {
			tail += binomPMF(2*r, l, p)
		}
		fail += pd * tail
	}
	return fail
}

func binomPMF(n, k int, p float64) float64 {
	lg := func(x int) float64 { v, _ := math.Lgamma(float64(x) + 1); return v }
	return math.Exp(lg(n) - lg(k) - lg(n-k) + float64(k)*math.Log(p) + float64(n-k)*math.Log1p(-p))
}

// covered lists the packet numbers a repair set covers.
func (set *tailSet) covered() []uint64 {
	var pns []uint64
	for i := uint64(0); i < tailSpan; i++ {
		if set.bitmap&(1<<i) != 0 {
			pns = append(pns, set.first+i)
		}
	}
	return pns
}

// tailOnRepair takes a repair symbol and rebuilds what it can.
func (c *Conn) tailOnRepair(f *frame, now time.Time) {
	k := bits.OnesCount64(f.max)
	if k == 0 || k > tailMax || len(f.data) == 0 || f.max&1 == 0 {
		return
	}
	var set *tailSet
	for _, s := range c.tailSets {
		if s.first == f.off && s.bitmap == f.max {
			set = s
		}
	}
	if set == nil {
		if len(c.tailSets) >= maxTailSets {
			c.tailSets = c.tailSets[1:]
		}
		set = &tailSet{first: f.off, bitmap: f.max, e: len(f.data)}
		c.tailSets = append(c.tailSets, set)
	}
	if len(f.data) != set.e || len(set.repairs) >= 2*k {
		return
	}
	set.repairs = append(set.repairs, tailRepair{f.seed, append([]byte(nil), f.data...)})
	c.tailDecode(set, now)
}

func (c *Conn) tailDecode(set *tailSet, now time.Time) {
	pns := set.covered()
	missing := 0
	for _, pn := range pns {
		if !c.recvd.contains(pn) {
			missing++
		} else if r := c.recvRing[pn%recvRing]; r.pn != pn || r.b == nil {
			c.dropTailSet(set) // a packet that arrived is no longer kept: cannot decode
			return
		}
	}
	if missing == 0 {
		c.dropTailSet(set)
		return
	}
	if len(set.repairs) < 2*missing {
		return // wait for more
	}
	dec := fec.NewDecoder(1)
	for i, pn := range pns {
		if !c.recvd.contains(pn) {
			continue
		}
		b := c.recvRing[pn%recvRing].b
		h := (len(b) + 1) / 2
		dec.AddSource(0, 2*i, b[:h])
		dec.AddSource(0, 2*i+1, b[h:])
	}
	halves := make(map[int][2][]byte)
	for _, r := range set.repairs {
		for _, got := range dec.AddRepair(fec.RepairMeta{Gen: 0, K: uint16(2 * len(pns)), E: uint16(set.e), Seed: r.seed, Mixed: true}, r.coded) {
			if !got.Reconstructed {
				continue
			}
			h := halves[got.Idx/2]
			h[got.Idx%2] = got.Payload
			halves[got.Idx/2] = h
		}
	}
	rebuilt := 0
	for _, h := range halves {
		if h[0] != nil && h[1] != nil {
			rebuilt++
		}
	}
	if rebuilt == missing {
		c.dropTailSet(set)
	} // else the repairs so far were dependent: the next one may complete them
	for i, h := range halves {
		if h[0] == nil || h[1] == nil {
			continue
		}
		c.tailRebuilt++
		c.rebuiltReport(pns[i])
		c.inTailDecode = true
		c.onPacket(append(append([]byte(nil), h[0]...), h[1]...), now)
		c.inTailDecode = false
	}
}

// A packet rebuilt from repairs is acknowledged as one that arrived, which
// is what the sender needs for its data; for sizing its repairs it needs to
// know the packet was lost on the way. Each rebuilt packet is reported by
// number, in the next few ACKs -- an ACK alone is not sent again, and one
// report may be lost -- and the sender counts it lost when it reads the
// acknowledgement. Reporting a count instead, the sender could not tell a
// rebuilt packet it had already seen reported missing from one it had not,
// and counted many twice: on a path losing a fifth of its packets the
// estimate read a quarter.
type rebuiltReport struct {
	first, bitmap uint64
	left          int // ACKs still to carry it
}

const (
	rebuiltRepeat  = 3
	maxRebuiltReps = 8
)

func (c *Conn) rebuiltReport(pn uint64) {
	for i := range c.rebuiltReports {
		r := &c.rebuiltReports[i]
		if pn >= r.first && pn < r.first+64 {
			r.bitmap |= 1 << (pn - r.first)
			r.left = rebuiltRepeat
			return
		}
	}
	if len(c.rebuiltReports) >= maxRebuiltReps {
		c.rebuiltReports = c.rebuiltReports[1:]
	}
	c.rebuiltReports = append(c.rebuiltReports, rebuiltReport{first: pn, bitmap: 1, left: rebuiltRepeat})
}

// rebuiltSent notes that an ACK carried the reports.
func (c *Conn) rebuiltSent() {
	keep := c.rebuiltReports[:0]
	for _, r := range c.rebuiltReports {
		if r.left--; r.left > 0 {
			keep = append(keep, r)
		}
	}
	c.rebuiltReports = keep
}

// onRebuilt marks the packets the peer reports rebuilt, if not yet
// acknowledged.
func (c *Conn) onRebuilt(first, bitmap uint64) {
	for _, p := range c.unacked {
		if p == nil || p.pn < first {
			continue
		}
		if p.pn >= first+64 {
			break
		}
		if bitmap&(1<<(p.pn-first)) != 0 {
			p.rebuilt = true
		}
	}
}

// tailOnData tries again the repair sets that cover packet pn, just arrived.
// A set is tried when a repair of it comes, and on one path the repairs come
// after all of its packets. Spread over paths of different delay, they may
// come before packets that were only slower: counted missing, those made the
// repairs too few, and with no repair to come after them nothing tried the
// set again -- a packet truly lost waited a round trip for its data to be
// sent again (64 kB responses over four source ports of a real path: 600 ms
// against 290 on one).
func (c *Conn) tailOnData(pn uint64, now time.Time) {
	for _, s := range append([]*tailSet(nil), c.tailSets...) {
		if len(s.repairs) > 0 && pn >= s.first && pn < s.first+tailSpan && s.bitmap&(1<<(pn-s.first)) != 0 {
			c.tailDecode(s, now)
		}
	}
}

func (c *Conn) dropTailSet(set *tailSet) {
	for i, s := range c.tailSets {
		if s == set {
			c.tailSets = append(c.tailSets[:i], c.tailSets[i+1:]...)
			return
		}
	}
}
