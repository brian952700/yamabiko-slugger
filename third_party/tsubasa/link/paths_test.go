// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"encoding/binary"
	"math"
	"math/rand"
	"reflect"
	"testing"
	"time"
)

const msT = time.Millisecond

func TestChooseActivePaths(t *testing.T) {
	// k is a path measured on so many packets that its figure is exact; few is
	// one measured on 200.
	k := func(id uint8, loss float64, rtt time.Duration) candidate {
		return candidate{id: id, loss: loss, n: 1e9, known: true, rtt: rtt}
	}
	few := func(id uint8, loss float64, rtt time.Duration) candidate {
		return candidate{id: id, loss: loss, n: 200, known: true, rtt: rtt}
	}
	for _, tc := range []struct {
		name    string
		cands   []candidate
		current []uint8
		want    []uint8
	}{
		{"nothing measured: stay where the traffic is",
			[]candidate{{id: 0}, {id: 1}, {id: 2}}, []uint8{0}, []uint8{0}},
		{"nothing measured and the current path dead: the first that is not",
			[]candidate{{id: 0, dead: true}, {id: 1}, {id: 2}}, []uint8{0}, []uint8{1}},
		{"everything dead: go on trying where we were",
			[]candidate{{id: 0, dead: true}, {id: 1, dead: true}}, []uint8{0}, []uint8{0}},
		{"paths that lose alike share the traffic",
			[]candidate{k(0, 0.150, 50*msT), k(1, 0.155, 52*msT), k(2, 0.160, 49*msT)}, []uint8{0}, []uint8{0, 1, 2}},
		{"a path that loses twice as much is left out",
			[]candidate{k(0, 0.16, 50*msT), k(1, 0.32, 50*msT), k(2, 0.15, 50*msT)}, []uint8{0, 1, 2}, []uint8{0, 2}},
		{"the current path is dropped for one clearly better",
			[]candidate{k(0, 0.30, 50*msT), k(1, 0.10, 50*msT)}, []uint8{0}, []uint8{1}},
		{"the margin is a quarter of the best's loss when that is more than two points",
			// best 20%: join within 5 points
			[]candidate{k(0, 0.20, 50*msT), k(1, 0.245, 50*msT), k(2, 0.26, 50*msT)}, []uint8{0}, []uint8{0, 1}},
		{"two points when the best loses little",
			[]candidate{k(0, 0.01, 50*msT), k(1, 0.025, 50*msT), k(2, 0.04, 50*msT)}, []uint8{0}, []uint8{0, 1}},
		{"a member stays out to twice the margin",
			[]candidate{k(0, 0.10, 50*msT), k(1, 0.145, 50*msT)}, []uint8{0, 1}, []uint8{0, 1}},
		{"a non-member at the same loss does not join",
			[]candidate{k(0, 0.10, 50*msT), k(1, 0.145, 50*msT)}, []uint8{0}, []uint8{0}},
		{"and a member past twice the margin leaves",
			[]candidate{k(0, 0.10, 50*msT), k(1, 0.16, 50*msT)}, []uint8{0, 1}, []uint8{0}},
		{"a path as clean but 50 ms slower would put its packets behind the rest",
			[]candidate{k(0, 0.10, 53*msT), k(1, 0.10, 102*msT), k(2, 0.11, 60*msT)}, []uint8{0}, []uint8{0, 2}},
		{"a slower member stays within the wider bound, not beyond it",
			[]candidate{k(0, 0.10, 50*msT), k(1, 0.10, 72*msT), k(2, 0.10, 80*msT)}, []uint8{0, 1, 2}, []uint8{0, 1}},
		{"of two equally clean, the quicker is the reference",
			[]candidate{k(0, 0.10, 100*msT), k(1, 0.10, 50*msT)}, []uint8{0}, []uint8{1}},
		{"a dead path is out however clean it was",
			[]candidate{{id: 0, loss: 0.01, known: true, rtt: 50 * msT, dead: true}, k(1, 0.20, 50*msT)}, []uint8{0}, []uint8{1}},
		{"an unmeasured path does not join measured ones",
			[]candidate{k(0, 0.15, 50*msT), {id: 1, rtt: 50 * msT}}, []uint8{0}, []uint8{0}},
		// 200 packets at 14%: the figure is good to 2.5 points, so it may be 10.3.
		{"a path measured on little joins if it may be as good as the best",
			[]candidate{k(0, 0.10, 50*msT), few(1, 0.14, 50*msT)}, []uint8{0}, []uint8{0, 1}},
		{"the same figure measured on much does not",
			[]candidate{k(0, 0.10, 50*msT), k(1, 0.14, 50*msT)}, []uint8{0}, []uint8{0}},
		{"and one that loses twice as much is out even on little",
			[]candidate{k(0, 0.16, 50*msT), few(1, 0.32, 50*msT)}, []uint8{0}, []uint8{0}},
	} {
		if got := choose(tc.cands, tc.current, 0, 0); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: active paths %v, want %v", tc.name, got, tc.want)
		}
	}
}

// lossyPaths carries datagrams between two links over paths that each lose a
// fraction of what crosses them, in both directions.
type lossyPaths struct {
	t    *testing.T
	loss [16]float64
	rng  *rand.Rand
	sent [16]int // client to server, by path
	// echo: the server answers each datagram, so that it measures its own
	// sending on as much traffic as the client does.
	echo bool
	// limit: each path carries so many of the client's datagrams in each
	// turn of run and drops the rest, as a limiter would: the path with the
	// traffic on it loses, and one that carries keepalives alone does not.
	limit int
	used  [16]int
}

func pathOf(wire []byte) uint8 { return uint8(binary.BigEndian.Uint64(wire[4:12]) >> 56 & 0x7f) }

func (lp *lossyPaths) carry(to *Link, wires [][]byte, count bool) {
	for _, w := range wires {
		p := pathOf(w)
		if count {
			lp.sent[p]++
			if lp.used[p]++; lp.limit > 0 && lp.used[p] > lp.limit {
				continue
			}
		}
		if lp.rng.Float64() < lp.loss[p] {
			continue
		}
		if _, err := to.Decode(w); err != nil {
			lp.t.Fatalf("decode on path %d: %v", p, err)
		}
	}
}

// run sends application datagrams from the client for a while, with both ends
// reporting and probing as a relay would have them.
func (lp *lossyPaths) run(c, s *Link, d time.Duration) {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		lp.used = [16]int{}
		for i := 0; i < 8; i++ {
			wires, err := c.Encode([]byte("application datagram"))
			if err != nil {
				lp.t.Fatal(err)
			}
			lp.carry(s, wires, true)
			if lp.echo {
				back, err := s.Encode([]byte("reply"))
				if err != nil {
					lp.t.Fatal(err)
				}
				lp.carry(c, back, false)
			}
		}
		lp.carry(s, c.PathProbes(), true)
		lp.carry(c, s.PathProbes(), false)
		lp.carry(c, s.EncodeAcks(), false)
		lp.carry(s, c.EncodeAcks(), true)
		time.Sleep(2 * time.Millisecond)
	}
}

// Four paths, one of them losing far more than the others. The client begins on
// the first, measures the rest with keepalives, spreads its traffic over the
// three that lose alike and leaves the fourth to keepalives alone.
func TestTrafficMovesToThePathsThatLoseLeast(t *testing.T) {
	c, s := pair(t)
	c.OpenPaths(4)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(1)), echo: true}
	// The three that lose alike are a point apart at most: well inside the
	// margin a path is kept in service by (two points, or a quarter of the
	// best path's loss). At 9, 10 and 11 per cent, as this test once had them,
	// the third sat on that margin, and whether it stayed in was a coin toss.
	lp.loss[0], lp.loss[1], lp.loss[2], lp.loss[3] = 0.10, 0.105, 0.40, 0.095
	if got := c.Paths(); len(got) != 4 || !got[0].Active || got[1].Active {
		t.Fatalf("at the start: %+v", got)
	}
	lp.run(c, s, 4*time.Second)

	stats := c.Paths()
	for _, st := range stats {
		want := st.ID != 2
		if st.Active != want || !st.Known || st.Dead {
			t.Fatalf("path %d: active %v (want %v), loss known %v, dead %v; all: %+v", st.ID, st.Active, want, st.Known, st.Dead, stats)
		}
		// The paths that carry the traffic are measured on thousands of datagrams;
		// the one left to keepalives on a few hundred, which is good to 5 points or so.
		tolerance := 0.05
		if !st.Active {
			tolerance = 0.15
		}
		if d := st.Loss - lp.loss[st.ID]; d < -tolerance || d > tolerance {
			t.Fatalf("path %d: loss measured as %.3f, is %.2f", st.ID, st.Loss, lp.loss[st.ID])
		}
	}
	// From here the traffic is on the three, in turn.
	lp.sent = [16]int{}
	lp.run(c, s, time.Second)
	total := lp.sent[0] + lp.sent[1] + lp.sent[3]
	for _, p := range []int{0, 1, 3} {
		if share := float64(lp.sent[p]) / float64(total); share < 0.28 || share > 0.39 {
			t.Fatalf("path %d carried %.0f%% of the traffic on the three active paths: %v", p, 100*share, lp.sent[:4])
		}
	}
	if lp.sent[2]*10 > total {
		t.Fatalf("the path that loses 40%% still carried %d datagrams against %d on the others", lp.sent[2], total)
	}
	// The server heard all four and may answer on any. It answers each
	// datagram here, and so has measured its own sending on each path on as
	// much traffic as the client (on acknowledgements alone, some fifty a
	// path, a choice between 10 and 11 per cent is a coin toss); its paths lose
	// as the client's do, and it sends on the same three.
	got := s.Paths()
	if len(got) != 4 {
		t.Fatalf("the server has %d paths open, want 4: %+v", len(got), got)
	}
	for _, st := range got {
		if want := st.ID != 2; st.Active != want || !st.Known {
			t.Fatalf("the server's path %d: active %v (want %v), loss known %v; all: %+v", st.ID, st.Active, want, st.Known, got)
		}
	}
}

// A path that stops delivering is declared dead within about a second of
// traffic and the traffic leaves it; when it delivers again it is measured
// again and rejoins.
func TestADeadPathIsLeftAndComesBack(t *testing.T) {
	c, s := pair(t)
	c.OpenPaths(2)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(2))}
	lp.run(c, s, 3*time.Second)
	if st := c.Paths(); !st[0].Active || !st[1].Active {
		t.Fatalf("two clean paths, not both active: %+v", st)
	}
	lp.loss[1] = 1
	lp.run(c, s, 2500*time.Millisecond)
	st := c.Paths()
	if !st[0].Active || st[1].Active || !st[1].Dead {
		t.Fatalf("after path 1 stopped delivering: %+v", st)
	}
	lp.sent = [16]int{}
	lp.run(c, s, time.Second)
	if lp.sent[1] > 10 {
		t.Fatalf("%d datagrams sent on the dead path in a second; it should get a keepalive a second", lp.sent[1])
	}
	lp.loss[1] = 0
	deadline := time.Now().Add(8 * time.Second)
	for {
		lp.run(c, s, time.Second)
		if st = c.Paths(); st[1].Active && !st[1].Dead {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("path 1 delivers again and has not rejoined in 8 s: %+v", st)
		}
	}
}

// A link with one path is what it was: every datagram on path 0, nothing to
// probe, no reports unless asked for.
func TestOnePathLinkDoesNoneOfThis(t *testing.T) {
	c, s := pair(t)
	for i := 0; i < 50; i++ {
		wires, err := c.Encode([]byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range wires {
			if pathOf(w) != 0 {
				t.Fatalf("a datagram on path %d", pathOf(w))
			}
			if _, err := s.Decode(w); err != nil {
				t.Fatal(err)
			}
		}
	}
	if c.Multipath() || s.Multipath() || len(c.PathProbes()) != 0 || len(s.PathProbes()) != 0 {
		t.Fatal("a link with one path behaves as one with several")
	}
	if acks := s.EncodeAcks(); len(acks) != 0 {
		t.Fatalf("%d reports from an end that was not asked for any", len(acks))
	}
	if st := c.Paths(); len(st) != 1 || !st[0].Active {
		t.Fatalf("paths: %+v", st)
	}
}

// While nothing of the application's crosses, the paths are measured on a
// keepalive every few seconds and their loss figures run down. The choice made
// under traffic must stand until there is traffic again, not shrink to whichever
// path still has a figure.
func TestIdleLinkKeepsItsActivePaths(t *testing.T) {
	c, s := pair(t)
	c.OpenPaths(3)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(3))}
	lp.run(c, s, 3*time.Second)
	before := c.Paths()
	for _, st := range before {
		if !st.Active {
			t.Fatalf("three clean paths, not all active: %+v", before)
		}
	}
	// Idle: keepalives and reports only, past the point where the link counts as
	// carrying traffic. Then two of the paths' loss figures run down, as minutes of
	// a keepalive every few seconds make them; the third still has one.
	idle := func(d time.Duration) {
		end := time.Now().Add(d)
		for time.Now().Before(end) {
			lp.carry(s, c.PathProbes(), false)
			lp.carry(c, s.PathProbes(), false)
			lp.carry(c, s.EncodeAcks(), false)
			lp.carry(s, c.EncodeAcks(), false)
			time.Sleep(5 * time.Millisecond)
		}
	}
	idle(busyFor + 200*time.Millisecond)
	for _, p := range c.paths[1:3] {
		p.est.ResetLoss()
	}
	idle(time.Second)
	for _, st := range c.Paths() {
		if !st.Active {
			t.Fatalf("after going idle: %+v", c.Paths())
		}
	}
}

// A stream connection's packets keep to one path: the active one that loses
// least, then has the shortest round trip, and they stay on it while it is
// active rather than follow every small change in which is best.
func TestSteadyPathStaysWhileActive(t *testing.T) {
	var ps pathSet
	ps.init()
	cands := []candidate{
		{id: 0, loss: 0.05, known: true, rtt: 230 * time.Millisecond},
		{id: 1, loss: 0.02, known: true, rtt: 235 * time.Millisecond},
		{id: 2, loss: 0.02, known: true, rtt: 221 * time.Millisecond},
		{id: 3, loss: 0.01, known: false, rtt: 200 * time.Millisecond}, // not measured enough
	}
	ps.steady.Store(9) // none in use yet
	ps.steadyLocked(cands, []uint8{1, 2})
	if got := ps.pickSteady(); got != 2 {
		t.Fatalf("steady path %d, want 2 (least loss, then the shorter round trip)", got)
	}
	// Path 1 becomes a little better: path 2 is still active, so it stays.
	cands[1].loss = 0.015
	ps.steadyLocked(cands, []uint8{1, 2})
	if got := ps.pickSteady(); got != 2 {
		t.Fatalf("steady path moved to %d while 2 was still active", got)
	}
	// Path 2 is dropped from the active set: the best of the rest takes over.
	ps.steadyLocked(cands, []uint8{0, 1})
	if got := ps.pickSteady(); got != 1 {
		t.Fatalf("steady path %d, want 1", got)
	}
}

// With a limit on how many paths carry traffic, a path takes another's place
// only when it is clearly better: judged, and losing less even at the worst
// its loss may be for the packets it was measured on, or losing no more and
// quicker on the way out by more than rttJoin. One that is merely as good,
// or looks better on too little, does not: to take it up is to put another
// down.
func TestWithALimitAPathTakesAnothersPlaceOnlyWhenClearlyBetter(t *testing.T) {
	ms := time.Millisecond
	inUse := candidate{id: 0, loss: 0.24, n: 5000, known: true, rtt: 100 * ms}
	for _, tc := range []struct {
		name  string
		other candidate
		want  uint8
	}{
		{"loses a fifth less, on a thousand packets", candidate{loss: 0.195, n: 1000, judged: true, rtt: 100 * ms}, 1},
		{"the same on three hundred: not judged yet", candidate{loss: 0.195, n: 300, rtt: 100 * ms}, 0},
		{"loses less, but not at its worst", candidate{loss: 0.215, n: 900, judged: true, rtt: 100 * ms}, 0},
		{"loses as much", candidate{loss: 0.238, n: 5000, judged: true, rtt: 100 * ms}, 0},
		{"loses as much and is 20 ms quicker", candidate{loss: 0.24, n: 2000, judged: true, rtt: 80 * ms}, 1},
		{"loses as much and is 10 ms quicker", candidate{loss: 0.24, n: 2000, judged: true, rtt: 90 * ms}, 0},
		{"is quicker and loses more", candidate{loss: 0.27, n: 2000, judged: true, rtt: 60 * ms}, 0},
	} {
		tc.other.id, tc.other.known = 1, true
		got := choose([]candidate{inUse, tc.other}, []uint8{0}, 1, 0)
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("a path that %s: the traffic goes on %v, want path %d", tc.name, got, tc.want)
		}
	}

	// The path that carries has not been measured yet -- the session has just
	// begun, and the path on trial, sent keepalives a hundred a second, is
	// known first. Nothing is known against the one in use: it stays.
	fresh := []candidate{{id: 0}, {id: 1, loss: 0, n: 80, known: true, rtt: 100 * ms}}
	if got := choose(fresh, []uint8{0}, 1, 0); !reflect.DeepEqual(got, []uint8{0}) {
		t.Errorf("the path in use not measured yet, another measured first: %v, want [0]", got)
	}
	fresh[0].dead = true
	if got := choose(fresh, []uint8{0}, 1, 0); !reflect.DeepEqual(got, []uint8{1}) {
		t.Errorf("the path in use dead, another measured: %v, want [1]", got)
	}

	// Two may carry: a third as good as they are stays out, one clearly
	// better takes the place of the worse of the two, and a limit that comes
	// down lets the worst go.
	three := []candidate{
		{id: 0, loss: 0.05, n: 5000, known: true, rtt: 100 * ms},
		{id: 1, loss: 0.20, n: 5000, known: true, rtt: 100 * ms},
		{id: 2, loss: 0.05, n: 2000, known: true, judged: true, rtt: 100 * ms},
	}
	if got := choose(three, []uint8{0, 1}, 2, 0); !reflect.DeepEqual(got, []uint8{0, 2}) {
		t.Errorf("of two that carry, one losing a fifth, and a third losing a twentieth: %v, want [0 2]", got)
	}
	three[1].loss = 0.06
	if got := choose(three, []uint8{0, 1}, 2, 0); !reflect.DeepEqual(got, []uint8{0, 1}) {
		t.Errorf("a third path as good as the two that carry: %v, want [0 1]", got)
	}
	if got := choose(three, []uint8{0, 1, 2}, 1, 0); !reflect.DeepEqual(got, []uint8{0}) {
		t.Errorf("three that carry and a limit of one: %v, want [0]", got)
	}
	// And with room, a path that may be as good is let in as without a limit.
	if got := choose(three, []uint8{0}, 2, 0); len(got) != 2 {
		t.Errorf("one that carries, a limit of two, two more as good: %v", got)
	}
}

// A session with one path owes no reports and gets none. When its client opens
// a second path -- a flow on trial -- the first has been sent on for as long
// as the session is old with no word of it, which is what a dead path looks
// like: it is not one, and the traffic stays on it, at both ends, until the
// second is measured well enough to be compared.
func TestTheFirstPathIsNotTakenForDeadWhenASecondOpens(t *testing.T) {
	c, s := pair(t)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(5)), echo: true}
	lp.run(c, s, deadAfter+200*time.Millisecond) // one path: no reports either way
	if c.Multipath() || s.Multipath() {
		t.Fatal("a session with one path has several")
	}
	c.Carry(1)
	s.Carry(1)
	path, ok := c.OpenPath()
	if !ok || path != 1 {
		t.Fatalf("OpenPath: %d, %v", path, ok)
	}
	for i := 0; i < 150; i++ { // 0.3 s: the second path is known by its keepalives, and not judged
		lp.run(c, s, 2*time.Millisecond)
		for _, end := range []*Link{c, s} {
			st := end.Paths()
			if len(st) == 2 && (!st[0].Active || st[1].Active || st[0].Dead) {
				t.Fatalf("after %d rounds with a second path: %+v", i, st)
			}
		}
	}
	if st := s.Paths(); len(st) != 2 {
		t.Fatalf("the server has not heard the second path: %+v", st)
	}
	if lp.sent[1] == 0 {
		t.Fatal("nothing was sent on the second path: the test measured nothing")
	}
}

// The reports for a path come by its way back, which may lose much while the
// way out, the one this end sends on, loses nothing. A second without a
// report is what a dead path looks like, and also what four lost reports
// look like; the silence that makes a path dead is as long as the loss of
// the way back would explain once in a million.
func TestAPathWhoseReportsAreLostIsNotTakenForDead(t *testing.T) {
	for _, tc := range []struct {
		lossIn float64
		known  bool
		want   time.Duration
	}{
		{0, false, time.Second},
		{0, true, time.Second},
		{0.02, true, time.Second},             // 4 reports: 1 s
		{0.10, true, 1500 * time.Millisecond}, // 6
		{0.25, true, 2500 * time.Millisecond}, // 10
		{0.50, true, 5 * time.Second},         // 20
		{0.95, true, 12250 * time.Millisecond},
	} {
		if got := quietFor(tc.lossIn, tc.known); got != tc.want {
			t.Errorf("with %.0f%% lost on the way back (known %v) a path is dead after %v without a report, want %v", 100*tc.lossIn, tc.known, got, tc.want)
		}
	}

	// And on a link: half of what the server sends on the path is lost, the
	// client's own sending arrives whole, and then nothing comes back for two
	// seconds. With nothing lost on the way back the same silence is a death.
	for _, back := range []float64{0.5, 0} {
		c, s := pair(t)
		c.OpenPaths(2)
		rng := rand.New(rand.NewSource(11))
		round := func(heard bool) {
			wires, err := c.Encode([]byte("application datagram"))
			if err != nil {
				t.Fatal(err)
			}
			wires = append(wires, c.PathProbes()...)
			for _, w := range wires {
				if _, err := s.Decode(w); err != nil {
					t.Fatal(err)
				}
			}
			for _, w := range append(s.PathProbes(), s.EncodeAcks()...) {
				if !heard || rng.Float64() < back {
					continue
				}
				if _, err := c.Decode(w); err != nil {
					t.Fatal(err)
				}
			}
			for _, w := range c.EncodeAcks() {
				if _, err := s.Decode(w); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(2 * time.Millisecond)
		}
		for end := time.Now().Add(1500 * time.Millisecond); time.Now().Before(end); {
			round(true)
		}
		for _, st := range c.Paths() {
			if st.Dead || !st.InKnown || math.Abs(st.LossIn-back) > 0.1 {
				t.Fatalf("with %.0f%% lost on the way back, before the silence: %+v", 100*back, st)
			}
		}
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); {
			round(false)
		}
		for _, st := range c.Paths() {
			if st.Dead != (back == 0) {
				t.Errorf("with %.0f%% lost on the way back and nothing heard for 2 s, path %d dead: %v", 100*back, st.ID, st.Dead)
			}
		}
	}
}

// The count a session's rest is earned on is of the paths the peer's traffic
// comes by. A second path that loses half of what it carries, and so carries
// nothing but keepalives, loses those: that is no loss of the traffic, and
// the count says so, where the count over every path does not.
func TestKeepalivesLostOnAPathNotInUseAreNotTheSessionsLoss(t *testing.T) {
	c, s := pair(t)
	c.OpenPaths(2)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(9))}
	lp.loss[1] = 0.5
	lp.run(c, s, 3*time.Second)
	if st := c.Paths(); !st[0].Active || st[1].Active {
		t.Fatalf("the client's traffic is not on the first path alone: %+v", st)
	}
	if lp.sent[1] < 50 {
		t.Fatalf("%d keepalives on the second path: too few to have lost any", lp.sent[1])
	}
	got, of := s.Arrived()
	if of < 1000 || got != of {
		t.Errorf("on the path the traffic comes by, %d arrived of %d: nothing was lost on it", got, of)
	}
	if all, allOf := s.sess.Arrived(); allOf-all < 20 {
		t.Fatalf("over every path %d arrived of %d: the second path lost nothing, and the test shows nothing", all, allOf)
	}
}

// The paths the peer sends its traffic on are known by where that traffic
// arrives, and stay known while none does: a path the peer chose is its
// choice still after a pause, however long, and not a path that carries
// nothing. (A client that took it for one gave the path another flow, and
// the server's good one was gone at every pause.)
func TestThePathsThePeerSendsOnAreKnownAcrossAPause(t *testing.T) {
	c, s := pair(t)
	c.OpenPaths(2)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(13)), echo: true}
	lp.loss[0] = 0.3
	lp.run(c, s, 3*time.Second)
	if st := s.Paths(); st[0].Active || !st[1].Active {
		t.Fatalf("the server does not send on the second path alone: %+v", st)
	}
	lp.run(c, s, 2*time.Second) // long enough since the server left the first
	time.Sleep(busyFor + 1500*time.Millisecond)
	st := c.Paths()
	if st[1].DataIn < 0 || st[1].DataIn > 100*time.Millisecond {
		t.Errorf("after a pause, the path the server sent on last had its traffic %v before the last of it", st[1].DataIn)
	}
	if st[0].DataIn >= 0 && st[0].DataIn < time.Second {
		t.Errorf("the path the server left seconds before the pause had its traffic %v before the last of it", st[0].DataIn)
	}
}

// An idle link sends a keepalive every few seconds, and the report of one may
// be lost. When traffic begins again, the path has been unanswered since
// that keepalive: for seconds, and after twenty datagrams of the traffic it
// was a dead path, before a report of them could have come. The silence is
// counted from the first datagram after the pause.
func TestAPathIsNotDeadForAReportLostBeforeAPause(t *testing.T) {
	c, s := pair(t)
	c.OpenPaths(2)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(17))}
	lp.run(c, s, time.Second)
	// One datagram whose report does not come back, and then nothing.
	wires, err := c.Encode([]byte("the last before the pause"))
	if err != nil {
		t.Fatal(err)
	}
	lp.carry(s, wires, true)
	_ = s.EncodeAcks() // lost
	time.Sleep(busyFor + 300*time.Millisecond)
	for i := 0; i < 60; i++ { // traffic again: sixty datagrams at once, thirty a path
		wires, err := c.Encode([]byte("application datagram"))
		if err != nil {
			t.Fatal(err)
		}
		lp.carry(s, wires, true)
	}
	for _, st := range c.Paths() {
		if st.Dead {
			t.Errorf("path %d is dead a moment into the traffic, for a report lost before the pause", st.ID)
		}
	}
	// And a path that stays unanswered while this end sends is dead as before.
	end := time.Now().Add(deadAfter + 300*time.Millisecond)
	for time.Now().Before(end) {
		wires, err := c.Encode([]byte("application datagram"))
		if err != nil {
			t.Fatal(err)
		}
		lp.carry(s, wires, true)
		time.Sleep(5 * time.Millisecond)
	}
	for _, st := range c.Paths() {
		if st.Active && !st.Dead {
			t.Errorf("path %d was sent on for more than a second with no report and is not dead", st.ID)
		}
	}
}

// A flow on trial is set against the flow in use over the time it has been
// on trial, and no other. The whole path's loss moves by the second: here it
// was at a quarter until the trial began and has been at 15 % since, on both
// flows alike. By each flow's own figure the new one loses a tenth less; over
// the same time it loses the same, and the traffic stays. Where it does lose
// less over that time, by more than chance, the traffic moves.
func TestAFlowOnTrialIsComparedOverTheTimeItHasBeenOnTrial(t *testing.T) {
	ms := time.Millisecond
	inUse := candidate{id: 0, loss: 0.21, n: 1500, known: true, paired: true, rtt: 100 * ms}
	trial := candidate{id: 1, loss: 0.15, n: 700, known: true, judged: true, paired: true, rtt: 100 * ms}
	trial.since[0].loss, trial.since[0].n = 0.15, 700
	inUse.since[1].loss, inUse.since[1].n = 0.155, 800 // since the trial began
	if got := choose([]candidate{inUse, trial}, []uint8{0}, 1, 0); !reflect.DeepEqual(got, []uint8{0}) {
		t.Errorf("the two lose alike since the trial began: the traffic is on %v, want [0]", got)
	}
	inUse.since[1].loss = 0.21
	if got := choose([]candidate{inUse, trial}, []uint8{0}, 1, 0); !reflect.DeepEqual(got, []uint8{1}) {
		t.Errorf("the flow in use lost 21 %% while the one on trial lost 15 %%: the traffic is on %v, want [1]", got)
	}
	// The same six points on a tenth of the packets are within chance.
	trial.since[0].n, inUse.since[1].n = 70, 80
	if got := choose([]candidate{inUse, trial}, []uint8{0}, 1, 0); !reflect.DeepEqual(got, []uint8{0}) {
		t.Errorf("six points apart on 70 and 80 packets: the traffic is on %v, want [0]", got)
	}
	// After a pause both figures begin again: nothing is moved on a few packets.
	trial.since[0].n, inUse.since[1].n = 30, 200
	trial.since[0].loss, inUse.since[1].loss = 0, 0.3
	if got := choose([]candidate{inUse, trial}, []uint8{0}, 1, 0); !reflect.DeepEqual(got, []uint8{0}) {
		t.Errorf("thirty packets of the one since a pause: the traffic is on %v, want [0]", got)
	}
}

// A path that carries nothing is compared as it would be carrying: of what
// it delivers, the share that carrying was seen to cost is lost besides.
func TestAPathIsComparedAsItWouldBeWithTheTrafficOnIt(t *testing.T) {
	for _, tc := range []struct {
		use, idle, cost float64
		want            uint8
	}{
		{0.50, 0.20, 0, 1},    // nothing known of what carrying costs: taken at its word
		{0.50, 0.20, 0.40, 0}, // it would lose 52 %
		{0.50, 0.02, 0.30, 1}, // it would lose 31 % against 50
		{0.80, 0.30, 0.60, 1}, // 72 % against 80: the cost is a share of what gets through, not so many points more
	} {
		inUse := candidate{id: 0, loss: tc.use, n: 4000, known: true, judged: true}
		other := candidate{id: 1, loss: tc.idle, n: 1000, known: true, judged: true}
		if got := choose([]candidate{inUse, other}, []uint8{0}, 1, tc.cost); !reflect.DeepEqual(got, []uint8{tc.want}) {
			t.Errorf("in use losing %.0f%%, another losing %.0f%% idle, carrying costs %.0f%% of what gets through: on %v, want path %d",
				100*tc.use, 100*tc.idle, 100*tc.cost, got, tc.want)
		}
	}
}

// Behind a limiter the path with the traffic on it loses what is sent past
// the limit, and the others, on keepalives, lose nothing. The first of them
// to be measured takes the traffic, and loses as much: what carrying adds is
// learned from it, and the traffic stays. A path the traffic would really
// lose less on is still taken.
func TestBehindALimiterTheTrafficDoesNotGoFromPathToPath(t *testing.T) {
	c, s := pair(t)
	c.OpenPaths(3)
	c.Carry(1)
	c.JudgeOn(150)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(1)), limit: 4}
	on := func() uint8 {
		for _, st := range c.Paths() {
			if st.Active {
				return st.ID
			}
		}
		return 255
	}
	moves, last := 0, on()
	watch := func(d time.Duration) {
		for end := time.Now().Add(d); time.Now().Before(end); {
			lp.run(c, s, 100*time.Millisecond)
			if now := on(); now != last {
				moves, last = moves+1, now
			}
		}
	}
	watch(10 * time.Second)
	c.ps.mu.Lock()
	load := c.ps.load
	c.ps.mu.Unlock()
	if moves != 1 || load < 0.3 {
		t.Fatalf("the traffic moved %d times in 10 s among three paths that lose alike under it (want once), and carrying is taken to cost %.0f%% of what a path delivers (half the traffic is dropped)", moves, 100*load)
	}
	// The path in use now loses 60 % of what the limiter lets through as
	// well: with the traffic on another, less would be lost.
	lp.loss[last] = 0.6
	was := last
	watch(6 * time.Second)
	if moves != 2 || last == was {
		t.Fatalf("the traffic moved %d times in all and is on path %d: want it moved once more, off path %d which loses most", moves, last, was)
	}
}

// What carrying costs was measured at a rate: with the session sending less
// it counts for less, in proportion, and for no more when it sends more.
func TestWhatCarryingAddsCountsByTheRate(t *testing.T) {
	ps := &pathSet{load: 0.4, loadRate: 1000}
	for _, tc := range []struct{ rate, want float64 }{{1000, 0.4}, {2000, 0.4}, {250, 0.1}, {0, 0}} {
		if ps.rate = tc.rate; math.Abs(ps.loadNow()-tc.want) > 1e-9 {
			t.Errorf("measured as 40%% at 1000 datagrams a second: at %.0f it counts as %.3f, want %.3f", tc.rate, ps.loadNow(), tc.want)
		}
	}
}
