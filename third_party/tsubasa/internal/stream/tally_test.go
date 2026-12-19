// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"testing"
	"time"
)

// The receiver's account: what arrived, how much, and up to where it waits
// for nothing more. A number not here is waited for as long as packets out
// of order have been late, and then counted missing; one that comes after
// all is taken out of the count, and how late it was is learned from it.
func TestTheAccountOfArrivals(t *testing.T) {
	var a arrivals
	t0 := time.Now()
	at := func(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }
	for pn := uint64(1); pn <= 10; pn++ {
		if pn != 4 {
			a.add(pn, 100, at(int(pn)), true)
		}
	}
	// Nothing has been late yet: what is not here when a number above it is,
	// is taken as lost at once.
	if lost := a.settle(at(10)); !lost || a.settled != 11 || a.missing != 1 || a.bytes != 900 || a.ahead != 0 {
		t.Fatalf("settled %d missing %d bytes %d ahead %d (passed a missing number: %v), want 11, 1, 900, 0", a.settled, a.missing, a.bytes, a.ahead, lost)
	}
	// It arrives after all, 9 ms after the number above it did.
	a.add(4, 100, at(14), true)
	if a.missing != 0 || a.bytes != 1000 || a.lateness() != 9*time.Millisecond {
		t.Fatalf("missing %d bytes %d lateness %v, want 0, 1000, 9ms", a.missing, a.bytes, a.lateness())
	}
	// The same packet again changes nothing.
	a.add(9, 100, at(15), false)
	if a.missing != 0 || a.bytes != 1000 {
		t.Fatalf("a repeated packet was counted: missing %d bytes %d", a.missing, a.bytes)
	}
	// Now 12 is missing when 13 comes. It is waited for: for 9 ms from when
	// 13 arrived, nothing is said to be missing.
	a.add(11, 100, at(20), true)
	a.add(13, 150, at(21), true)
	if lost := a.settle(at(25)); lost || a.settled != 11 || a.missing != 0 || a.ahead != 250 {
		t.Fatalf("settled %d missing %d ahead %d before the wait was over (passed a missing number: %v), want 11, 0, 250", a.settled, a.missing, a.ahead, lost)
	}
	if due := a.settleDue(); !due.Equal(at(29)) {
		t.Fatalf("the settled mark is next due %v after the start, want 29ms: the wait for what is below 11's arrival", due.Sub(t0))
	}
	if lost := a.settle(at(29)); lost || a.settled != 12 {
		t.Fatalf("settled %d (passed a missing number: %v), want 12 and nothing missing: 11 arrived 9 ms ago", a.settled, lost)
	}
	if lost := a.settle(at(30)); !lost || a.settled != 14 || a.missing != 1 || a.ahead != 0 || a.bytes != 1250 {
		t.Fatalf("settled %d missing %d ahead %d bytes %d (passed a missing number: %v), want 14, 1, 0, 1250", a.settled, a.missing, a.ahead, a.bytes, lost)
	}
	if due := a.settleDue(); !due.IsZero() {
		t.Fatal("a wait is due with nothing waited for")
	}
	// The lateness is remembered for one to two spans of arrivals, not for
	// good.
	for pn := uint64(14); pn < 14+2*lateSpan; pn++ {
		a.add(pn, 100, at(40), true)
	}
	if a.lateness() != 0 {
		t.Fatalf("lateness %v after %d arrivals in order, want none", a.lateness(), 2*lateSpan)
	}
}

// What the receiver counts is what the sender sent: packet for packet, byte
// for byte, when nothing is lost.
func TestTheAccountMatchesWhatWasSent(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(randomBytes(40000))
	for i := 0; i < 4; i++ {
		h.trip(nil, nil)
	}
	var sent uint64
	for _, p := range h.sent {
		if pn, _, _, _ := parsePacket(p); pn != 0 {
			sent += uint64(len(p))
		}
	}
	a := &h.b.arr
	a.settle(h.now)
	if a.bytes != sent || a.missing != 0 || a.ahead != 0 || a.top != h.a.pn || h.b.recvNext() != h.a.pn+1 {
		t.Fatalf("the far end counts %d bytes up to packet %d, %d missing, %d not settled, next %d; %d bytes were sent up to packet %d",
			a.bytes, a.top, a.missing, a.ahead, h.b.recvNext(), sent, h.a.pn)
	}
	if f := h.a.far; f.bytes != sent || f.next != h.a.pn+1 {
		t.Fatalf("the sender heard of %d bytes, next %d; it sent %d up to packet %d", f.bytes, f.next, sent, h.a.pn)
	}
}

// Packets that take two paths, one slower by a few milliseconds, arrive out
// of order every time. The first that do are taken for lost, and repairs go
// for them; from how late they then arrive the receiver learns how long to
// wait, and after that nothing is sent for a packet that is only slower.
func TestAPacketThatIsOnlySlowerIsWaitedFor(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	// Each report reaches the sender by itself, as it would 4 ms apart, and
	// the sender sends what it then thinks is needed.
	hear := func(reports [][]byte) {
		for _, p := range reports {
			h.a.onPacket(p, h.now)
		}
		h.turn(h.a)
	}
	round := func() {
		_, _ = s.Write(randomBytes(7000))
		h.turn(h.a)
		pk := h.ab
		h.ab = nil
		h.wait(20 * time.Millisecond)
		for i := 0; i < len(pk); i += 2 { // the fast path
			h.b.onPacket(pk[i], h.now)
		}
		h.turn(h.b)
		early := h.ba
		h.ba = nil
		h.wait(4 * time.Millisecond)
		for i := 1; i < len(pk); i += 2 { // the slow one, 4 ms behind
			h.b.onPacket(pk[i], h.now)
		}
		h.turn(h.b)
		late := h.ba
		h.ba = nil
		h.wait(16 * time.Millisecond)
		hear(early)
		h.wait(4 * time.Millisecond)
		hear(late)
	}
	round()
	round()
	if h.a.repairsSent == 0 {
		t.Fatal("no repair went for the first packets out of order: the test shows nothing")
	}
	if late := h.b.arr.lateness(); late != 4*time.Millisecond {
		t.Fatalf("the receiver takes packets out of order to be %v late, want the 4 ms they were", late)
	}
	h.trip(nil, nil)
	before := h.a.repairsSent
	for i := 0; i < 6; i++ {
		round()
	}
	if n := h.a.repairsSent - before; n != 0 {
		t.Fatalf("%d repairs sent for packets that were only 4 ms slower, once the receiver knew it", n)
	}
	h.trip(nil, nil)
	if got := taken(h.peer()); len(got) != 8*7000 {
		t.Fatalf("%d bytes arrived of %d", len(got), 8*7000)
	}
}

// A report speaks of the oldest stripes and may stop short. A stripe it
// names nothing of, that began before its settled mark, has nothing at the
// far end; one after the last named of a report cut short is not spoken of,
// and is left as it was.
func TestAStripeAReportDoesNotReachIsLeftAsItWas(t *testing.T) {
	for _, more := range []bool{true, false} {
		h := newHand(t, false)
		s, _ := h.a.Open("x:1")
		_, _ = s.Write(randomBytes(3000))
		h.turn(h.a)
		h.wait(5 * time.Millisecond)
		h.a.stripeFull(h.now)
		h.a.stripeClose(h.a.open, h.now, 0)
		_, _ = s.Write(randomBytes(3000))
		h.turn(h.a)
		if len(h.a.stripes) != 2 || h.a.stripes[1].fly != h.a.stripes[1].k {
			t.Fatalf("%d stripes, want two with the second all on its way", len(h.a.stripes))
		}
		first, second := h.a.stripes[0], h.a.stripes[1]
		top := h.a.pn
		// The far end says it has the first stripe's packets but one, and
		// nothing of the second, with every number settled.
		h.a.onTally(&tally{largest: top, settled: top + 1, next: first.first + 1, bytes: 1, more: more,
			stripes: []heldStripe{{first: first.first, packets: first.k - 1}}}, h.now)
		if more {
			if second.fly != second.k || second.missing() != 0 {
				t.Fatalf("a report cut short after the first stripe left the second with %d on their way and %d missing, want %d and 0", second.fly, second.missing(), second.k)
			}
		} else if second.fly != 0 || second.missing() != second.k {
			t.Fatalf("a report that names nothing of the second stripe left it with %d on their way and %d missing, want 0 and %d", second.fly, second.missing(), second.k)
		}
		if first.fly != 0 || first.missing() != 1 {
			t.Fatalf("the first stripe: %d on their way, %d missing, want 0 and 1", first.fly, first.missing())
		}
	}
}

// Reports have no numbers. One that says less than was heard already came
// by a slower path, and what it says is out of date.
func TestAnOlderReportDoesNotUndoANewer(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(randomBytes(3000))
	h.turn(h.a)
	st := h.a.stripes[0]
	top := h.a.pn
	newer := &tally{largest: top, settled: top + 1, next: top, bytes: 3000, stripes: []heldStripe{{first: st.first, packets: st.k - 1}}}
	older := &tally{largest: top - 1, settled: top, next: st.first + 1, bytes: 1000, stripes: []heldStripe{{first: st.first, packets: 1}}}
	h.a.onTally(newer, h.now)
	h.a.onTally(older, h.now)
	if st.got != st.k-1 || st.fly != 0 {
		t.Fatalf("after an older report the stripe is taken to hold %d with %d on their way, want %d and 0 as the newer said", st.got, st.fly, st.k-1)
	}
}

// A number that is waited for and does not come is counted missing when the
// wait is over, and the receiver says so then, without waiting for another
// packet to bring the occasion: the sender has nothing else to learn it by
// short of a probe timeout.
func TestTheWaitForASlowerPacketEndsWithAReport(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	// The receiver sees a packet 4 ms out of order.
	_, _ = s.Write(randomBytes(3000))
	h.turn(h.a)
	pk := h.ab
	h.ab = nil
	h.b.onPacket(pk[0], h.now)
	h.b.onPacket(pk[2], h.now)
	h.wait(4 * time.Millisecond)
	h.b.onPacket(pk[1], h.now)
	h.turn(h.b)
	h.wait(20 * time.Millisecond)
	h.deliver(h.a, nil)
	h.turn(h.a)
	h.ab = nil // whatever went for the packet that was only slower
	if late := h.b.arr.lateness(); late != 4*time.Millisecond {
		t.Fatalf("lateness %v, want 4ms", late)
	}
	// Now one is lost, and what follows it arrives.
	_, _ = s.Write(randomBytes(3000))
	h.turn(h.a)
	pk = h.ab
	h.ab = nil
	if len(pk) < 3 {
		t.Fatalf("%d packets, want three", len(pk))
	}
	sent := h.a.repairsSent
	for _, p := range pk[1:] {
		h.b.onPacket(p, h.now)
	}
	h.turn(h.b)
	h.wait(time.Millisecond)
	h.deliver(h.a, nil)
	h.turn(h.a)
	if h.a.repairsSent != sent {
		t.Fatal("a repair went while the receiver was still waiting for the packet")
	}
	if d := h.b.nextDeadline(h.now); d > 3*time.Millisecond {
		t.Fatalf("the receiver next wakes in %v, want within the 3 ms that are left of the wait", d)
	}
	h.wait(3 * time.Millisecond)
	h.turn(h.b)
	if len(h.ba) == 0 {
		t.Fatal("the wait ended and the receiver said nothing")
	}
	h.deliver(h.a, nil)
	h.turn(h.a)
	if h.a.repairsSent == sent {
		t.Fatal("no repair went once the receiver had given the packet up")
	}
	h.wait(20 * time.Millisecond)
	h.deliver(h.b, nil)
	if got := taken(h.peer()); len(got) != 6000 {
		t.Fatalf("%d bytes arrived of 6000", len(got))
	}
}

// A stripe rebuilt at the far end is named whole while the far end keeps
// it. Once every number below the stripe after it is there, it is not named
// any more: the report's next says it. A sender that heard none of the
// reports that named it takes it as whole by that, and what its packets
// carried as arrived.
func TestAStripeBelowNextIsWhole(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	data := randomBytes(3000)
	_, _ = s.Write(data)
	n := 0
	h.trip(func(i int, p []byte) bool { n++; return n == 2 }, nil) // the second packet is lost; the report of it arrives
	h.trip(nil, func(i int, p []byte) bool { return true })        // the repairs arrive; what the far end says of it is lost
	if got := taken(h.peer()); len(got) != len(data) {
		t.Fatalf("%d of %d bytes: the stripe was not rebuilt", len(got), len(data))
	}
	if len(h.a.stripes) == 0 || h.a.stripes[0].done {
		t.Fatal("the sender has let go of a stripe it heard nothing of: the test shows nothing")
	}
	// More is sent, and all of it arrives: the far end's next goes past the
	// rebuilt stripe, and its reports stop naming it.
	_, _ = s.Write(randomBytes(3000))
	h.turn(h.a)
	h.wait(20 * time.Millisecond)
	h.deliver(h.b, nil)
	h.turn(h.b)
	if len(h.ba) == 0 || namesWhole(h.ba[len(h.ba)-1]) {
		t.Fatal("the far end still names the rebuilt stripe: the test shows nothing")
	}
	h.wait(20 * time.Millisecond)
	h.deliver(h.a, nil)
	h.turn(h.a)
	for i := 0; i < 3; i++ {
		h.trip(nil, nil)
	}
	h.wait(2 * time.Second)
	h.trip(nil, nil)
	s.mu.Lock()
	unacked := s.unacked
	s.mu.Unlock()
	if unacked != 0 {
		t.Fatalf("%d bytes of the stream are not known to have arrived, though every stripe is whole", unacked)
	}
	h.clean("after next passed the rebuilt stripe")
}

// A report names the oldest stripes the far end knows of, and stops at
// maxStripesNamed. The far end forgets the stripes the sender is done with
// when it hears the sender's watermark, which rides on what the sender
// sends: a sender with nothing to send, waiting to hear of a stripe the
// reports stop short of, would wait for good. It sends the watermark.
func TestAReportCutShortDoesNotStayShortOfTheStripeWaitedFor(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(randomBytes(100))
	h.turn(h.a)
	// A ping that is lost: a number nothing fills, at which the far end's
	// next stays, so that it goes on knowing every stripe above.
	h.a.pingDue = true
	h.turn(h.a)
	ping := h.a.pn
	const writes = 2*maxStripesNamed + 8
	for i := 0; i < writes; i++ {
		h.wait(5 * time.Millisecond)
		_, _ = s.Write(randomBytes(100))
		h.turn(h.a)
	}
	if len(h.a.stripes) < writes {
		t.Fatalf("%d stripes for %d writes, want one each: the test shows nothing", len(h.a.stripes), writes)
	}
	// And all of one late stripe is lost.
	victim := h.a.stripes[writes-4].first
	h.wait(20 * time.Millisecond)
	h.deliver(h.b, func(i int, p []byte) bool {
		pn, _, fs, _ := parsePacket(p)
		of, _ := memberOf(pn, fs)
		return pn == ping || of == victim
	})
	h.turn(h.b)
	if len(h.b.sets) <= maxStripesNamed {
		t.Fatalf("the far end knows of %d stripes, want more than a report names: the test shows nothing", len(h.b.sets))
	}
	h.wait(20 * time.Millisecond)
	h.deliver(h.a, nil)
	for i := 0; i < 8; i++ {
		h.trip(nil, nil)
	}
	if got := taken(h.peer()); len(got) != (writes+1)*100 {
		t.Fatalf("%d bytes arrived of %d: the stripe that was lost was never heard of", len(got), (writes+1)*100)
	}
	h.wait(2 * time.Second)
	h.trip(nil, nil)
	h.clean("after the reports reached every stripe")
}

// The watermark can be ahead of everything that has arrived: a packet
// brought it and could not be kept. The report then says no more than that
// nothing is missing below what did arrive, and can still be read.
func TestAReportIsReadWhenTheWatermarkIsAheadOfWhatArrived(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(randomBytes(100))
	h.trip(nil, nil)
	top := h.b.arr.top
	h.b.recvAdvance(top + 10)
	_, _, fs, err := parsePacket(reportPart(nil, h.b.appendReport(nil, h.now)))
	if err != nil || len(fs) != 1 || fs[0].tally.next != top+1 || fs[0].tally.largest != top {
		t.Fatalf("the report: err %v, %d frames, %+v", err, len(fs), fs)
	}
}

// A packet that has arrived is not on its way, whether or not the far end
// has settled the numbers below it: what it waits for is another packet.
func TestWhatArrivedAboveTheSettledMarkIsNotInFlight(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	// The receiver sees a packet 4 ms out of order, and waits as long from
	// then on.
	_, _ = s.Write(randomBytes(3000))
	h.turn(h.a)
	pk := h.ab
	h.ab = nil
	h.b.onPacket(pk[0], h.now)
	h.b.onPacket(pk[2], h.now)
	h.wait(4 * time.Millisecond)
	h.b.onPacket(pk[1], h.now)
	h.turn(h.b)
	h.wait(20 * time.Millisecond)
	h.deliver(h.a, nil)
	h.turn(h.a)
	h.ab = nil
	// Three more packets, of which the first is still to come.
	_, _ = s.Write(randomBytes(3000))
	h.turn(h.a)
	pk = h.ab
	h.ab = nil
	if len(pk) != 3 {
		t.Fatalf("%d packets, want three", len(pk))
	}
	h.b.onPacket(pk[1], h.now)
	h.b.onPacket(pk[2], h.now)
	h.b.ackNow = true
	h.turn(h.b)
	h.deliver(h.a, nil)
	if h.a.far.ahead == 0 || h.a.inflight != len(pk[0]) {
		t.Fatalf("%d bytes in flight with %d arrived above the settled mark, want the %d of the packet still to come", h.a.inflight, h.a.far.ahead, len(pk[0]))
	}
}

// A packet counted missing that arrives after all is told at once: the
// sender is sending repairs for it.
func TestAPacketThatCameAfterAllIsToldAtOnce(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(randomBytes(3000))
	h.turn(h.a)
	pk := h.ab
	h.ab = nil
	h.b.onPacket(pk[0], h.now)
	h.b.onPacket(pk[2], h.now)
	h.turn(h.b) // the report that the second is missing
	if h.b.ackNow || h.b.arr.missing != 1 {
		t.Fatalf("after the report: another due at once %v, %d counted missing, want none due and one missing", h.b.ackNow, h.b.arr.missing)
	}
	h.wait(time.Millisecond)
	h.b.onPacket(pk[1], h.now)
	if !h.b.ackNow || h.b.arr.missing != 0 {
		t.Fatalf("the packet came after all: a report due at once %v, %d counted missing", h.b.ackNow, h.b.arr.missing)
	}
}

// The wait before a probe doubles with each probe timeout, and begins again
// from one round trip's worth as soon as anything arrives.
func TestTheProbeTimeoutBeginsAgainWhenSomethingArrives(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(randomBytes(1000))
	h.turn(h.a)
	h.a.ptoCount = 3
	h.wait(20 * time.Millisecond)
	h.deliver(h.b, nil)
	h.b.ackNow = true
	h.turn(h.b)
	h.wait(20 * time.Millisecond)
	h.deliver(h.a, nil)
	if h.a.ptoCount != 0 {
		t.Fatalf("after a report of what arrived the probe timeout still counts %d", h.a.ptoCount)
	}
}

// When all is done with, a ping goes to carry the watermark there, unless a
// packet that has arrived carried it already.
func TestNoPingCarriesAWatermarkTheFarEndHasHeard(t *testing.T) {
	for _, heard := range []bool{false, true} {
		h := newHand(t, false)
		s, _ := h.a.Open("x:1")
		_, _ = s.Write(randomBytes(1000))
		h.trip(nil, nil)
		h.wait(stripeQuiet)
		h.turn(h.a) // the stripe closes, and all of it is there
		h.trip(nil, nil)
		if len(h.a.stripes) != 0 && !h.a.stripes[0].done || h.a.markDue.IsZero() {
			t.Fatalf("the stripe is not done, or no ping is due for the watermark (due %v): the test shows nothing", !h.a.markDue.IsZero())
		}
		h.ab = nil
		if heard {
			h.a.pingDue = true // a ping of another kind goes meanwhile, and is reported
			h.trip(nil, nil)
			h.ab = nil
		}
		h.wait(markDelay + 10*time.Millisecond)
		h.turn(h.a)
		pings := 0
		for _, p := range h.ab {
			if has(p, fPing) {
				pings++
			}
		}
		if want := map[bool]int{false: 1, true: 0}[heard]; pings != want {
			t.Fatalf("the far end has heard the watermark: %v; %d pings went for it, want %d", heard, pings, want)
		}
	}
}

// A stripe whose packets are all there is whole at once: the wait for
// packets out of order is for numbers that are missing, and none of its are.
func TestAStripeAllThereIsWholeBeforeTheWaitIsOver(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	// The receiver sees a packet 4 ms out of order, and waits as long from
	// then on.
	_, _ = s.Write(randomBytes(3000))
	h.turn(h.a)
	pk := h.ab
	h.ab = nil
	h.b.onPacket(pk[0], h.now)
	h.b.onPacket(pk[2], h.now)
	h.wait(4 * time.Millisecond)
	h.b.onPacket(pk[1], h.now)
	h.turn(h.b)
	h.wait(20 * time.Millisecond)
	h.deliver(h.a, nil)
	h.wait(stripeQuiet)
	h.turn(h.a)
	h.ab = nil
	// Another stripe, closed, and all of it arrives in order.
	_, _ = s.Write(randomBytes(3000))
	h.turn(h.a)
	h.wait(stripeQuiet)
	h.turn(h.a)
	st := h.a.stripes[len(h.a.stripes)-1]
	if !st.closed || st.done {
		t.Fatalf("the stripe: closed %v, done %v: the test shows nothing", st.closed, st.done)
	}
	h.deliver(h.b, nil)
	h.b.ackNow = true
	h.turn(h.b)
	h.deliver(h.a, nil)
	if h.a.far.settled > st.first {
		t.Fatalf("the far end's settled mark, %d, is past the stripe's first packet, %d: the test shows nothing", h.a.far.settled, st.first)
	}
	h.a.stripesReview(h.now)
	if !st.done {
		t.Fatalf("every packet of the stripe is there (next %d), and the sender still waits on it: %d on their way, held %d of %d", h.a.far.next, st.fly, st.got, st.k)
	}
}
