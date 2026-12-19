// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package cc is the measurement core of tsubasa's congestion control. It turns
// delivery feedback (ACKs reporting the highest packet the peer received on a
// path, when by its own clock, how long it then held the ACK, and how many
// packets and bytes it has had in all) into the signals a model-based
// controller and a path scheduler need:
//
//	BtlBw  -- bottleneck bandwidth, the windowed-max delivery rate (bytes/sec)
//	MinRTT -- the windowed-min round-trip time
//	Queue  -- the queueing delay on the way to the peer, and only on that way
//	Loss   -- the fraction of what was sent that did not arrive
//
// The round trip is measured with the receiver's hold taken out, and the queue
// from the receiver's own arrival clock: the two clocks differ by an unknown
// constant, which the minimum over a window removes. So a queue on the way back
// -- the other direction's traffic -- is not read as one on the way out.
//
// These are exactly what Brutal makes the operator guess; here they are
// measured (the BBR/Copa approach). A later pacer multiplies BtlBw by a gain and
// uses RTT inflation above MinRTT -- not loss -- as the congestion signal, so a
// lossy link does not trigger back-off (loss is recovered by package fec
// instead). Estimator measures those signals and Pacer enforces the resulting
// rate in the relay data path.
package cc

import (
	"math"
	"sync"
	"time"
)

// Estimator is safe for concurrent OnSend / OnAck / readers.
type Estimator struct {
	mu sync.Mutex

	// sent is the last sendRing sends, each at the place its counter's low
	// bits give: what a report needs is the send record of one recent packet,
	// and this holds every packet up to sendRing-1 behind the newest. (It was
	// a map that grew to as many entries and then dropped one at random for
	// each new one: a report a thousand packets behind found its record nine
	// times in ten, one ten thousand behind half the time, and every send
	// paid for the map.) Made at the first send.
	sent []sendInfo

	minRTT    time.Duration
	minRTTAt  time.Time
	rttWindow time.Duration
	lastRTT   time.Duration

	btlBw    float64 // bytes/sec
	btlBwAt  time.Time
	bwWindow time.Duration

	epoch time.Time // the sender's clock zero for one-way delays: its first send

	owd   windowedMin   // one-way delay to the peer, on (receiver clock - sender clock)
	queue time.Duration // the last sample's excess over that minimum

	last     Ack // the newest report: baseline for rate and loss
	haveLast bool

	// Loss: packets sent and packets the receiver counted, each decayed with the
	// same time constant so that the ratio follows the path.
	lossSent, lossRecv float64
	lossCounted        float64 // packets the loss was ever measured on, not aged: since Reset
	lossAt             time.Time
	// The same sums counted from each of Marks moments (Mark): what the path
	// has lost since something else began, aged as the sums above are.
	since [Marks]struct{ sent, recv float64 }
}

// Marks is how many moments an Estimator counts its loss from (Mark,
// LossSince).
const Marks = 16

// Ack is what the receiving end reports about one path.
type Ack struct {
	Ctr     uint64        // the highest packet it has received, by the counter it was sent under
	Number  uint64        // that packet's number on the path: one more than the packets sent before it
	Packets uint64        // packets it has received on the path in all
	Bytes   uint64        // and their bytes
	RecvAt  time.Duration // its clock when Ctr arrived
	Hold    time.Duration // how long it then waited before sending this report
}

// Sample is what one report told the sender.
type Sample struct {
	RTT   time.Duration // round trip of the reported packet, the receiver's hold taken out; 0 if it was not tracked
	Queue time.Duration // queueing delay on the way to the receiver, valid when RTT is
}

// lossTau is the time constant of the loss estimate. A path's loss moves over
// minutes, not seconds (measured: a path's advantage over its neighbours lasts
// tens of minutes), and a path that carries only keepalives sends few packets
// to measure by: fifteen seconds of them is a few hundred.
const lossTau = 15 * time.Second

// windowedMin is the minimum of the samples of the last window to two windows:
// two halves, the older dropped when the newer is full.
type windowedMin struct {
	window    time.Duration
	cur, prev time.Duration
	curAt     time.Time
	haveCur   bool
	havePrev  bool
}

func (w *windowedMin) add(v time.Duration, now time.Time) time.Duration {
	if !w.haveCur {
		w.cur, w.curAt, w.haveCur = v, now, true
	} else if now.Sub(w.curAt) > w.window {
		w.prev, w.havePrev = w.cur, true
		w.cur, w.curAt = v, now
	} else if v < w.cur {
		w.cur = v
	}
	if w.havePrev && w.prev < w.cur {
		return w.prev
	}
	return w.cur
}

// min is the minimum as add last left it; ok is false before any sample.
func (w *windowedMin) min() (v time.Duration, ok bool) {
	if !w.haveCur {
		return 0, false
	}
	if w.havePrev && w.prev < w.cur {
		return w.prev, true
	}
	return w.cur, true
}

type sendInfo struct {
	ctr   uint64
	at    time.Duration // since epoch
	bytes int32
	set   bool
}

// sendRing is how many sends are remembered: at 1200 bytes a packet, a third
// of a second at 500 Mbit/s.
const sendRing = 1 << 14

// New returns an Estimator with 10-second min/max windows.
func New() *Estimator {
	return &Estimator{
		rttWindow: 10 * time.Second,
		bwWindow:  10 * time.Second,
		owd:       windowedMin{window: 10 * time.Second},
	}
}

// NewAt is New with the sender's clock zero given. The estimators of the paths
// of one session, made with one zero, measure one-way delays that can be
// compared with each other (Out).
func NewAt(epoch time.Time) *Estimator {
	e := New()
	e.epoch = epoch
	return e
}

// OnSend records that the packet with monotonic counter ctr (wire size bytes)
// left at time now.
func (e *Estimator) OnSend(ctr uint64, bytes int, now time.Time) {
	e.mu.Lock()
	if e.epoch.IsZero() {
		e.epoch = now
	}
	if e.sent == nil {
		e.sent = make([]sendInfo, sendRing)
	}
	e.sent[ctr%sendRing] = sendInfo{ctr: ctr, at: now.Sub(e.epoch), bytes: int32(bytes), set: true}
	e.mu.Unlock()
}

// sentAt is the record of the send with counter ctr, if it is still kept.
func (e *Estimator) sentAt(ctr uint64) *sendInfo {
	if e.sent == nil {
		return nil
	}
	if si := &e.sent[ctr%sendRing]; si.set && si.ctr == ctr {
		return si
	}
	return nil
}

// OnAck takes the receiver's report a, observed at now, and returns what it
// says about the reported packet.
func (e *Estimator) OnAck(a Ack, now time.Time) Sample {
	e.mu.Lock()
	defer e.mu.Unlock()

	var sample Sample
	if si := e.sentAt(a.Ctr); si != nil {
		// The receiver held the report for a.Hold: that is not the path's time.
		// On a path faster than the clocks' steps the difference, or the whole
		// elapsed time, can come out as nothing; a round trip is never nothing, and
		// the sample is still one.
		if elapsed := now.Sub(e.epoch) - si.at; elapsed >= 0 {
			rtt := max(elapsed-a.Hold, time.Microsecond)
			sample.RTT = rtt
			e.lastRTT = rtt
			if e.minRTT == 0 || rtt < e.minRTT || now.Sub(e.minRTTAt) > e.rttWindow {
				e.minRTT, e.minRTTAt = rtt, now
			}
			// Arrival by the receiver's clock less departure by this one: the way
			// out's delay plus the constant by which the clocks differ. Its excess
			// over the window's minimum is the queue on the way out.
			owd := a.RecvAt - si.at
			sample.Queue = owd - e.owd.add(owd, now)
			e.queue = sample.Queue
		}
		si.set = false // a report of the same packet again measures nothing new
	}

	if e.haveLast && (a.Bytes < e.last.Bytes || a.Packets < e.last.Packets || a.Number < e.last.Number) {
		// A report overtaken on the path by a later one. What it says is already
		// known, so it says nothing about rate or loss -- and the counts are
		// unsigned: their differences would wrap.
		return sample
	}
	if e.haveLast {
		// The rate at which the receiver took the bytes, by its own clock: the
		// time the reports spent coming back does not enter into it. Nor does the
		// hold: nothing arrives in order after a report's packet and before the
		// report, so its totals are those of the moment that packet arrived.
		dt := (a.RecvAt - e.last.RecvAt).Seconds()
		db := float64(a.Bytes - e.last.Bytes)
		if dt > 0 && db > 0 {
			if rate := db / dt; rate > e.btlBw || now.Sub(e.btlBwAt) > e.bwWindow {
				e.btlBw, e.btlBwAt = rate, now
			}
		}
		if sent := a.Number - e.last.Number; sent > 0 {
			e.decayLoss(now)
			e.lossSent += float64(sent)
			e.lossCounted += float64(sent)
			e.lossRecv += float64(a.Packets - e.last.Packets)
			for i := range e.since {
				e.since[i].sent += float64(sent)
				e.since[i].recv += float64(a.Packets - e.last.Packets)
			}
		}
	} else {
		e.decayLoss(now) // the first report, or the first after SkipOutage: nothing to add, but time has passed
	}
	e.last, e.haveLast = a, true
	return sample
}

// Loss is the fraction of the packets sent on the path that the receiver has
// not counted, over about the last lossTau. ok is false until enough has been
// sent to say.
func (e *Estimator) Loss() (loss float64, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lossSent < minLossPackets {
		return 0, false
	}
	return math.Min(1, math.Max(0, 1-e.lossRecv/e.lossSent)), true
}

// decayLoss ages the loss sums to now.
func (e *Estimator) decayLoss(now time.Time) {
	if !e.lossAt.IsZero() {
		decay := math.Exp(-now.Sub(e.lossAt).Seconds() / lossTau.Seconds())
		e.lossSent *= decay
		e.lossRecv *= decay
		for i := range e.since {
			e.since[i].sent *= decay
			e.since[i].recv *= decay
		}
	}
	e.lossAt = now
}

// Mark begins the i-th count again: LossSince(i) is from now on the loss of
// what is sent after this moment.
func (e *Estimator) Mark(i int) {
	e.mu.Lock()
	e.since[i].sent, e.since[i].recv = 0, 0
	e.mu.Unlock()
}

// LossSince is the path's loss since Mark(i), aged as Loss is, and how many
// packets it rests on: for comparing two paths over the same time, the time
// since the younger of them began. A path's loss over its last quarter
// minute and another's over its first five seconds are not the same path
// conditions, on a path whose loss moves by the second.
func (e *Estimator) LossSince(i int) (loss, n float64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.since[i]
	if s.sent <= 0 {
		return 0, 0
	}
	return math.Min(1, math.Max(0, 1-s.recv/s.sent)), s.sent
}

// SkipOutage is for a path that was dead and is heard from again: the next
// report starts a new count, so that what was sent into the outage is not taken
// for the path's loss. What was measured before stays, aged by how long the
// outage was.
func (e *Estimator) SkipOutage() {
	e.mu.Lock()
	e.haveLast = false
	e.mu.Unlock()
}

// Out is the shortest delay on the way to the peer in the last window or two,
// plus the constant by which the two ends' clocks differ: of no use by itself,
// and comparable between the paths of one session whose estimators were made
// with one zero (NewAt). A round trip cannot tell a path that is quick out and
// slow back from one that is the reverse, and the two ways of a path are
// routed apart; this is the way an end sends. ok is false before a report.
func (e *Estimator) Out() (d time.Duration, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.owd.min()
}

// Reset forgets all that was measured, for a path whose flow has been
// exchanged for another: the sends it remembers and its clock's zero stay.
func (e *Estimator) Reset() {
	e.mu.Lock()
	e.minRTT, e.lastRTT, e.btlBw, e.queue = 0, 0, 0, 0
	e.owd = windowedMin{window: e.owd.window}
	e.lossSent, e.lossRecv, e.lossCounted, e.haveLast = 0, 0, 0, false
	e.since = [Marks]struct{ sent, recv float64 }{}
	e.mu.Unlock()
}

// LossCounted is how many packets the loss has been measured on since the
// path was made or Reset, with no ageing: whether it has been measured well
// once, where LossSamples is how well it is known now.
func (e *Estimator) LossCounted() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lossCounted
}

// Tally is the loss of packets counted at one end both ways -- how many the
// other end had sent by the newest to arrive, and how many arrived -- over
// about the last lossTau: the figure Estimator.Loss has from reports, for the
// end that makes the reports.
type Tally struct {
	sent, recv         float64
	counted            float64 // packets ever counted, not aged
	at                 time.Time
	lastSent, lastRecv uint64
	have               bool
}

// Add takes the totals as they are now.
func (t *Tally) Add(sent, recv uint64, now time.Time) {
	if !t.at.IsZero() {
		decay := math.Exp(-now.Sub(t.at).Seconds() / lossTau.Seconds())
		t.sent *= decay
		t.recv *= decay
	}
	t.at = now
	if t.have && sent >= t.lastSent && recv >= t.lastRecv {
		t.sent += float64(sent - t.lastSent)
		t.recv += float64(recv - t.lastRecv)
		t.counted += float64(sent - t.lastSent)
	}
	t.lastSent, t.lastRecv, t.have = sent, recv, true
}

// Loss is the fraction that did not arrive, and how many packets that rests
// on; ok is false until there are enough to say.
func (t *Tally) Loss() (loss, n float64, ok bool) {
	if t.sent < minLossPackets {
		return 0, t.sent, false
	}
	return math.Min(1, math.Max(0, 1-t.recv/t.sent)), t.sent, true
}

// Counted is how many packets have been counted since the Tally was made or
// Reset, with no ageing.
func (t *Tally) Counted() float64 { return t.counted }

// Reset forgets what was counted.
func (t *Tally) Reset() { *t = Tally{} }

// ResetLoss forgets the loss measured so far.
func (e *Estimator) ResetLoss() {
	e.mu.Lock()
	e.lossSent, e.lossRecv, e.haveLast = 0, 0, false
	e.mu.Unlock()
}

// LossSamples is how many packets stand behind Loss, as the decay counts them.
func (e *Estimator) LossSamples() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lossSent
}

// minLossPackets is how many packets a loss estimate needs behind it.
const minLossPackets = 50

// Queue is the last sample's queueing delay on the way to the peer.
func (e *Estimator) Queue() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.queue
}

// MinRTT returns the windowed-minimum RTT (0 if none observed yet).
func (e *Estimator) MinRTT() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.minRTT
}

// LastRTT returns the most recent RTT sample (0 if none yet).
func (e *Estimator) LastRTT() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastRTT
}

// BtlBw returns the windowed-maximum delivery rate in bytes/sec (0 if unknown).
func (e *Estimator) BtlBw() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.btlBw
}

// BDP returns the bandwidth-delay product in bytes -- the natural in-flight
// target a pacer aims for.
func (e *Estimator) BDP() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.btlBw * e.minRTT.Seconds()
}
