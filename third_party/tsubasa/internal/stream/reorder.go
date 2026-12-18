// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import "time"

// Reordering, taken for loss, sends data again that was on its way. RFC 9002
// declares a packet lost when three later ones are acknowledged or after 9/8
// of a round trip; packets spread over paths of different delay (several
// source ports, tunnel paths) or reordered on the way arrive later than that.
// As RACK does (RFC 8985), the rules adapt: a packet found lost that is
// acknowledged after all widens the time threshold by a quarter of the
// minimum round trip, up to a whole one, and while it is widened the count of
// later packets acknowledged is not taken as a sign of loss at all -- how
// many packets a given reordering spans depends on the rate. Sixty-four round
// trips without another such packet narrow the time threshold a step; back at
// none, the count rule returns.
//
// A packet a tail repair may have rebuilt is acknowledged late without having
// been reordered: those are not counted.

type reorder struct {
	widen     int // the time threshold's extra, in quarters of the minimum round trip
	recent    [64]uint64
	next      int
	quietFrom time.Time // since when no packet found lost has turned up
}

const (
	maxReorderWiden  = 4
	reorderQuietRTTs = 64
)

// countRule says whether packets acknowledged after one may declare it lost.
func (r *reorder) countRule() bool { return r.widen == 0 }

// extra is how much the time threshold is widened.
func (r *reorder) extra(minRTT time.Duration) time.Duration {
	return minRTT / 4 * time.Duration(r.widen)
}

// declared notes a packet found lost; repairable says a tail repair covers it.
func (r *reorder) declared(pn uint64, repairable bool) {
	if repairable {
		return
	}
	r.recent[r.next] = pn + 1 // 0 is an empty slot
	r.next = (r.next + 1) % len(r.recent)
}

// covered notes a packet that a round of tail repairs covers. One found lost
// before is forgotten: the repairs went out at the burst's end, after its
// loss was known from the packets behind it, and the receiver may rebuild it
// from them.
func (r *reorder) covered(pn uint64) {
	for i, v := range r.recent {
		if v == pn+1 {
			r.recent[i] = 0
		}
	}
}

// acked looks for packets found lost among those an ACK covers, widens the
// time threshold for each, and says how many there were.
func (r *reorder) acked(ranges []ackRange, now time.Time) int {
	n := 0
	for i, v := range r.recent {
		if v == 0 || !inRanges(ranges, v-1) {
			continue
		}
		r.recent[i] = 0
		n++
		r.widen = min(r.widen+1, maxReorderWiden)
		r.quietFrom = now
	}
	return n
}

// decay narrows the time threshold a step after a quiet spell.
func (r *reorder) decay(now time.Time, srtt time.Duration) {
	if r.widen == 0 || srtt <= 0 || now.Sub(r.quietFrom) < reorderQuietRTTs*srtt {
		return
	}
	r.quietFrom = now
	r.widen--
}
