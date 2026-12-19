// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	mrand "math/rand/v2"
	"time"
)

// jitterSpread is how far a jittered interval strays from the nominal one, each
// way, as a fraction of it.
const jitterSpread = 0.3

// jittered is d stretched or shrunk by up to jitterSpread, drawn afresh on each
// call. Something sent on a fixed beat (a keepalive every 15 s to the
// millisecond) is a pattern an observer can match a flow by; drawn intervals
// average to the same rate without making one.
func jittered(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	f := 1 - jitterSpread + 2*jitterSpread*mrand.Float64()
	return time.Duration(float64(d) * f)
}
