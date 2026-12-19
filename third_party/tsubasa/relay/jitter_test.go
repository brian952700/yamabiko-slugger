// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"testing"
	"time"
)

// Every jittered interval stays within jitterSpread of the nominal one, they
// are not all one value, and they average to about the nominal interval.
func TestJitteredStaysNearAndVaries(t *testing.T) {
	const d = 15 * time.Second
	lo := time.Duration(float64(d) * (1 - jitterSpread))
	hi := time.Duration(float64(d) * (1 + jitterSpread))
	seen := map[time.Duration]bool{}
	var sum time.Duration
	const n = 2000
	for i := 0; i < n; i++ {
		j := jittered(d)
		if j < lo || j > hi {
			t.Fatalf("jittered(%v) = %v, outside [%v, %v]", d, j, lo, hi)
		}
		seen[j] = true
		sum += j
	}
	if len(seen) < n/2 {
		t.Fatalf("%d draws gave only %d distinct intervals", n, len(seen))
	}
	// The mean of 2000 uniform draws over ±4.5 s is within 0.3 s of 15 s with a
	// probability far beyond any test's needs (its standard error is about 0.06 s).
	if mean := sum / n; mean < d-300*time.Millisecond || mean > d+300*time.Millisecond {
		t.Fatalf("mean interval %v, want about %v", mean, d)
	}
	if jittered(0) != 0 || jittered(-time.Second) != -time.Second {
		t.Fatal("a zero or negative interval must pass through unchanged")
	}
}
