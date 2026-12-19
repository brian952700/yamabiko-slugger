// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	mrand "math/rand/v2"

	"github.com/AFK-in-RL/tsubasa/internal/frame"
)

// probeSizes is the order to send a calibration request's probes in: every
// size as many times as asked, shuffled. Sent spec by spec they would climb in
// a staircase of equal-length runs (three of 64 bytes, three of 128, ...), a
// shape that marks the flow each time it recalibrates. The peer counts arrivals
// per size and does not look at their order.
func probeSizes(specs []frame.ProbeSpec) []int {
	var sizes []int
	for _, sp := range specs {
		for i := 0; i < int(sp.Count); i++ {
			sizes = append(sizes, int(sp.Size))
		}
	}
	mrand.Shuffle(len(sizes), func(i, j int) { sizes[i], sizes[j] = sizes[j], sizes[i] })
	return sizes
}
