// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"slices"
	"testing"

	"github.com/AFK-in-RL/tsubasa/internal/frame"
)

// Every probe asked for is sent, as many times as asked, and the order is not
// the staircase the request lists them in.
func TestProbeSizesSendsEachAsAskedInNoFixedOrder(t *testing.T) {
	specs := []frame.ProbeSpec{{Size: 64, Count: 3}, {Size: 128, Count: 3}, {Size: 256, Count: 3}, {Size: 512, Count: 3}, {Size: 1400, Count: 3}}
	var stair []int
	for _, sp := range specs {
		for i := 0; i < int(sp.Count); i++ {
			stair = append(stair, int(sp.Size))
		}
	}
	orders := map[string]bool{}
	for n := 0; n < 50; n++ {
		got := probeSizes(specs)
		sorted := slices.Clone(got)
		slices.Sort(sorted)
		if !slices.Equal(sorted, stair) {
			t.Fatalf("sent %v, want each of %v as many times as asked", got, stair)
		}
		orders[string(fmtInts(got))] = true
	}
	// 15 probes have 15!/(3!^5) orders; 50 draws all coming out the same, or
	// all as the staircase, means they are not drawn.
	if len(orders) < 40 || orders[string(fmtInts(stair))] && len(orders) == 1 {
		t.Fatalf("50 requests were answered in %d orders", len(orders))
	}
}

func fmtInts(v []int) []byte {
	var b []byte
	for _, x := range v {
		b = append(b, byte(x>>8), byte(x))
	}
	return b
}
