// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package calib

import (
	"context"
	"math/rand"
	mrand "math/rand/v2"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// countingCalibrator is lossyCalibrator that also counts what a run costs:
// the requests it sends and the probes it asks for.
func countingCalibrator(pass func(int) bool, loss float64, seed int64, requests, probes, bytes *int) *Calibrator {
	rng := rand.New(rand.NewSource(seed))
	s := Settings{RoundTimeout: time.Nanosecond, Repeat: 3, MinWire: 40, MaxWire: 1452}
	var c *Calibrator
	sendReq := func(gen uint32, specs []frame.ProbeSpec) error {
		*requests++
		for _, sp := range specs {
			*probes += int(sp.Count)
			*bytes += int(sp.Count) * int(sp.Size)
		}
		if rng.Float64() < loss {
			return nil
		}
		for _, sp := range specs {
			for k := 0; k < int(sp.Count); k++ {
				if pass(int(sp.Size)) && rng.Float64() >= loss {
					c.OnProbe(gen, int(sp.Size))
				}
			}
		}
		return nil
	}
	c = New(s, sendReq, func(sizing.Window, int) {})
	c.rng = mrand.New(mrand.NewPCG(uint64(seed), 0x63616c6962))
	return c
}

// TestCalibrationSweep measures, over many runs with other draws than the
// tests above, how often a calibration answers, how often its answer is wrong,
// and what a run costs. CALIB_SWEEP is the number of runs at each loss rate.
func TestCalibrationSweep(t *testing.T) {
	runs, _ := strconv.Atoi(os.Getenv("CALIB_SWEEP"))
	if runs <= 0 {
		t.Skip("CALIB_SWEEP not set")
	}
	const lo, hi, pmtu = 340, 560, 1200
	for _, path := range []struct {
		name string
		pass func(int) bool
		good func(win sizing.Window, mtu int) bool
	}{
		{"a window [340,560] and a path MTU of 1200", func(sz int) bool { return (sz < lo || sz > hi) && sz <= pmtu },
			func(w sizing.Window, mtu int) bool { return w.Lo == lo && w.Hi == hi && mtu == pmtu }},
		{"no window, every size passes", func(int) bool { return true },
			func(w sizing.Window, mtu int) bool { return !(w.Hi >= w.Lo && w.Hi > 0) && mtu == 1452 }},
	} {
		for _, loss := range []float64{0, 0.05, 0.2, 0.3, 0.4} {
			answered, wrong, requests, probes, bytes := 0, 0, 0, 0, 0
			for seed := int64(100000); seed < 100000+int64(runs); seed++ {
				c := countingCalibrator(path.pass, loss, seed, &requests, &probes, &bytes)
				win, ok := c.Calibrate(context.Background())
				if !ok {
					continue
				}
				mtu, ok := c.discoverMTU(context.Background(), win)
				if !ok {
					continue
				}
				answered++
				if !path.good(win, mtu) {
					wrong++
				}
			}
			t.Logf("%s, loss %2.0f%%: %5d of %d runs answered, %4d wrong (1 in %.0f); a run: %.1f requests, %.0f probes, %.0f kB",
				path.name, 100*loss, answered, runs, wrong, float64(answered)/float64(max(wrong, 1)),
				float64(requests)/float64(runs), float64(probes)/float64(runs), float64(bytes)/float64(runs)/1e3)
		}
	}
}
