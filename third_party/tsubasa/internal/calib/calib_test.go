// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package calib

import (
	"context"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// synthCalibrator wires a Calibrator to a synthetic path described by pass(size):
// a probe arrives iff pass(size) is true.
func synthCalibrator(pass func(int) bool) *Calibrator {
	s := Settings{RoundTimeout: time.Millisecond, Repeat: 3, MinWire: 40, MaxWire: 1452}
	var c *Calibrator
	sendReq := func(gen uint32, specs []frame.ProbeSpec) error {
		for _, sp := range specs {
			if pass(int(sp.Size)) {
				for k := 0; k < int(sp.Count); k++ {
					c.OnProbe(gen, int(sp.Size))
				}
			}
		}
		return nil
	}
	c = New(s, sendReq, func(sizing.Window, int) {})
	return c
}

func TestCalibrateFindsWindowToTheByte(t *testing.T) {
	const lo, hi = 340, 560 // wire window the synthetic middlebox drops
	c := synthCalibrator(func(sz int) bool { return sz < lo || sz > hi })
	win, ok := c.Calibrate(context.Background())
	if !ok {
		t.Fatal("calibrate returned not-ok")
	}
	if win.Lo != lo || win.Hi != hi {
		t.Fatalf("discovered [%d,%d], want [%d,%d]", win.Lo, win.Hi, lo, hi)
	}
}

func TestCalibrateNoWindow(t *testing.T) {
	c := synthCalibrator(func(int) bool { return true }) // nothing dropped
	win, ok := c.Calibrate(context.Background())
	if !ok {
		t.Fatal("calibrate returned not-ok")
	}
	if win.Hi >= win.Lo && win.Hi > 0 {
		t.Fatalf("expected inactive window, got [%d,%d]", win.Lo, win.Hi)
	}
}

func TestCalibrateWindowReachingMTU(t *testing.T) {
	// Everything from 800 up to the MTU is dropped; no pass point above.
	c := synthCalibrator(func(sz int) bool { return sz < 800 })
	win, ok := c.Calibrate(context.Background())
	if !ok {
		t.Fatal("calibrate returned not-ok")
	}
	if win.Lo != 800 || win.Hi != c.s.MaxWire {
		t.Fatalf("discovered [%d,%d], want [800,%d]", win.Lo, win.Hi, c.s.MaxWire)
	}
}

func TestDiscoverMTU(t *testing.T) {
	const lo, hi, pmtu = 340, 560, 1200
	// Window [340,560] dropped; above the window everything up to the PMTU passes,
	// and oversized datagrams (> PMTU) are dropped (fragmented then filtered).
	c := synthCalibrator(func(sz int) bool { return (sz < lo || sz > hi) && sz <= pmtu })
	win, ok := c.Calibrate(context.Background())
	if !ok || win.Lo != lo || win.Hi != hi {
		t.Fatalf("window [%d,%d] ok=%v, want [%d,%d]", win.Lo, win.Hi, ok, lo, hi)
	}
	if got, ok := c.discoverMTU(context.Background(), win); !ok || got != pmtu {
		t.Fatalf("discovered PMTU %d (ok=%v), want %d", got, ok, pmtu)
	}
}

func TestDiscoverMTUFullPath(t *testing.T) {
	// No fragmentation issue: the ceiling itself passes -> no reduction.
	c := synthCalibrator(func(sz int) bool { return sz < 340 || sz > 560 })
	if got, ok := c.discoverMTU(context.Background(), sizing.Window{Lo: 340, Hi: 560}); !ok || got != c.s.MaxWire {
		t.Fatalf("discovered PMTU %d (ok=%v), want ceiling %d", got, ok, c.s.MaxWire)
	}
}

func TestCalibratePathDead(t *testing.T) {
	c := synthCalibrator(func(int) bool { return false }) // nothing arrives
	if _, ok := c.Calibrate(context.Background()); ok {
		t.Fatal("expected not-ok when nothing passes")
	}
}

func TestSettingsClampProbeWireFields(t *testing.T) {
	s := Settings{
		Sizes:   []int{-1, 32, 70000},
		Repeat:  999,
		MinWire: 64,
		MaxWire: 70000,
	}.withDefaults()
	if s.Repeat != maxProbeRepeat {
		t.Fatalf("Repeat = %d, want %d", s.Repeat, maxProbeRepeat)
	}
	if s.MaxWire != maxProbeWire {
		t.Fatalf("MaxWire = %d, want %d", s.MaxWire, maxProbeWire)
	}
	want := []int{64, maxProbeWire}
	if len(s.Sizes) != len(want) {
		t.Fatalf("Sizes = %v, want %v", s.Sizes, want)
	}
	for i := range want {
		if s.Sizes[i] != want[i] {
			t.Fatalf("Sizes = %v, want %v", s.Sizes, want)
		}
	}
}

func TestSettingsDefaultsDoNotMutateCallerSizes(t *testing.T) {
	sizes := []int{512, 64}
	_ = (Settings{Sizes: sizes}).withDefaults()
	if sizes[0] != 512 || sizes[1] != 64 {
		t.Fatalf("withDefaults mutated caller slice: %v", sizes)
	}
}

// Each run's coarse sweep moves every configured size, by no more than a
// quarter of the gap to its nearer neighbour nor coarseJitter bytes, so the
// sweep keeps its coverage while no two runs ask for the same sizes.
func TestCoarseSweepMovesEachRun(t *testing.T) {
	c := New(Settings{}, func(uint32, []frame.ProbeSpec) error { return nil }, func(sizing.Window, int) {})
	base := c.s.Sizes
	seen := map[string]bool{}
	for n := 0; n < 100; n++ {
		got := c.coarse()
		if len(got) != len(base) {
			t.Fatalf("coarse sweep %v has %d sizes, configured %d", got, len(got), len(base))
		}
		key := ""
		for i, sz := range got {
			gap := coarseJitter * 4
			if i > 0 {
				gap = min(gap, base[i]-base[i-1])
			}
			if i+1 < len(base) {
				gap = min(gap, base[i+1]-base[i])
			}
			if d := sz - base[i]; d < -gap/4 || d > gap/4 {
				t.Fatalf("size %d moved to %d, more than %d", base[i], sz, gap/4)
			}
			if i > 0 && sz <= got[i-1] {
				t.Fatalf("coarse sweep %v is not ascending", got)
			}
			if sz < c.s.MinWire || sz > c.s.MaxWire {
				t.Fatalf("size %d outside [%d, %d]", sz, c.s.MinWire, c.s.MaxWire)
			}
			key += string(rune(sz))
		}
		seen[key] = true
	}
	if len(seen) < 90 {
		t.Fatalf("100 runs asked for only %d different sweeps", len(seen))
	}
}

// A request lists its sizes in a shuffled order, not as a staircase.
func TestRequestsAreShuffled(t *testing.T) {
	orders := map[string]bool{}
	c := New(Settings{RoundTimeout: time.Millisecond}, func(gen uint32, specs []frame.ProbeSpec) error {
		key := ""
		for _, sp := range specs {
			key += string(rune(sp.Size))
		}
		orders[key] = true
		return nil
	}, func(sizing.Window, int) {})
	sizes := []int{64, 128, 256, 512, 1024, 1400}
	for n := 0; n < 30; n++ {
		if _, ok := c.round(context.Background(), sizes); !ok {
			t.Fatal("round cancelled")
		}
	}
	if len(orders) < 20 {
		t.Fatalf("30 requests of six sizes came in %d orders", len(orders))
	}
}

// Runs come Interval apart give or take intervalSpread, not on a fixed beat.
func TestRunsAreNotOnAFixedBeat(t *testing.T) {
	c := New(Settings{Interval: 5 * time.Minute}, func(uint32, []frame.ProbeSpec) error { return nil }, func(sizing.Window, int) {})
	lo := time.Duration(float64(5*time.Minute) * (1 - intervalSpread))
	hi := time.Duration(float64(5*time.Minute) * (1 + intervalSpread))
	seen := map[time.Duration]bool{}
	for n := 0; n < 100; n++ {
		w := c.nextInterval()
		if w < lo || w > hi {
			t.Fatalf("a wait of %v, outside [%v, %v]", w, lo, hi)
		}
		seen[w] = true
	}
	if len(seen) < 90 {
		t.Fatalf("100 waits took %d values", len(seen))
	}
}

// scripted is a calibrator on a path the test plays by hand: for each request,
// in turn, how many of the size's probes and of the canary's arrive (-1: the
// request itself is lost). asked records what each request asked for.
func scripted(size, canary int, script [][2]int, asked *[][2]int) *Calibrator {
	var c *Calibrator
	c = New(Settings{RoundTimeout: time.Nanosecond, Repeat: 3, MinWire: 40, MaxWire: 1452}, func(gen uint32, specs []frame.ProbeSpec) error {
		var want [2]int
		for _, sp := range specs {
			if int(sp.Size) == size {
				want[0] = int(sp.Count)
			} else {
				want[1] = int(sp.Count)
			}
		}
		*asked = append(*asked, want)
		i := len(*asked) - 1
		if i >= len(script) || script[i][0] < 0 {
			return nil
		}
		for k := 0; k < min(script[i][0], want[0]); k++ {
			c.OnProbe(gen, size)
		}
		for k := 0; k < min(script[i][1], want[1]); k++ {
			c.OnProbe(gen, canary)
		}
		return nil
	}, func(sizing.Window, int) {})
	c.canary = canary
	return c
}

// "This size is dropped" is believed when chance no longer explains the probes
// that did not arrive, at the loss the canary's probes showed beside them: on
// a path that loses nothing after two requests, on one that loses much after
// more probes, asked for as the loss calls for and no more than maxAsk at a
// time; and one arrival says the size passes, whatever went before.
func TestDroppedIsBelievedWhenChanceNoLongerExplainsIt(t *testing.T) {
	const size, canary = 400, 64
	all := 99 // every probe asked for arrives

	// Nothing lost: three probes, then the six more it takes (three that all
	// arrive leave the loss at a fifth for all they say, and a fifth to the
	// ninth power is under one in a million).
	var asked [][2]int
	drop, ok := scripted(size, canary, [][2]int{{0, all}, {0, all}}, &asked).dropped(context.Background(), size)
	if !drop || !ok || len(asked) != 2 || asked[0] != [2]int{3, 3} || asked[1] != [2]int{6, 6} {
		t.Errorf("a path that loses nothing: dropped %v ok %v after requests %v; want dropped after {3 3} and {6 6}", drop, ok, asked)
	}

	// One request alone is never believed, whatever it shows.
	asked = nil
	if drop, ok := scripted(size, canary, [][2]int{{0, all}}, &asked).dropped(context.Background(), size); drop || ok {
		t.Errorf("one request that showed the canary and not the size, then silence: dropped %v ok %v; want no answer", drop, ok)
	}

	// The canary loses two probes in three: far more probes are needed, and
	// they are asked for, sixteen at a time at most.
	asked = nil
	lossy := make([][2]int, 0, 12)
	for i := 0; i < 12; i++ {
		lossy = append(lossy, [2]int{0, 1}) // of whatever is asked, one canary probe arrives
	}
	drop, ok = scripted(size, canary, lossy, &asked).dropped(context.Background(), size)
	sent := 0
	for i, a := range asked {
		if a[0] > maxAsk || a[0] != a[1] {
			t.Errorf("request %d asked for %d probes of the size and %d of the canary; want as many of each, %d at most", i, a[0], a[1], maxAsk)
		}
		sent += a[0]
	}
	if len(asked) < 4 || asked[1][0] != maxAsk {
		t.Errorf("a path whose canary loses most of its probes: requests %v; want the second and later ones to ask for %d", asked, maxAsk)
	}
	if drop || ok {
		// One canary probe in sixteen arriving is a loss of fifteen in sixteen:
		// no number of probes this question may ask for settles it.
		t.Errorf("a path that loses fifteen probes in sixteen: dropped %v ok %v after %d probes; want no answer", drop, ok, sent)
	}

	// The size arrives at the third request: it passes, whatever went before.
	asked = nil
	if drop, ok := scripted(size, canary, [][2]int{{0, 2}, {-1, 0}, {1, 1}}, &asked).dropped(context.Background(), size); drop || !ok {
		t.Errorf("the size arrived at the third request: dropped %v ok %v; want it to pass", drop, ok)
	}

	// Requests that bring nothing are not evidence: after askAttempts running
	// the question has no answer; one that brings something starts the count again.
	asked = nil
	var silent [][2]int
	for i := 0; i < askAttempts-1; i++ {
		silent = append(silent, [2]int{-1, 0})
	}
	script := append(append(append([][2]int{}, silent...), [2]int{0, all}), silent...)
	script = append(script, [2]int{0, all})
	drop, ok = scripted(size, canary, script, &asked).dropped(context.Background(), size)
	if !drop || !ok {
		t.Errorf("%d requests lost, one answered, %d lost, one answered: dropped %v ok %v; want dropped", askAttempts-1, askAttempts-1, drop, ok)
	}
	asked = nil
	if drop, ok := scripted(size, canary, nil, &asked).dropped(context.Background(), size); drop || ok || len(asked) != askAttempts {
		t.Errorf("a path that answers nothing: dropped %v ok %v after %d requests; want no answer after %d", drop, ok, len(asked), askAttempts)
	}
}
