// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"math"
	"testing"

	"github.com/AFK-in-RL/tsubasa/internal/fec"
)

func TestFECConfigCapsGenerationToDecoderLimit(t *testing.T) {
	if got := (FECConfig{}).maxGen(); got != 16 {
		t.Fatalf("default maxGen = %d, want 16", got)
	}
	if got := (FECConfig{MaxGen: fec.MaxGenK + 1}).maxGen(); got != fec.MaxGenK {
		t.Fatalf("oversized maxGen = %d, want decoder cap %d", got, fec.MaxGenK)
	}
}

func TestFECConfigCapsRedundancyToGeneration(t *testing.T) {
	cfg := FECConfig{MaxGen: 4, MinRedundancy: 99, MaxRedundancy: 99}
	if got := cfg.maxR(); got != 4 {
		t.Fatalf("maxR = %d, want 4", got)
	}
	if got := cfg.redundancyFor(0, 0, 0, cfg.minR()); got != 4 {
		t.Fatalf("redundancyFor(0) = %d, want 4", got)
	}
}

func TestFECRedundancyNeverFallsAsLossRises(t *testing.T) {
	cfg := FECConfig{MaxGen: 16, MinRedundancy: 1}
	previous := 0
	for percent := 0; percent <= 100; percent++ {
		got := cfg.redundancyFor(float64(percent)/100, 0, 0, cfg.minR())
		if got < previous {
			t.Fatalf("loss %d%%: redundancy fell from %d to %d", percent, previous, got)
		}
		previous = got
	}
	if previous != cfg.maxR() {
		t.Fatalf("total loss: repairs = %d, want %d", previous, cfg.maxR())
	}
}

// Redundancy must be sized for the generations the peer actually sends: sized
// for full generations it wastes repairs on small ones, and capped at our own
// generation size it shortchanges a peer whose generations are larger.
func TestFECRedundancyMeetsTargetForTheObservedGenerationSize(t *testing.T) {
	cfg := FECConfig{MaxGen: 16, MinRedundancy: 1}
	for _, loss := range []float64{0.06, 0.08, 0.12} {
		small := cfg.redundancyFor(loss, 0, 4, 1)
		full := cfg.redundancyFor(loss, 0, 16, 1)
		wide := cfg.redundancyFor(loss, 0, 32, 1)
		if !(small < full && full < wide) {
			t.Errorf("loss %.2f: repairs for generations of 4/16/32 = %d/%d/%d, want strictly rising", loss, small, full, wide)
		}
		for _, c := range []struct{ k, r int }{{4, small}, {16, full}, {32, wide}} {
			if got := fec.ResidualLoss(loss, c.k, c.r); got > cfg.target() {
				t.Errorf("loss %.2f k=%d: r=%d leaves %.5f unrecovered, above the %.4f target", loss, c.k, c.r, got, cfg.target())
			}
			if got := fec.ResidualLoss(loss, c.k, c.r-1); c.r > 1 && got <= cfg.target() {
				t.Errorf("loss %.2f k=%d: r=%d is not the fewest, r-1 already leaves only %.5f", loss, c.k, c.r, got)
			}
		}
	}
	if got, want := cfg.redundancyFor(0.08, 0, 0, 1), cfg.redundancyFor(0.08, 0, 16, 1); got != want {
		t.Errorf("generation size not yet seen: %d repairs, want the full-generation %d", got, want)
	}
}

func TestFECResidualTargetGovernsRedundancy(t *testing.T) {
	strict := FECConfig{MaxGen: 16}
	loose := FECConfig{MaxGen: 16, ResidualTarget: 0.01}
	if got := strict.target(); got != 1e-3 {
		t.Fatalf("default target = %v, want 1e-3", got)
	}
	s, l := strict.redundancyFor(0.08, 0, 16, 1), loose.redundancyFor(0.08, 0, 16, 1)
	if l >= s {
		t.Fatalf("8%% loss: a 1%% target asks %d repairs, the 0.1%% default %d; the looser target should ask fewer", l, s)
	}
	if got := fec.ResidualLoss(0.08, 16, l); got > 0.01 {
		t.Fatalf("8%% loss, 1%% target: r=%d leaves %.4f unrecovered", l, got)
	}
}

// A loss fraction read off a few hundred symbols can sit well below the truth,
// so a thin sample must buy more protection than the same fraction seen over many.
func TestFECRedundancyDiscountsThinSamples(t *testing.T) {
	cfg := FECConfig{MaxGen: 16, MinRedundancy: 1}
	thin := cfg.redundancyFor(0.03, 200, 16, 1)
	thick := cfg.redundancyFor(0.03, 10_000_000, 16, 1)
	face := cfg.redundancyFor(0.03, 0, 16, 1)
	if thin <= thick {
		t.Errorf("3%% loss over 200 symbols asks %d repairs, over 10M %d: the thin sample should ask more", thin, thick)
	}
	if thick != face {
		t.Errorf("3%% loss over 10M symbols asks %d repairs, at face value %d: they should agree", thick, face)
	}
}

func TestWilsonUpperBound(t *testing.T) {
	const z = 1.645
	// No loss seen in 100 symbols still admits z^2/(n+z^2), about 2.6%.
	if got, want := wilsonUpper(0, 100, z), z*z/(100+z*z); math.Abs(got-want) > 1e-12 {
		t.Errorf("wilsonUpper(0, 100) = %.6f, want %.6f", got, want)
	}
	if got := wilsonUpper(0.1, 1_000_000, z); got <= 0.1 || got > 0.1+1e-3 {
		t.Errorf("wilsonUpper(0.1, 1e6) = %.6f, want just above 0.1", got)
	}
	if got := wilsonUpper(0.5, 0, z); got != 0.5 {
		t.Errorf("wilsonUpper with no sample = %v, want the estimate itself", got)
	}
	if got := wilsonUpper(1, 10, z); math.Abs(got-1) > 1e-12 {
		t.Errorf("wilsonUpper(1, 10) = %v, want 1", got)
	}
}

func TestFECConfigValidatesResidualTarget(t *testing.T) {
	for _, target := range []float64{0, 1e-6, 0.001, 0.5} {
		if err := (FECConfig{ResidualTarget: target}).validate(); err != nil {
			t.Errorf("target %v rejected: %v", target, err)
		}
	}
	for _, target := range []float64{-0.001, 1, 2, math.NaN(), math.Inf(1)} {
		if err := (FECConfig{ResidualTarget: target}).validate(); err == nil {
			t.Errorf("target %v accepted", target)
		}
	}
}
