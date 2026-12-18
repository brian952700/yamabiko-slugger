// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"fmt"
	"io"
	mrand "math/rand"
	"testing"
	"time"
)

// burstyTransfer sends one way for dur over a path whose loss comes and goes:
// calm for calmFor at calm, then bad for badFor at bad, over and over, whatever
// is sent. It reports the rate read at the far end after the first three
// seconds, and the lowest rate estimate the sender held after them.
func burstyTransfer(t *testing.T, spec pathSpec, calm, bad float64, calmFor, badFor, dur time.Duration) (goodput, lowest float64) {
	t.Helper()
	cl, sv, up, _ := pair(t, spec, nil)
	rng := mrand.New(mrand.NewSource(7))
	begin := time.Now()
	up.mu.Lock()
	up.drop = func([]byte) bool {
		p := calm
		if time.Since(begin)%(calmFor+badFor) >= calmFor {
			p = bad
		}
		return rng.Float64() < p
	}
	up.mu.Unlock()
	s, err := cl.Open("x:1")
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		buf := make([]byte, 256<<10)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := s.Write(buf); err != nil {
				return
			}
		}
	}()
	ss := accept(t, sv, 3*time.Second)
	const settle = 3 * time.Second
	start := time.Now()
	var got, after int64
	lowest = -1
	lastLook := start
	buf := make([]byte, 64<<10)
	for time.Since(start) < dur {
		n, err := ss.Read(buf)
		got += int64(n)
		if time.Since(start) >= settle {
			after += int64(n)
			if time.Since(lastLook) >= 100*time.Millisecond {
				lastLook = time.Now()
				if bw := cl.Stats().Bandwidth; lowest < 0 || bw < lowest {
					lowest = bw
				}
			}
		}
		if err == io.EOF || err != nil {
			break
		}
	}
	return float64(after) / (time.Since(start) - settle).Seconds(), lowest
}

// Loss that comes and goes whatever is sent is the path's: the rate holds
// through the bad stretches. A rate that follows them down loses the calm
// stretches as well, the time it takes to find the path's rate again.
func TestLossThatComesAndGoesDoesNotBringTheRateDown(t *testing.T) {
	spec := pathSpec{rate: 80e6 / 8, delay: 46 * time.Millisecond, queueLimit: 100 * time.Millisecond}
	timed(t, 2, func() string {
		goodput, lowest := burstyTransfer(t, spec, 0.05, 0.35, 1500*time.Millisecond, 700*time.Millisecond, 15*time.Second)
		t.Logf("read %.1f Mbit/s over a path of %.0f whose loss goes from 5%% to 35%% and back; the lowest estimate held %.1f Mbit/s", goodput*8/1e6, spec.rate*8/1e6, lowest*8/1e6)
		if underRace {
			return ""
		}
		if lowest < 0.5*spec.rate {
			return fmt.Sprintf("the estimate fell to %.1f Mbit/s on a path of %.0f", lowest*8/1e6, spec.rate*8/1e6)
		}
		if goodput < 0.6*spec.rate {
			return fmt.Sprintf("read %.1f Mbit/s on a path of %.0f", goodput*8/1e6, spec.rate*8/1e6)
		}
		return ""
	})
}
