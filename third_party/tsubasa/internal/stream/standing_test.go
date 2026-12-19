// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"fmt"
	"io"
	"sort"
	"testing"
	"time"
)

// standingQueue sends one way for dur over a path with a queue and reports
// what was read, the round trip the sender saw in the second half (median),
// the shortest round trip its rate control holds at the end, and how many
// tenths of a second it spent in ProbeRTT.
func standingQueue(t *testing.T, spec pathSpec, dur time.Duration) (goodput float64, srtt, held time.Duration, probing int) {
	t.Helper()
	cl, sv, _, _ := pair(t, spec, nil)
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
	got := make(chan int64, 1)
	go func() {
		var n int64
		buf := make([]byte, 64<<10)
		for {
			m, err := ss.Read(buf)
			n += int64(m)
			select {
			case <-got:
			default:
			}
			got <- n
			if err == io.EOF || err != nil {
				return
			}
		}
	}()
	start := time.Now()
	var srtts []time.Duration
	for time.Since(start) < dur {
		time.Sleep(100 * time.Millisecond)
		st := cl.Stats()
		if time.Since(start) > dur/2 {
			srtts = append(srtts, st.SRTT)
		}
		if st.Mode == "probe-rtt" {
			probing++
		}
	}
	sort.Slice(srtts, func(i, j int) bool { return srtts[i] < srtts[j] })
	return float64(<-got) / time.Since(start).Seconds(), srtts[len(srtts)/2], cl.Stats().PathRTT, probing
}

// A sender that fills a path with a queue keeps the path's length, not the
// queue's: the shortest round trip it holds is checked by emptying its share
// when nothing has confirmed it for a while, and is not replaced by what it
// measures with its own queue standing.
func TestTheShortestRoundTripIsThePathsNotTheQueues(t *testing.T) {
	spec := pathSpec{rate: 40e6 / 8, delay: 55 * time.Millisecond, queueLimit: 120 * time.Millisecond}
	timed(t, 1, func() string {
		goodput, srtt, held, probing := standingQueue(t, spec, 36*time.Second)
		t.Logf("read %.1f Mbit/s of 40; round trip in the second half %v (the path's is 110ms); shortest held at the end %v; %d tenths of a second in ProbeRTT",
			goodput*8/1e6, srtt.Round(time.Millisecond), held.Round(time.Millisecond), probing)
		if held > 125*time.Millisecond {
			return fmt.Sprintf("the shortest round trip held is %v on a path of 110 ms", held.Round(time.Millisecond))
		}
		if goodput < 0.9*spec.rate {
			return fmt.Sprintf("read %.1f Mbit/s of 40", goodput*8/1e6)
		}
		return ""
	})
}
