// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"fmt"
	"io"
	"testing"
	"time"
)

// On a path far faster than the rate Reserve holds a sender to, with loss
// for the repairs to answer, what is handed to Send stays under that rate in
// every second, startup and repairs included, and the transfer still runs
// close to it.
func TestNothingIsSentAboveWhatReserveAllows(t *testing.T) {
	const limit, secsRun = 20e6 / 8, 6
	timed(t, 1, func() string {
		var next time.Time
		cl, sv, _, _ := pair(t, pathSpec{delay: 20 * time.Millisecond, loss: 0.01}, func(c *Config) {
			if c.Client {
				c.Reserve = func(n int) time.Time {
					if floor := time.Now().Add(-2 * time.Millisecond); next.Before(floor) {
						next = floor
					}
					next = next.Add(time.Duration(float64(n) / limit * float64(time.Second)))
					return next
				}
			}
		})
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
		go func() { _, _ = io.Copy(io.Discard, ss) }()
		start := time.Now()
		var last uint64
		top := 0.0
		for i := 1; i <= secsRun; i++ {
			time.Sleep(time.Until(start.Add(time.Duration(i) * time.Second)))
			sent := cl.Stats().SentBytes
			top = max(top, float64(sent-last))
			last = sent
		}
		delivered := float64(cl.Stats().DeliveredBytes)
		t.Logf("most sent in a second %.2f Mbit/s, delivered %.2f Mbit/s, of a limit of %.2f", top*8/1e6, delivered/secsRun*8/1e6, limit*8/1e6)
		if top > 1.03*limit {
			return fmt.Sprintf("%.2f Mbit/s sent in a second, above the limit of %.2f", top*8/1e6, limit*8/1e6)
		}
		if delivered/secsRun < 0.75*limit {
			return fmt.Sprintf("delivered %.2f Mbit/s under a limit of %.2f", delivered/secsRun*8/1e6, limit*8/1e6)
		}
		return ""
	})
}
