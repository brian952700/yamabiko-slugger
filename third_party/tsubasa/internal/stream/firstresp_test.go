// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"fmt"
	"io"
	"testing"
	"time"
)

// responses fetches n responses of 64 kB one after another over spec, a pause
// between them, and returns how long each took from its request.
func responses(t *testing.T, spec pathSpec, n int, remembered *Resume) []time.Duration {
	t.Helper()
	cl, sv, _, _ := pair(t, spec, func(c *Config) {
		c.TailRepair = true
		if !c.Client {
			c.Resume = remembered
		}
	})
	s, err := cl.Open("x:1")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s.Write([]byte{1})
	ss := accept(t, sv, 3*time.Second)
	go func() {
		req := make([]byte, 1)
		for {
			if _, err := io.ReadFull(ss, req); err != nil {
				return
			}
			if _, err := ss.Write(randomBytes(64 << 10)); err != nil {
				return
			}
		}
	}()
	took := make([]time.Duration, 0, n)
	buf := make([]byte, 64<<10)
	for i := 0; i < n; i++ {
		start := time.Now()
		if i > 0 {
			_, _ = s.Write([]byte{1})
		}
		_ = s.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(s, buf); err != nil {
			t.Fatalf("response %d: %v", i+1, err)
		}
		took = append(took, time.Since(start))
		time.Sleep(300 * time.Millisecond)
	}
	return took
}

// A connection learns its path's loss from its first response, not from its
// first five: on a path losing a tenth, the responses after the first arrive
// whole in one trip, rebuilt from their repairs, as often as later ones do.
// And one told what an earlier connection saw protects its first as well.
func TestResponsesAreProtectedFromTheSecondOn(t *testing.T) {
	spec := pathSpec{rate: 40e6 / 8, delay: 110 * time.Millisecond, loss: 0.10, queueLimit: 200 * time.Millisecond}
	const rtt = 220 * time.Millisecond
	slow := func(d time.Duration) bool { return d > rtt*17/10 } // a second trip, for what no repair rebuilt
	timed(t, 2, func() string {
		took := responses(t, spec, 9, nil)
		early, late := 0, 0
		for i, d := range took {
			switch {
			case i >= 1 && i <= 4:
				if slow(d) {
					early++
				}
			case i >= 5:
				if slow(d) {
					late++
				}
			}
		}
		t.Logf("9 responses of 64 kB at 10%% loss, %v round trip: %v", rtt, took)
		if underRace {
			return ""
		}
		if early > late+1 {
			return fmt.Sprintf("of responses 2 to 5, %d took a second trip; of 6 to 9, %d", early, late)
		}
		return ""
	})
	timed(t, 2, func() string {
		firsts := 0
		const tries = 6
		for i := 0; i < tries; i++ {
			took := responses(t, spec, 1, &Resume{Bandwidth: 5e6, MinRTT: rtt, Seen: 0.10})
			if slow(took[0]) {
				firsts++
			}
		}
		t.Logf("the first response of %d connections told the path loses a tenth: %d took a second trip", tries, firsts)
		if underRace {
			return ""
		}
		if firsts > 2 {
			return fmt.Sprintf("%d of %d first responses took a second trip, though told of the path's loss", firsts, tries)
		}
		return ""
	})
}

// The share of packets lost is the mean of what was seen while that is
// little, and of about the last lossSpan packets after: it is right after
// fifty packets, and it follows a path whose loss changes.
func TestTheLossEstimateIsRightEarlyAndFollowsThePath(t *testing.T) {
	feed := func(c *Conn, n int, everyNth int) {
		for i := 0; i < n; i++ {
			c.tailOnFate(everyNth > 0 && i%everyNth == everyNth-1)
		}
	}
	c := &Conn{}
	feed(c, 50, 10) // fifty packets, a tenth lost
	if got := c.tail.lossEWMA; got < 0.09 || got > 0.11 {
		t.Errorf("after fifty packets with a tenth lost the estimate is %.3f, want 0.10", got)
	}
	c = &Conn{}
	feed(c, 5000, 0) // a long stretch that loses nothing
	feed(c, 600, 5)  // then a fifth lost
	if got := c.tail.lossEWMA; got < 0.12 || got > 0.20 {
		t.Errorf("600 packets into a fifth lost, after 5000 with none, the estimate is %.3f, want about 0.14", got)
	}
	// What an earlier connection saw counts for lossHint packets, and only
	// before this one has seen any.
	c = &Conn{}
	c.tailRemembered(0.20)
	if got := c.tail.lossEWMA; got != 0.20 {
		t.Errorf("told of a fifth lost, the estimate starts at %.3f", got)
	}
	feed(c, lossHint, 0) // as many packets as the memory counts for, none lost
	if got := c.tail.lossEWMA; got < 0.09 || got > 0.11 {
		t.Errorf("after %d packets with none lost the remembered fifth stands at %.3f, want half of it", lossHint, got)
	}
	c.tailRemembered(0.50)
	if got := c.tail.lossEWMA; got > 0.11 {
		t.Errorf("a memory given after packets were seen moved the estimate to %.3f", got)
	}
}
