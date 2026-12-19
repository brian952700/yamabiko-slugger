// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"fmt"
	"io"
	"testing"
	"time"
)

// policedTransfer sends one way for dur over a path whose limiter passes rate
// bytes a second with burst bytes saved up and queues nothing, and reports
// what the limiter saw second by second.
func policedTransfer(t *testing.T, rate, burst, loss float64, dur time.Duration) (goodput float64, secs []string, sentAfter, policedAfter int, sentBytes uint64) {
	t.Helper()
	return policedPath(t, pathSpec{delay: 110 * time.Millisecond, loss: loss}, rate, burst, dur)
}

func policedPath(t *testing.T, spec pathSpec, rate, burst float64, dur time.Duration) (goodput float64, secs []string, sentAfter, policedAfter int, sentBytes uint64) {
	t.Helper()
	cl, sv, up, _ := pair(t, spec, nil)
	up.mu.Lock()
	up.policeRate, up.policeBurst = rate, burst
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
	var got int64
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := ss.Read(buf)
			up.mu.Lock()
			got += int64(n)
			up.mu.Unlock()
			if err == io.EOF || err != nil {
				return
			}
		}
	}()
	start := time.Now()
	var lastSent, lastPoliced int
	var lastGot int64
	const settle = 3 // seconds left out of the count: startup and what follows it
	for i := 1; time.Since(start) < dur; i++ {
		time.Sleep(time.Until(start.Add(time.Duration(i) * time.Second)))
		up.mu.Lock()
		sent, policed, g := up.sent, up.policed, got
		up.mu.Unlock()
		st := cl.Stats()
		secs = append(secs, fmt.Sprintf("%2d s: sent %5d packets, the limiter dropped %5d (%2.0f%%), read %5.2f Mbit/s | %s est %.2f pacing %.2f Mbit/s x%.2f below %.0f%% at %.0f%% overdriven %v",
			i, sent-lastSent, policed-lastPoliced, 100*float64(policed-lastPoliced)/float64(max(sent-lastSent, 1)), float64(g-lastGot)*8/1e6,
			st.Mode, st.Bandwidth*8/1e6, st.PacingRate*8/1e6, st.LossFactor, st.LossBelow*100, st.LossAt*100, st.Overdriven)+fmt.Sprintf(" knee %.2f", st.Knee*8/1e6))
		if i > settle {
			sentAfter += sent - lastSent
			policedAfter += policed - lastPoliced
		}
		if i == settle {
			goodput = -float64(g)
		}
		lastSent, lastPoliced, lastGot = sent, policed, g
	}
	sentBytes = cl.Stats().SentBytes
	up.mu.Lock()
	goodput = (goodput + float64(got)) / (time.Since(start).Seconds() - settle)
	up.mu.Unlock()
	return goodput, secs, sentAfter, policedAfter, sentBytes
}

// A limiter that queues nothing and lets a saved-up burst through first: the
// burst's rate is not the path's, and what is sent beyond the limit is lost
// whatever the path loses besides.
func TestALimiterIsNotOverdriven(t *testing.T) {
	const rate, burst, secsRun = 9e6 / 8, 1.5e6, 12
	timed(t, 1, func() string {
		goodput, secs, sent, policed, sentBytes := policedTransfer(t, rate, burst, 0.05, secsRun*time.Second)
		for _, l := range secs {
			t.Log(l)
		}
		share := float64(policed) / float64(max(sent, 1))
		// What the limiter could pass in the whole run: the burst and the
		// rate for the time. (In bytes: a repair is half a packet.)
		passes := burst + rate*secsRun
		t.Logf("after the first seconds: the limiter dropped %.1f%% of %d packets; read %.2f Mbit/s of the %.2f it passes; in all %.1f MB sent where it passes %.1f", share*100, sent, goodput*8/1e6, rate*8/1e6, float64(sentBytes)/1e6, passes/1e6)
		if share > 0.15 {
			return fmt.Sprintf("after the first seconds the limiter dropped %.0f%% of what was sent", share*100)
		}
		if float64(sentBytes) > 2.2*passes {
			return fmt.Sprintf("%.1f MB sent in all, where the limiter passes %.1f", float64(sentBytes)/1e6, passes/1e6)
		}
		if goodput < 0.75*rate*0.95 {
			return fmt.Sprintf("read %.2f Mbit/s through a limiter passing %.2f", goodput*8/1e6, rate*8/1e6)
		}
		return ""
	})
}

// A fast path that loses nothing of its own, behind a limiter with little
// saved up: as a real one of some 95 Mbit/s and 56 ms was, on which the
// estimate sat above the limiter's rate and 3 to 9 % of what was sent was
// lost for as long as a transfer ran. Once the knee is found, what is sent
// beyond the limiter's rate is the probes above it, and those grow rare.
func TestAFastLimiterIsHeldAtItsKnee(t *testing.T) {
	const rate, burst, secsRun = 95e6 / 8, 300e3, 14
	timed(t, 1, func() string {
		goodput, secs, sent, policed, _ := policedPath(t, pathSpec{delay: 28 * time.Millisecond}, rate, burst, secsRun*time.Second)
		for _, l := range secs {
			t.Log(l)
		}
		share := float64(policed) / float64(max(sent, 1))
		t.Logf("after the first seconds: the limiter dropped %.1f%% of %d packets; read %.2f Mbit/s of the %.2f it passes", share*100, sent, goodput*8/1e6, rate*8/1e6)
		if underRace {
			// 95 Mbit/s of simulated path is more than the detector's slowed
			// code keeps time with on a small machine: on two processors it
			// dropped 2 to 4 % at every commit since the test was written.
			return ""
		}
		if share > 0.02 {
			return fmt.Sprintf("after the first seconds the limiter dropped %.1f%% of what was sent", share*100)
		}
		if goodput < 0.9*rate {
			return fmt.Sprintf("read %.2f Mbit/s through a limiter passing %.2f", goodput*8/1e6, rate*8/1e6)
		}
		return ""
	})
}
