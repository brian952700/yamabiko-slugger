// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"os"
	"time"

	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
)

// streamTrace is set by TSUBASA_STREAM_TRACE in the environment: each stream
// connection then logs, once a second while it sends (or as often as the
// variable says, when it holds a duration such as 100ms), what its rate
// control believes and what became of what it sent. It is for finding out why
// a connection sends as it does on a given path; it changes nothing it
// reports.
var streamTrace = traceEvery(os.Getenv("TSUBASA_STREAM_TRACE"))

// traceEvery is how often the variable's value asks for a line: 0, not at all.
func traceEvery(v string) time.Duration {
	if v == "" {
		return 0
	}
	if d, err := time.ParseDuration(v); err == nil && d >= 10*time.Millisecond {
		return d
	}
	return time.Second
}

// traceStream logs conn's sending once a second until the connection ends.
func traceStream(logf func(string, ...any), tag string, conn *rstream.Conn) {
	if streamTrace <= 0 {
		return
	}
	go func() {
		per := 1 / streamTrace.Seconds()
		t := time.NewTicker(streamTrace)
		defer t.Stop()
		last := conn.Stats()
		for {
			select {
			case <-conn.Done():
				return
			case <-t.C:
			}
			st := conn.Stats()
			sent, got := st.SentBytes-last.SentBytes, st.DeliveredBytes-last.DeliveredBytes
			// What was counted lost and arrived after all is taken off the
			// count again: with less lost than a moment ago, none was.
			var lost uint64
			if st.LostBytes > last.LostBytes {
				lost = st.LostBytes - last.LostBytes
			}
			if sent == 0 && lost == 0 && got == 0 {
				last = st
				continue
			}
			mbit := func(bytes float64) float64 { return bytes * 8 / 1e6 }
			rate := func(bytes uint64) float64 { return mbit(float64(bytes)) * per }
			share := 0.0
			if lost+got > 0 {
				share = float64(lost) / float64(lost+got)
			}
			logf("stream trace %s: %s est %.2f pacing %.2f Mbit/s (x%.2f for loss; below %.1f%% at %.1f%% overdriven %v, knee %.2f) cwnd %d inflight %d srtt %v min %v | %v: sent %.2f delivered %.2f lost %.2f Mbit/s (%.0f%%) | found lost %d not lost after all %d timeouts %d repairs %d resume %q filled %v | turns %d for packets, %d for the timer, %d else; %d packets in %d sends",
				tag, st.Mode, mbit(st.Bandwidth), mbit(st.PacingRate), st.LossFactor, st.LossBelow*100, st.LossAt*100, st.Overdriven, mbit(st.Knee),
				st.Cwnd, st.Inflight, st.SRTT.Round(time.Millisecond), st.MinRTT.Round(time.Millisecond),
				streamTrace, rate(sent), rate(got), rate(lost), share*100,
				st.Lost-last.Lost, st.Spurious-last.Spurious, st.PTOs-last.PTOs, st.Repairs-last.Repairs, st.Resume, st.Filled,
				st.Turns[0]-last.Turns[0], st.Turns[1]-last.Turns[1], st.Turns[2]-last.Turns[2], st.SentPackets-last.SentPackets, st.Flushes-last.Flushes)
			last = st
		}
	}()
}
