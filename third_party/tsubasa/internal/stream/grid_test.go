// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestLossGrid measures the layer across loss rates on one emulated path, three
// ways: a bulk transfer (rate read, bytes sent for each byte read, how much
// the receiver holds behind holes), a stream sent at a fraction of the path's
// rate (how long each record takes to be read), and 64 kB responses (how long
// each takes). A tool for comparing one build with another: STREAM_GRID=1,
// with STREAM_GRID_LOSS="0,0.1,0.3" and STREAM_GRID_SECS=20 to change what is
// run, and STREAM_GRID_PARTS="bulk,paced,resp" to run only some of it.
func TestLossGrid(t *testing.T) {
	if os.Getenv("STREAM_GRID") == "" {
		t.Skip("STREAM_GRID not set")
	}
	losses := []float64{0, 0.10, 0.20, 0.30, 0.40}
	if v := os.Getenv("STREAM_GRID_LOSS"); v != "" {
		losses = nil
		for _, f := range strings.Split(v, ",") {
			x, err := strconv.ParseFloat(strings.TrimSpace(f), 64)
			if err != nil {
				t.Fatal(err)
			}
			losses = append(losses, x)
		}
	}
	secs := 20
	if v := os.Getenv("STREAM_GRID_SECS"); v != "" {
		secs, _ = strconv.Atoi(v)
	}
	if v := os.Getenv("STREAM_GRID_BULK"); v != "" {
		x, err := strconv.ParseFloat(v, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer func(was float64) { bulk = was }(bulk)
		bulk = x
	}
	parts := os.Getenv("STREAM_GRID_PARTS")
	want := func(p string) bool { return parts == "" || strings.Contains(parts, p) }
	const rate = 100e6 / 8
	const oneWay = 80 * time.Millisecond
	for _, loss := range losses {
		spec := pathSpec{rate: rate, delay: oneWay, loss: loss, queueLimit: 100 * time.Millisecond}
		if want("bulk") {
			t.Log(gridBulk(t, spec, time.Duration(secs)*time.Second))
		}
		if want("paced") && loss > 0 {
			t.Log(gridPaced(t, spec, 5e6/8, time.Duration(secs)*time.Second))
		}
		if want("resp") && loss > 0 {
			t.Log(gridResponses(t, spec, 20))
		}
	}
}

// gridConfig is the configuration the tunnel uses, but for what the
// environment changes: STREAM_GRID_WINDOW, megabytes of stream window (the
// connection's four times that), and STREAM_GRID_AHEAD=0, no repairs ahead
// of loss.
func gridConfig(c *Config) {
	c.TailRepair = os.Getenv("STREAM_GRID_AHEAD") != "0"
	if v, _ := strconv.Atoi(os.Getenv("STREAM_GRID_WINDOW")); v > 0 {
		c.StreamWindow, c.ConnWindow = uint64(v)<<20, uint64(4*v)<<20
	}
}

// gridBulk sends as fast as the layer will for dur and reads at the far end.
func gridBulk(t *testing.T, spec pathSpec, dur time.Duration) string {
	cl, sv, up, _ := pair(t, spec, gridConfig)
	defer cl.Close()
	defer sv.Close()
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
	// How much the receiver holds behind holes, and how often the sender has
	// under half its window in flight, looked at every 10 ms after settling.
	var looks, idle int
	var heldSum, heldMax uint64
	lookDone := make(chan struct{})
	go func() {
		defer close(lookDone)
		begin := time.Now()
		for {
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
			}
			if time.Since(begin) < settle {
				continue
			}
			ss.mu.Lock()
			held := ss.recvHigh - ss.recvNext
			ss.mu.Unlock()
			st := cl.Stats()
			looks++
			heldSum += held
			heldMax = max(heldMax, held)
			if st.Inflight < st.Cwnd/2 {
				idle++
			}
		}
	}()
	start := time.Now()
	var after int64
	var sentAt0 uint64
	var at0, farAt0 Stats
	var wireAt0 int
	marked := false
	buf := make([]byte, 64<<10)
	for time.Since(start) < dur {
		n, err := ss.Read(buf)
		if time.Since(start) >= settle {
			if !marked {
				marked = true
				sentAt0, at0, farAt0 = cl.Stats().SentBytes, cl.Stats(), sv.Stats()
				up.mu.Lock()
				wireAt0 = up.sent
				up.mu.Unlock()
			}
			after += int64(n)
		}
		if err != nil {
			break
		}
	}
	span := time.Since(start) - settle
	st, far := cl.Stats(), sv.Stats()
	// Of the repairs that arrived once the transfer had settled, those the
	// stripes did not need: come after their stripe was whole, or beyond
	// what it took to make it so.
	in, late, over := far.RepairsIn-farAt0.RepairsIn, far.RepairsLate-farAt0.RepairsLate, far.RepairsOver-farAt0.RepairsOver
	spare := fmt.Sprintf("; settled: %d repairs sent, %d arrived, %d (%.1f%%) of those not needed, %d of them after their stripe was whole",
		st.Repairs-at0.Repairs, in, late+over, 100*float64(late+over)/float64(max(in, 1)), late)
	up.mu.Lock()
	wire := up.sent - wireAt0
	up.mu.Unlock()
	stopped := false
	select {
	case <-lookDone:
		stopped = true
	default:
	}
	_ = stopped
	perByte := 0.0
	if after > 0 {
		perByte = float64(st.SentBytes-sentAt0) / float64(after)
	}
	ideal := 1 / (1 - spec.loss)
	return fmt.Sprintf("bulk  loss %2.0f%%: read %5.1f Mbit/s of %.0f; sent %.3f bytes per byte read (%.3f at best), %d packets; held behind holes %.2f MB mean, %.2f max; window under half full %2.0f%% of looks; lost %d, late after all %d, repairs %d, timeouts %d; %.0f packets to a stripe; estimate %.1f Mbit/s",
		spec.loss*100, float64(after)*8/span.Seconds()/1e6, spec.rate*8/1e6, perByte, ideal, wire,
		float64(heldSum)/float64(max(looks, 1))/1e6, float64(heldMax)/1e6, 100*float64(idle)/float64(max(looks, 1)),
		st.Lost, st.Spurious, st.Repairs, st.PTOs, float64(st.StripePackets)/float64(max(st.Stripes, 1)), st.Bandwidth*8/1e6) + spare
}

// gridPaced writes records at bytesPerSec, each stamped with when it was
// written, and reports how long they took to be read.
func gridPaced(t *testing.T, spec pathSpec, bytesPerSec float64, dur time.Duration) string {
	cl, sv, _, _ := pair(t, spec, gridConfig)
	defer cl.Close()
	defer sv.Close()
	s, err := cl.Open("x:1")
	if err != nil {
		t.Fatal(err)
	}
	const record = 1250
	const tick = 10 * time.Millisecond
	perTick := int(bytesPerSec * tick.Seconds() / record)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		tk := time.NewTicker(tick)
		defer tk.Stop()
		buf := make([]byte, record*perTick)
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
			}
			now := uint64(time.Now().UnixNano())
			for i := 0; i < perTick; i++ {
				binary.BigEndian.PutUint64(buf[i*record:], now)
			}
			if _, err := s.Write(buf); err != nil {
				return
			}
		}
	}()
	ss := accept(t, sv, 3*time.Second)
	const settle = 3 * time.Second
	start := time.Now()
	var delays []time.Duration
	lastTrace := start
	rec := make([]byte, record)
	for time.Since(start) < dur {
		_ = ss.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(ss, rec); err != nil {
			break
		}
		d := time.Duration(uint64(time.Now().UnixNano()) - binary.BigEndian.Uint64(rec))
		if time.Since(start) >= settle {
			delays = append(delays, d)
		}
		if os.Getenv("STREAM_GRID_TRACE") != "" && time.Since(lastTrace) >= 250*time.Millisecond {
			lastTrace = time.Now()
			st := cl.Stats()
			t.Logf("  %5.2f s: a record took %4d ms | window %d, in flight %d, estimate %.1f Mbit/s, pacing %.1f, loss %.2f, %s; lost %d repairs %d timeouts %d",
				time.Since(start).Seconds(), d.Milliseconds(), st.Cwnd, st.Inflight, st.Bandwidth*8/1e6, st.PacingRate*8/1e6, st.PacketLoss, st.Mode, st.Lost, st.Repairs, st.PTOs)
		}
	}
	if len(delays) == 0 {
		return fmt.Sprintf("paced loss %2.0f%%: nothing read", spec.loss*100)
	}
	sort.Slice(delays, func(i, j int) bool { return delays[i] < delays[j] })
	q := func(f float64) time.Duration { return delays[int(f*float64(len(delays)-1))].Round(time.Millisecond) }
	late := 0
	for _, d := range delays {
		if d > 3*spec.delay {
			late++
		}
	}
	st := cl.Stats()
	return fmt.Sprintf("paced loss %2.0f%% at %.0f Mbit/s: a record is read after %v at the median, %v at nine in ten, %v at 99 in 100, %v at most (one way %v); %4.1f%% took over three one-way trips; sent %.2f bytes per byte written; lost %d, repairs %d, timeouts %d",
		spec.loss*100, bytesPerSec*8/1e6, q(0.5), q(0.9), q(0.99), delays[len(delays)-1].Round(time.Millisecond), spec.delay,
		100*float64(late)/float64(len(delays)), float64(st.SentBytes)/(bytesPerSec*time.Since(start).Seconds()), st.Lost, st.Repairs, st.PTOs)
}

// gridResponses times n responses of 64 kB on one connection.
func gridResponses(t *testing.T, spec pathSpec, n int) string {
	took := responses(t, spec, n, nil)
	first := took[0]
	rest := append([]time.Duration(nil), took[1:]...)
	sort.Slice(rest, func(i, j int) bool { return rest[i] < rest[j] })
	slow := 0
	for _, d := range rest {
		if d > 3*spec.delay {
			slow++
		}
	}
	return fmt.Sprintf("resp  loss %2.0f%%: 64 kB takes %v at the median, %v at nine in ten, %v at most (two trips %v); %d of %d over three trips; the first %v",
		spec.loss*100, rest[len(rest)/2].Round(time.Millisecond), rest[len(rest)*9/10].Round(time.Millisecond), rest[len(rest)-1].Round(time.Millisecond),
		2*spec.delay, slow, len(rest), first.Round(time.Millisecond))
}
