// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"io"
	"os"
	"sort"
	"strconv"
	"testing"
	"time"
)

// TestPathSweep measures goodput on emulated paths like the field test's: a
// tool for tuning, run with STREAM_SWEEP=1 (each path takes its duration).
func TestPathSweep(t *testing.T) {
	if os.Getenv("STREAM_SWEEP") == "" {
		t.Skip("STREAM_SWEEP not set")
	}
	dur := 15 * time.Second
	for _, p := range []struct {
		name string
		spec pathSpec
	}{
		{"115ms 7.5% 40M", pathSpec{rate: 40e6 / 8, delay: 115 * time.Millisecond, loss: 0.075, queueLimit: 200 * time.Millisecond}},
		{"115ms 1% 40M", pathSpec{rate: 40e6 / 8, delay: 115 * time.Millisecond, loss: 0.01, queueLimit: 200 * time.Millisecond}},
		{"35ms 3% 100M", pathSpec{rate: 100e6 / 8, delay: 35 * time.Millisecond, loss: 0.03, queueLimit: 100 * time.Millisecond}},
		{"115ms 20% 40M", pathSpec{rate: 40e6 / 8, delay: 115 * time.Millisecond, loss: 0.20, queueLimit: 200 * time.Millisecond}},
	} {
		if os.Getenv("STREAM_SWEEP_ONLY20") != "" && p.spec.loss != 0.20 {
			continue
		}
		cl, sv, up, down := pair(t, p.spec, nil)
		s, _ := cl.Open("x:1")
		stop := make(chan struct{})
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
		start := time.Now()
		var got, win int64
		var wins []float64
		winStart := start
		buf := make([]byte, 64<<10)
		for time.Since(start) < dur {
			n, err := ss.Read(buf)
			got += int64(n)
			win += int64(n)
			if d := time.Since(winStart); d >= 2500*time.Millisecond {
				wins = append(wins, float64(win)*8/d.Seconds()/1e6)
				if os.Getenv("STREAM_SWEEP_SLOW") != "" && len(wins) > 1 && wins[len(wins)-1] < 12 {
					t.Logf("slow window %.1f Mbit/s\nsender: %s\nreceiver: %s", wins[len(wins)-1], cl.Dump(), sv.Dump())
				}
				win, winStart = 0, time.Now()
			}
			if err == io.EOF || err != nil {
				break
			}
		}
		t.Logf("%s windows of 2.5 s: %.1f", p.name, wins)
		t.Logf("%s loss down %.3f cruise %.3f runs %d congested %v factor %.3f", p.name, cl.cc.lossDown, cl.cc.lossUp, cl.cc.fateRuns, cl.cc.congested, cl.cc.lossFactor())
		close(stop)
		up.mu.Lock()
		down.mu.Lock()
		upSent, upLost, downSent := up.sent, up.lost, down.sent
		down.mu.Unlock()
		up.mu.Unlock()
		st := cl.Stats()
		t.Logf("%-14s %6.2f Mbit/s  up sent %d lost %d, back %d  found lost %d (%d arrived after all), %d copies  %s", p.name, float64(got)*8/time.Since(start).Seconds()/1e6, upSent, upLost, downSent, st.Lost, st.Spurious, st.Copies, firstLine(cl.Dump()))
		cl.Close()
		sv.Close()
	}
}

func firstLine(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' && i > 0 && s[:2] != "  " {
			return s[:i]
		}
	}
	return s
}

// TestObjectSweep times 64 KB responses on a warm connection, request to last
// byte, with tail repairs on and off: a tool for tuning (STREAM_SWEEP=1).
func TestObjectSweep(t *testing.T) {
	if os.Getenv("STREAM_SWEEP") == "" {
		t.Skip("STREAM_SWEEP not set")
	}
	repairs := []bool{false, true}
	if os.Getenv("STREAM_SWEEP_ONLY20") != "" || os.Getenv("STREAM_SWEEP_ONLY75") != "" || os.Getenv("STREAM_SWEEP_ONLY100") != "" {
		repairs = []bool{true}
	}
	for _, repair := range repairs {
		for _, p := range []struct {
			name string
			spec pathSpec
		}{
			{"115ms 7.5% 40M", pathSpec{rate: 40e6 / 8, delay: 115 * time.Millisecond, loss: 0.075, queueLimit: 200 * time.Millisecond}},
			{"115ms 20% 40M", pathSpec{rate: 40e6 / 8, delay: 115 * time.Millisecond, loss: 0.20, queueLimit: 200 * time.Millisecond}},
			{"35ms 3% 100M", pathSpec{rate: 100e6 / 8, delay: 35 * time.Millisecond, loss: 0.03, queueLimit: 100 * time.Millisecond}},
		} {
			if os.Getenv("STREAM_SWEEP_ONLY20") != "" && p.spec.loss != 0.20 {
				continue
			}
			if os.Getenv("STREAM_SWEEP_ONLY100") != "" && p.spec.rate != 100e6/8 {
				continue
			}
			if os.Getenv("STREAM_SWEEP_ONLY75") != "" && p.spec.loss != 0.075 {
				continue
			}
			cfg := func(c *Config) { c.TailRepair = repair }
			cl, sv, _, _ := pair(t, p.spec, cfg)
			go func() {
				for {
					s, err := sv.Accept(t.Context())
					if err != nil {
						return
					}
					go func() {
						buf := make([]byte, 16)
						for {
							if _, err := io.ReadFull(s, buf[:1]); err != nil {
								return
							}
							// STREAM_SWEEP_PIECES=4 writes the response in 4 pieces
							// 20 ms apart, as an origin's TCP delivers its first
							// flights to an exit some way from it.
							pieces := 1
							if v, err := strconv.Atoi(os.Getenv("STREAM_SWEEP_PIECES")); err == nil && v > 1 {
								pieces = v
							}
							for k := 0; k < pieces; k++ {
								if k > 0 {
									time.Sleep(20 * time.Millisecond)
								}
								_, _ = s.Write(make([]byte, (64<<10)/pieces))
							}
						}
					}()
				}
			}()
			s, _ := cl.Open("x:1")
			// Warm up: the rate, the round trip and the loss are known.
			for i := 0; i < 20; i++ {
				_, _ = s.Write([]byte{1})
				_, _ = io.ReadFull(s, make([]byte, 64<<10))
			}
			var times []float64
			n := 40
			for i := 0; i < n; i++ {
				start := time.Now()
				b0, c0 := sv.Stats(), cl.Stats()
				_, _ = s.Write([]byte{1})
				if _, err := io.ReadFull(s, make([]byte, 64<<10)); err != nil {
					t.Fatal(err)
				}
				times = append(times, float64(time.Since(start).Milliseconds()))
				if os.Getenv("STREAM_SWEEP_TRACE") != "" {
					time.Sleep(20 * time.Millisecond)
					b1, c1 := sv.Stats(), cl.Stats()
					t.Logf("object %d: %v  server lost %d pto %d repairs %d | client rebuilt %d lost %d pto %d", i, time.Since(start).Round(time.Millisecond),
						b1.Lost-b0.Lost, b1.PTOs-b0.PTOs, b1.TailRepairs-b0.TailRepairs, c1.TailRebuilt-c0.TailRebuilt, c1.Lost-c0.Lost, c1.PTOs-c0.PTOs)
				}
				if os.Getenv("STREAM_SWEEP_SLOW") != "" && time.Since(start) > 2*time.Second {
					t.Logf("object %d took %v\nserver: %s\nclient: %s", i, time.Since(start), sv.Dump(), cl.Dump())
				}
				time.Sleep(50 * time.Millisecond)
			}

			sort.Float64s(times)
			st := sv.Stats()
			t.Logf("repair %-5v %-14s 64 KB: median %4.0f p90 %4.0f max %4.0f ms; repairs sent %d in %d rounds (%d early), rebuilt %d; found lost %d, %d arrived after all, %d probe timeouts; sender's rate estimate %.0f, srtt %v", repair, p.name,
				times[len(times)/2], times[len(times)*9/10], times[len(times)-1], st.TailRepairs, st.TailRounds, st.TailEarly, cl.Stats().TailRebuilt, st.Lost, st.Spurious, st.PTOs, st.Bandwidth, st.SRTT)
			t.Logf("times %v", times)

			cl.Close()
			sv.Close()
		}
	}
}
