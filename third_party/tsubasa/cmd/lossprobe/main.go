// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command lossprobe measures what a UDP path — or a tunnel carried over one —
// actually delivers at a controlled packet rate: loss, how that loss clusters
// into bursts, how deeply packets arrive out of order, and latency percentiles.
// One side echoes; the other sends paced, sequence-numbered datagrams and
// accounts for every echo that comes back.
//
//	echo:  lossprobe -mode echo -listen 127.0.0.1:39399
//	send:  lossprobe -mode send -target 127.0.0.1:39301 -rate 5000 -size 1000 -duration 10s
//
// The Python probes used earlier topped out around a few hundred packets per
// second, which is far below the rates where reordering outruns a 64-packet
// anti-replay window. This one paces in batches, so it holds tens of thousands
// of packets per second on a small VM, and it reports send-side errors apart from
// path loss so a saturated local socket is never mistaken for a lossy path.
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	magic  = 0x4C505242 // "LPRB"
	hdrLen = 20         // magic(4) + seq(8) + send time in unix nanoseconds(8)
)

func main() {
	mode := flag.String("mode", "", "echo | send")
	listen := flag.String("listen", "127.0.0.1:39399", "echo: UDP address to echo on")
	target := flag.String("target", "", "send: UDP address to send to (host:port)")
	rate := flag.Float64("rate", 1000, "send: packets per second")
	size := flag.Int("size", 1000, "send: datagram size in bytes (>= 20)")
	duration := flag.Duration("duration", 10*time.Second, "send: how long to send")
	drain := flag.Duration("drain", 3*time.Second, "send: how long to keep reading echoes after the last send")
	asJSON := flag.Bool("json", false, "send: print the result as one JSON line")
	flag.Parse()

	switch *mode {
	case "echo":
		if err := runEcho(*listen); err != nil {
			log.Fatalf("lossprobe: %v", err)
		}
	case "send":
		if *target == "" {
			log.Fatal("lossprobe: -target is required in send mode")
		}
		if *size < hdrLen {
			log.Fatalf("lossprobe: -size must be at least %d", hdrLen)
		}
		if *rate <= 0 || *duration <= 0 {
			log.Fatal("lossprobe: -rate and -duration must be positive")
		}
		res, err := runSend(*target, *rate, *size, *duration, *drain)
		if err != nil {
			log.Fatalf("lossprobe: %v", err)
		}
		if *asJSON {
			_ = json.NewEncoder(os.Stdout).Encode(res)
		} else {
			fmt.Print(res.Render())
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: lossprobe -mode echo|send (see -h)")
		os.Exit(2)
	}
}

func runEcho(addr string) error {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetReadBuffer(8 << 20)
	_ = c.SetWriteBuffer(8 << 20)
	buf := make([]byte, 65535)
	for {
		n, from, err := c.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		_, _ = c.WriteToUDP(buf[:n], from)
	}
}

func runSend(target string, rate float64, size int, duration, drain time.Duration) (Result, error) {
	ua, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return Result{}, err
	}
	c, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		return Result{}, err
	}
	defer c.Close()
	_ = c.SetReadBuffer(8 << 20)
	_ = c.SetWriteBuffer(8 << 20)

	expect := uint64(rate*duration.Seconds()*1.05) + 64
	st := newStats(expect)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		buf := make([]byte, 65535)
		for {
			n, err := c.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					return
				}
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue // e.g. ICMP-induced "connection refused" while the tunnel comes up
			}
			if n < hdrLen || binary.BigEndian.Uint32(buf[0:4]) != magic {
				continue
			}
			seq := binary.BigEndian.Uint64(buf[4:12])
			sentAt := int64(binary.BigEndian.Uint64(buf[12:20]))
			st.recv(seq, time.Now().UnixNano()-sentAt)
		}
	}()

	pkt := make([]byte, size)
	binary.BigEndian.PutUint32(pkt[0:4], magic)
	start := time.Now()
	var sent, sendErrs uint64
	for {
		el := time.Since(start)
		if el >= duration {
			break
		}
		due := uint64(el.Seconds() * rate)
		for sent < due {
			binary.BigEndian.PutUint64(pkt[4:12], sent)
			binary.BigEndian.PutUint64(pkt[12:20], uint64(time.Now().UnixNano()))
			if _, err := c.Write(pkt); err != nil {
				sendErrs++ // local socket refused it: not the path's fault, reported apart
			}
			sent++
		}
		time.Sleep(500 * time.Microsecond)
	}
	time.Sleep(drain)
	_ = c.SetReadDeadline(time.Now())
	<-readerDone
	return st.result(sent, sendErrs, rate, size, duration), nil
}

// stats accounts for echoes by sequence number. It is written for one reader
// goroutine but locked anyway so result() can run while the reader finishes.
type stats struct {
	mu        sync.Mutex
	seen      []uint64 // bitmap by sequence
	received  uint64
	dups      uint64
	highest   uint64 // one past the highest sequence seen
	outOfOrd  uint64
	maxDepth  uint64
	depthOver [3]uint64 // arrivals reordered at least 64 / 256 / 1024 packets deep
	lat       []int64
}

var depthMarks = [3]uint64{64, 256, 1024}

func newStats(expect uint64) *stats {
	return &stats{seen: make([]uint64, expect/64+1), lat: make([]int64, 0, minU64(expect, 4_000_000))}
}

func (s *stats) recv(seq uint64, latNanos int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := seq / 64
	if w >= uint64(len(s.seen)) {
		grown := make([]uint64, w+1+w/2)
		copy(grown, s.seen)
		s.seen = grown
	}
	bit := uint64(1) << (seq % 64)
	if s.seen[w]&bit != 0 {
		s.dups++
		return
	}
	s.seen[w] |= bit
	s.received++
	if seq+1 > s.highest {
		s.highest = seq + 1
	} else {
		s.outOfOrd++
		depth := s.highest - 1 - seq
		if depth > s.maxDepth {
			s.maxDepth = depth
		}
		for i, m := range depthMarks {
			if depth >= m {
				s.depthOver[i]++
			}
		}
	}
	if len(s.lat) < cap(s.lat) {
		s.lat = append(s.lat, latNanos)
	}
}

// Result is what one send run measured.
type Result struct {
	Rate        float64          `json:"rate"`
	Size        int              `json:"size"`
	DurationSec float64          `json:"duration_s"`
	Sent        uint64           `json:"sent"`
	SendErrors  uint64           `json:"send_errors"`
	Received    uint64           `json:"received"`
	Lost        uint64           `json:"lost"`
	LossPct     float64          `json:"loss_pct"`
	Duplicates  uint64           `json:"duplicates"`
	OutOfOrder  uint64           `json:"out_of_order"`
	MaxReorder  uint64           `json:"max_reorder_depth"`
	Reorder64   uint64           `json:"reordered_ge_64"`
	Reorder256  uint64           `json:"reordered_ge_256"`
	Reorder1024 uint64           `json:"reordered_ge_1024"`
	Bursts      map[string]int64 `json:"loss_bursts"`
	LatP50ms    float64          `json:"lat_p50_ms"`
	LatP95ms    float64          `json:"lat_p95_ms"`
	LatP99ms    float64          `json:"lat_p99_ms"`
	LatMaxms    float64          `json:"lat_max_ms"`
}

func (s *stats) result(sent, sendErrs uint64, rate float64, size int, d time.Duration) Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := Result{
		Rate: rate, Size: size, DurationSec: d.Seconds(), Sent: sent, SendErrors: sendErrs,
		Duplicates: s.dups, OutOfOrder: s.outOfOrd, MaxReorder: s.maxDepth,
		Reorder64: s.depthOver[0], Reorder256: s.depthOver[1], Reorder1024: s.depthOver[2],
		Bursts: map[string]int64{},
	}
	var recvInRange uint64
	run := 0
	closeRun := func() {
		if run == 0 {
			return
		}
		r.Bursts[burstLabel(run)]++
		run = 0
	}
	for seq := uint64(0); seq < sent; seq++ {
		w := seq / 64
		got := w < uint64(len(s.seen)) && s.seen[w]&(uint64(1)<<(seq%64)) != 0
		if got {
			recvInRange++
			closeRun()
		} else {
			run++
		}
	}
	closeRun()
	r.Received = recvInRange
	r.Lost = sent - recvInRange
	if sent > 0 {
		r.LossPct = 100 * float64(r.Lost) / float64(sent)
	}
	if n := len(s.lat); n > 0 {
		lat := append([]int64(nil), s.lat...)
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		ms := func(v int64) float64 { return float64(v) / 1e6 }
		r.LatP50ms = ms(lat[n*50/100])
		r.LatP95ms = ms(lat[minInt(n*95/100, n-1)])
		r.LatP99ms = ms(lat[minInt(n*99/100, n-1)])
		r.LatMaxms = ms(lat[n-1])
	}
	return r
}

func burstLabel(n int) string {
	switch {
	case n <= 4:
		return fmt.Sprint(n)
	case n <= 16:
		return "5-16"
	case n <= 64:
		return "17-64"
	default:
		return "65+"
	}
}

// Render prints the result for a human.
func (r Result) Render() string {
	var b strings.Builder
	fmt.Fprintf(&b, "lossprobe: %.0f pps x %d B for %.1fs\n", r.Rate, r.Size, r.DurationSec)
	fmt.Fprintf(&b, "  delivered  %d/%d (loss %.3f%%) · %d send errors · %d duplicates\n",
		r.Received, r.Sent, r.LossPct, r.SendErrors, r.Duplicates)
	keys := make([]string, 0, len(r.Bursts))
	for k := range r.Bursts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return burstOrder(keys[i]) < burstOrder(keys[j]) })
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s:%d", k, r.Bursts[k]))
	}
	if len(parts) == 0 {
		parts = append(parts, "(none)")
	}
	fmt.Fprintf(&b, "  bursts     %s\n", strings.Join(parts, " "))
	fmt.Fprintf(&b, "  reorder    %d out of order · max depth %d · >=64: %d · >=256: %d · >=1024: %d\n",
		r.OutOfOrder, r.MaxReorder, r.Reorder64, r.Reorder256, r.Reorder1024)
	fmt.Fprintf(&b, "  latency    p50 %.1fms · p95 %.1fms · p99 %.1fms · max %.1fms\n",
		r.LatP50ms, r.LatP95ms, r.LatP99ms, r.LatMaxms)
	return b.String()
}

func burstOrder(k string) int {
	switch k {
	case "5-16":
		return 5
	case "17-64":
		return 6
	case "65+":
		return 7
	}
	var n int
	fmt.Sscan(k, &n)
	return n
}

func minU64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
