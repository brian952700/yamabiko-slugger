// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command portprobe: do flows that differ only in source port share their
// losses?
//
// A network that balances load by flow sends two UDP flows between the same
// two hosts over different links when their ports differ. This sends the same
// numbered datagram from PORTS sockets at the same instants to an echo, and
// reports per port how much came back and how fast, and for every pair of
// ports how often both lost the same number -- against how often they would
// if their losses had nothing to do with each other.
//
//	server:  portprobe echo  PORT TOKEN LIFETIME_S
//	client:  portprobe probe HOST PORT TOKEN PORTS RATE SECONDS [FIRST_SOURCE_PORT]
//
// (go build ./tools/pathbench/portprobe, with GOOS and GOARCH set for the far
// host's copy.) The echo answers only datagrams that start with TOKEN, and
// stops by itself. RATE is datagrams a second on each port. With
// FIRST_SOURCE_PORT the sockets are bound to that port and the ones after it,
// so that a later run probes the same flows again. Prints one JSON object.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const size = 120 // bytes in a datagram

func echo(c *net.UDPConn, token []byte, lifetime time.Duration) error {
	defer c.Close()
	c.SetReadBuffer(4 << 20)
	c.SetReadDeadline(time.Now().Add(lifetime))
	buf := make([]byte, 2048)
	for {
		n, peer, err := c.ReadFromUDPAddrPort(buf)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil
		}
		if err == nil && bytes.HasPrefix(buf[:n], token) {
			c.WriteToUDPAddrPort(buf[:n], peer)
		}
	}
}

type portReport struct {
	SourcePort int      `json:"source_port"`
	LossPct    float64  `json:"loss_pct"`
	RTTMin     *float64 `json:"rtt_min_ms"`
	RTTMedian  *float64 `json:"rtt_median_ms"`
	RTTP99     *float64 `json:"rtt_p99_ms"`
}

type pairReport struct {
	A           int     `json:"a"`
	B           int     `json:"b"`
	BothLost    float64 `json:"both_lost_pct"`
	IfUnrelated float64 `json:"if_unrelated_pct"`
}

type report struct {
	Time    string         `json:"time"`
	Ports   int            `json:"ports"`
	Rate    float64        `json:"rate"`
	Seconds float64        `json:"seconds"`
	Size    int            `json:"size"`
	Sent    int            `json:"numbers_sent"`
	PerPort []portReport   `json:"per_port"`
	Pairs   []pairReport   `json:"pairs"`
	ByPorts map[string]int `json:"numbers_by_ports_that_lost_them"`
}

func probe(w io.Writer, host string, port int, token []byte, ports int, rate, seconds float64, first int) error {
	count := int(rate * seconds)
	if count < 1 || ports < 1 {
		return errors.New("nothing to send: PORTS, and RATE x SECONDS, must be at least 1")
	}
	to, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	start := time.Now()
	sentAt := make([]atomic.Int64, count) // since start
	rtt := make([][]float64, ports)       // ms; below zero if it never came back
	socks := make([]*net.UDPConn, ports)
	var readers sync.WaitGroup
	for i := range socks {
		var from *net.UDPAddr
		if first != 0 {
			from = &net.UDPAddr{Port: first + i}
		}
		c, err := net.DialUDP("udp4", from, to)
		if err != nil {
			return err
		}
		defer c.Close()
		c.SetReadBuffer(4 << 20)
		socks[i] = c
		rtt[i] = make([]float64, count)
		for n := range rtt[i] {
			rtt[i][n] = -1
		}
		readers.Add(1)
		go func(mine []float64) {
			defer readers.Done()
			buf := make([]byte, 2048)
			for {
				n, err := c.Read(buf)
				now := time.Since(start)
				if errors.Is(err, net.ErrClosed) {
					return
				}
				if err != nil || n < len(token)+12 {
					continue // a refusal from the far end, or not ours
				}
				seq, err := strconv.Atoi(string(buf[len(token) : len(token)+12]))
				if err == nil && seq >= 0 && seq < count && mine[seq] < 0 {
					mine[seq] = float64(now-time.Duration(sentAt[seq].Load())) / float64(time.Millisecond)
				}
			}
		}(rtt[i])
	}

	pad := bytes.Repeat([]byte("x"), max(0, size-len(token)-12))
	for seq := 0; seq < count; seq++ {
		time.Sleep(time.Until(start.Add(time.Duration(float64(seq) / rate * float64(time.Second)))))
		msg := append(append(append([]byte{}, token...), fmt.Sprintf("%012d", seq)...), pad...)
		sentAt[seq].Store(int64(time.Since(start)))
		for _, c := range socks {
			c.Write(msg)
		}
	}
	time.Sleep(3 * time.Second)
	out := report{Time: time.Now().UTC().Format("2006-01-02T15:04:05Z"), Ports: ports, Rate: rate, Seconds: seconds, Size: size, Sent: count,
		Pairs: []pairReport{}, ByPorts: map[string]int{}}
	for _, c := range socks {
		out.PerPort = append(out.PerPort, portReport{SourcePort: c.LocalAddr().(*net.UDPAddr).Port})
		c.Close()
	}
	readers.Wait()

	lost := make([]int, ports)
	for i := range rtt {
		var got []float64
		for _, r := range rtt[i] {
			if r >= 0 {
				got = append(got, r)
			}
		}
		sort.Float64s(got)
		lost[i] = count - len(got)
		p := &out.PerPort[i]
		p.LossPct = 100 * float64(lost[i]) / float64(count)
		if len(got) > 0 {
			p.RTTMin, p.RTTMedian, p.RTTP99 = &got[0], &got[len(got)/2], &got[len(got)*99/100]
		}
	}
	for i := 0; i < ports; i++ {
		for j := i + 1; j < ports; j++ {
			both := 0
			for seq := 0; seq < count; seq++ {
				if rtt[i][seq] < 0 && rtt[j][seq] < 0 {
					both++
				}
			}
			n := float64(count)
			out.Pairs = append(out.Pairs, pairReport{A: i, B: j, BothLost: 100 * float64(both) / n,
				IfUnrelated: 100 * (float64(lost[i]) / n) * (float64(lost[j]) / n)})
		}
	}
	for seq := 0; seq < count; seq++ {
		by := 0
		for i := range rtt {
			if rtt[i][seq] < 0 {
				by++
			}
		}
		out.ByPorts[strconv.Itoa(by)]++
	}
	return json.NewEncoder(w).Encode(out)
}

func main() {
	a := os.Args[1:]
	num := func(s string) float64 {
		v, err := strconv.ParseFloat(s, 64)
		if err != nil {
			fmt.Fprintln(os.Stderr, "portprobe: not a number:", s)
			os.Exit(2)
		}
		return v
	}
	var err error
	switch {
	case len(a) == 4 && a[0] == "echo":
		var c *net.UDPConn
		if c, err = net.ListenUDP("udp4", &net.UDPAddr{Port: int(num(a[1]))}); err == nil {
			err = echo(c, []byte(a[2]), time.Duration(num(a[3])*float64(time.Second)))
		}
	case (len(a) == 7 || len(a) == 8) && a[0] == "probe":
		first := 0
		if len(a) == 8 {
			first = int(num(a[7]))
		}
		err = probe(os.Stdout, a[1], int(num(a[2])), []byte(a[3]), int(num(a[4])), num(a[5]), num(a[6]), first)
	default:
		fmt.Fprintln(os.Stderr, "usage: portprobe echo PORT TOKEN LIFETIME_S\n       portprobe probe HOST PORT TOKEN PORTS RATE SECONDS [FIRST_SOURCE_PORT]")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "portprobe:", err)
		os.Exit(1)
	}
}
