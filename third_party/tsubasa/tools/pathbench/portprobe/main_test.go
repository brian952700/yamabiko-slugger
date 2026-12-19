// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"encoding/json"
	"math/rand"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

// An echo that drops what a seeded draw says, and remembers per source port
// which numbers it dropped: the report is held against that.
func TestTheReportIsWhatTheEchoDropped(t *testing.T) {
	const token, ports, count = "tok", 3, 120
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	var mu sync.Mutex
	dropped := map[int]map[int]bool{} // source port -> numbers
	go func() {
		rng := rand.New(rand.NewSource(7))
		buf := make([]byte, 2048)
		for {
			n, peer, err := srv.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			seq, _ := strconv.Atoi(string(buf[len(token) : len(token)+12]))
			mu.Lock()
			if dropped[int(peer.Port())] == nil {
				dropped[int(peer.Port())] = map[int]bool{}
			}
			drop := rng.Intn(3) == 0
			if drop {
				dropped[int(peer.Port())][seq] = true
			}
			mu.Unlock()
			if !drop {
				srv.WriteToUDPAddrPort(buf[:n], peer)
			}
		}
	}()

	var out bytes.Buffer
	if err := probe(&out, "127.0.0.1", srv.LocalAddr().(*net.UDPAddr).Port, []byte(token), ports, 400, float64(count)/400, 0); err != nil {
		t.Fatal(err)
	}
	var r report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if r.Sent != count || len(r.PerPort) != ports || len(r.Pairs) != ports*(ports-1)/2 {
		t.Fatalf("sent %d on %d ports, %d pairs", r.Sent, len(r.PerPort), len(r.Pairs))
	}
	lostBy := make([]map[int]bool, ports)
	for i, p := range r.PerPort {
		lostBy[i] = dropped[p.SourcePort]
		if len(lostBy[i]) == 0 || len(lostBy[i]) == count {
			t.Fatalf("port %d: the echo dropped %d of %d: the draw is no test", p.SourcePort, len(lostBy[i]), count)
		}
		if want := 100 * float64(len(lostBy[i])) / count; p.LossPct != want {
			t.Errorf("port %d: loss %.2f %%, the echo dropped %.2f %%", p.SourcePort, p.LossPct, want)
		}
		if p.RTTMin == nil || *p.RTTMin > *p.RTTMedian || *p.RTTMedian > *p.RTTP99 || *p.RTTP99 > float64(3*time.Second/time.Millisecond) {
			t.Errorf("port %d: round trips out of order or absent", p.SourcePort)
		}
	}
	for _, pair := range r.Pairs {
		both := 0
		for seq := range lostBy[pair.A] {
			if lostBy[pair.B][seq] {
				both++
			}
		}
		if want := 100 * float64(both) / count; pair.BothLost != want {
			t.Errorf("ports %d and %d: both lost %.2f %%, the echo dropped both for %.2f %%", pair.A, pair.B, pair.BothLost, want)
		}
	}
	total := 0
	for by, n := range r.ByPorts {
		k, _ := strconv.Atoi(by)
		total += k * n
	}
	if want := len(lostBy[0]) + len(lostBy[1]) + len(lostBy[2]); total != want {
		t.Errorf("numbers by how many ports lost them add to %d losses, the echo dropped %d", total, want)
	}
}

func TestTheEchoAnswersOnlyItsToken(t *testing.T) {
	l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := l.LocalAddr().(*net.UDPAddr).Port
	l.Close()
	done := make(chan error, 1)
	go func() { done <- echo(port, []byte("mine"), 1500*time.Millisecond) }()
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buf := make([]byte, 64)
	var got string
	for end := time.Now().Add(1200 * time.Millisecond); got == "" && time.Now().Before(end); {
		c.Write([]byte("other 1")) // were it answered, it would come back first
		c.Write([]byte("mine 2"))
		c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, err := c.Read(buf); err == nil {
			got = string(buf[:n])
		}
	}
	if got != "mine 2" {
		t.Errorf("the echo answered %q", got)
	}
	if err := <-done; err != nil {
		t.Errorf("the echo did not stop by itself: %v", err)
	}
}
