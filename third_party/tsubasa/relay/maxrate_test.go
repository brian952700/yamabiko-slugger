// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func TestParseRate(t *testing.T) {
	for in, want := range map[string]int64{"": 0, "0": 0, "none": 0, "100M": 100e6, "1.5G": 1.5e9, "800k": 800e3, " 30m ": 30e6} {
		if got, err := ParseRate(in); err != nil || got != want {
			t.Errorf("ParseRate(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"100", "M", "-5M", "100Mb", "1e400M", "inf M"} {
		if _, err := ParseRate(in); err == nil {
			t.Errorf("ParseRate(%q) took it", in)
		}
	}
}

// wireTap passes one client's datagrams to and from the server, counting
// what each way takes on the wire, IP and UDP headers included.
type wireTap struct {
	conn       *net.UDPConn
	server     *net.UDPAddr
	up, down   atomic.Int64
	clientAddr atomic.Pointer[net.UDPAddr]
}

func (tp *wireTap) run(ctx context.Context) {
	context.AfterFunc(ctx, func() { tp.conn.Close() })
	buf := make([]byte, maxDatagram)
	for {
		n, from, err := tp.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if from.String() == tp.server.String() {
			tp.down.Add(int64(n + ipUDPHeader))
			if c := tp.clientAddr.Load(); c != nil {
				_, _ = tp.conn.WriteToUDP(buf[:n], c)
			}
		} else {
			tp.clientAddr.Store(from)
			tp.up.Add(int64(n + ipUDPHeader))
			_, _ = tp.conn.WriteToUDP(buf[:n], tp.server)
		}
	}
}

// ratePair runs a server whose streams go to a source of size bytes
// ("source.test:9"), to a sink that reads what it is sent ("sink.test:9",
// counted in sunk) or to an echo ("echo.test:9"), and n clients of it, each
// through a wireTap, with the MaxRates given.
func ratePair(ctx context.Context, t *testing.T, serverRate, clientRate int64, n, size int, sunk *sync.WaitGroup) ([]*Client, []*wireTap) {
	t.Helper()
	source := tcpSource(ctx, t, size)
	echo := tcpEcho(ctx, t, new(atomic.Int32))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if n, _ := io.Copy(io.Discard, c); n == int64(size) {
					sunk.Done()
				}
			}()
		}
	}()
	cfg := Config{
		PSK: crypto.DerivePSK("max rate relay test pre-shared key"), MaxWire: 1452, Policy: sizing.Auto,
		Idle: 30 * time.Second, Streams: true, MaxRate: serverRate, Logger: testLogger(t),
	}
	srvConn := udpListen(t)
	t.Cleanup(func() { srvConn.Close() })
	srv := NewServer(srvConn, startEcho(ctx, t), cfg)
	srv.streamDial = func(ctx context.Context, addr string) (net.Conn, error) {
		var d net.Dialer
		switch addr {
		case "sink.test:9":
			return d.DialContext(ctx, "tcp", ln.Addr().String())
		case "echo.test:9":
			return d.DialContext(ctx, "tcp", echo)
		}
		return d.DialContext(ctx, "tcp", source)
	}
	go srv.Run(ctx)
	cfg.Streams, cfg.MaxRate = false, clientRate
	var clients []*Client
	var taps []*wireTap
	for range n {
		tp := &wireTap{conn: udpListen(t), server: srvConn.LocalAddr().(*net.UDPAddr)}
		go tp.run(ctx)
		local := udpListen(t)
		t.Cleanup(func() { local.Close() })
		cli := NewClient(local, tp.conn.LocalAddr().(*net.UDPAddr), cfg, 5*time.Second)
		if err := cli.Start(ctx); err != nil {
			t.Fatalf("client start: %v", err)
		}
		clients, taps = append(clients, cli), append(taps, tp)
	}
	return clients, taps
}

// A server's MaxRate bounds what its streams take on the wire all together:
// two clients downloading at once share it, alike.
func TestAServersMaxRateIsSharedByItsClients(t *testing.T) {
	const limit, size = 40e6, 8 << 20
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clients, taps := ratePair(ctx, t, limit, 0, 2, size, nil)
	var wg sync.WaitGroup
	down0 := taps[0].down.Load() + taps[1].down.Load()
	start := time.Now()
	took := make([]time.Duration, len(clients))
	for i, cli := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { took[i] = time.Since(start) }()
			c, err := cli.OpenStream("source.test:9")
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
			if n, err := io.Copy(io.Discard, c); n != size {
				t.Errorf("downloaded %d bytes: %v", n, err)
			}
		}()
	}
	wg.Wait()
	secs := time.Since(start).Seconds()
	wire := float64(taps[0].down.Load()+taps[1].down.Load()-down0) * 8 / secs
	t.Logf("two downloads took %.2f Mbit/s of the wire together, %.2f of it theirs, under a limit of %.0f", wire/1e6, float64(2*size)*8/secs/1e6, limit/1e6)
	if wire > 1.02*limit || wire < 0.6*limit {
		t.Errorf("two downloads took %.2f Mbit/s of the wire together, under a limit of %.0f", wire/1e6, limit/1e6)
	}
	if a, b := min(took[0], took[1]), max(took[0], took[1]); a < b*8/10 {
		t.Errorf("one download took %v and the other %v", a, b)
	}
}

// A stream connection that sends little takes little of a server's MaxRate:
// a download beside one gets nearly all of it.
func TestALightStreamLeavesTheRestToABusyOne(t *testing.T) {
	const limit, size = 40e6, 8 << 20
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clients, taps := ratePair(ctx, t, limit, 0, 2, size, nil)
	e, err := clients[1].OpenStream("echo.test:9")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		msg, back := make([]byte, 100), make([]byte, 100)
		for {
			select {
			case <-done:
				return
			case <-time.After(20 * time.Millisecond):
			}
			if _, err := e.Write(msg); err != nil {
				return
			}
			if _, err := io.ReadFull(e, back); err != nil {
				return
			}
		}
	}()
	time.Sleep(200 * time.Millisecond)
	c, err := clients[0].OpenStream("source.test:9")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	down0 := taps[0].down.Load()
	start := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	if n, err := io.Copy(io.Discard, c); n != size {
		t.Fatalf("downloaded %d bytes: %v", n, err)
	}
	wire := float64(taps[0].down.Load()-down0) * 8 / time.Since(start).Seconds()
	t.Logf("the download took %.2f Mbit/s of the wire beside a light stream, under a limit of %.0f", wire/1e6, limit/1e6)
	if wire > 1.02*limit || wire < 0.85*limit {
		t.Errorf("the download took %.2f Mbit/s of the wire beside a light stream, under a limit of %.0f", wire/1e6, limit/1e6)
	}
}

// A client's MaxRate bounds what its uploads take on the wire.
func TestAClientsMaxRateHoldsItsUploads(t *testing.T) {
	const limit, size = 20e6, 4 << 20
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var sunk sync.WaitGroup
	sunk.Add(1)
	clients, taps := ratePair(ctx, t, 0, limit, 1, size, &sunk)
	c, err := clients[0].OpenStream("sink.test:9")
	if err != nil {
		t.Fatal(err)
	}
	up0 := taps[0].up.Load()
	start := time.Now()
	if _, err := c.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	c.Close()
	sunk.Wait()
	secs := time.Since(start).Seconds()
	wire := float64(taps[0].up.Load()-up0) * 8 / secs
	t.Logf("the upload took %.2f Mbit/s of the wire, %.2f of it its own, under a limit of %.0f", wire/1e6, float64(size)*8/secs/1e6, limit/1e6)
	if wire > 1.02*limit || wire < 0.6*limit {
		t.Errorf("the upload took %.2f Mbit/s of the wire, under a limit of %.0f", wire/1e6, limit/1e6)
	}
}
