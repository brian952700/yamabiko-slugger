// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// TestCarriedGrid measures a download as a stream of a carried session
// through an emulated chain (a client of a relay, the relay, the server at
// the end; each hop 50 Mbit/s behind a queue of 100 ms, 20 ms each way, and
// a random loss), three ways: the same session straight over one path with
// the two hops' delay and loss; carried, its stream packets bare; and
// carried through hops of a build before bare payloads, which repair and
// order them like any payload. A tool for comparing one build with another,
// as the stream layer's TestLossGrid: CARRIED_GRID=1 runs it, with
// CARRIED_GRID_LOSS="0,0.1" and CARRIED_GRID_RUNS=2 to change what is run.
func TestCarriedGrid(t *testing.T) {
	if os.Getenv("CARRIED_GRID") == "" {
		t.Skip("CARRIED_GRID not set")
	}
	losses := []float64{0, 0.05, 0.10, 0.20}
	if v := os.Getenv("CARRIED_GRID_LOSS"); v != "" {
		losses = nil
		for _, f := range strings.Split(v, ",") {
			x, err := strconv.ParseFloat(strings.TrimSpace(f), 64)
			if err != nil {
				t.Fatal(err)
			}
			losses = append(losses, x)
		}
	}
	runs := 1
	if v, _ := strconv.Atoi(os.Getenv("CARRIED_GRID_RUNS")); v > 0 {
		runs = v
	}
	const size = 24 << 20
	for _, loss := range losses {
		for range runs {
			for _, how := range []string{gridStraight, gridCarried, gridPayload} {
				t.Log(carriedGridRun(t, loss, how, size))
			}
		}
	}
}

const (
	gridStraight = "straight"
	gridCarried  = "carried"
	gridPayload  = "carried, stream packets as payload"
)

// gridPath is a path between whoever sends to its socket and a server: each
// way a rate behind a queue, then a delay, and a random loss.
type gridPath struct {
	mu    sync.Mutex
	rng   *rand.Rand
	loss  float64
	delay time.Duration
}

func (p *gridPath) run(ctx context.Context, conn *net.UDPConn, server *net.UDPAddr) {
	defer conn.Close()
	const rate = 50e6 / 8
	const queue = 100 * time.Millisecond
	var client *net.UDPAddr
	var free [2]time.Time // when each way's link is next free
	buf := make([]byte, maxDatagram)
	for ctx.Err() == nil {
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		to, way := server, 0
		if from.String() == server.String() {
			to, way = client, 1
		} else {
			client = from
		}
		now := time.Now()
		if free[way].Before(now) {
			free[way] = now
		}
		if to == nil || free[way].Sub(now) > queue {
			continue // the queue is full
		}
		free[way] = free[way].Add(time.Duration(float64(n+28) / rate * float64(time.Second)))
		p.mu.Lock()
		lost := p.rng.Float64() < p.loss
		p.mu.Unlock()
		if lost {
			continue
		}
		late := append([]byte(nil), buf[:n]...)
		time.AfterFunc(free[way].Sub(now)+p.delay, func() { _, _ = conn.WriteToUDP(late, to) })
	}
}

func carriedGridRun(t *testing.T, hopLoss float64, how string, size int) string {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const hopDelay = 20 * time.Millisecond // each way, each hop
	end := Config{
		PSK: crypto.DerivePSK("the carried session's own pre-shared key"),
		Win: sizing.Window{}, MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second,
	}
	hop := Config{
		PSK: crypto.DerivePSK("the chain's pre-shared key, another one"),
		Win: sizing.Window{}, MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second,
		FEC: FECConfig{Enabled: true, MaxGen: 16, HARQ: true}, Reorder: true, Measure: true,
		noBare: how == gridPayload,
	}
	path := func(to *net.UDPAddr, loss float64, delay time.Duration, seed int64) *net.UDPAddr {
		conn := udpListen(t)
		go (&gridPath{rng: rand.New(rand.NewSource(seed)), loss: loss, delay: delay}).run(ctx, conn, to)
		return conn.LocalAddr().(*net.UDPAddr)
	}

	// The far end: a server that takes streams, whose dials give a source.
	srvConn := udpListen(t)
	defer srvConn.Close()
	var wire packetWire = srvConn
	last := udpListen(t)
	defer last.Close()
	srvCfg, cliCfg := end, end
	srvCfg.Streams = true
	if how != gridStraight {
		srvCfg.MaxWire, _ = CarriedSizes(0)
		cliCfg.MaxWire = srvCfg.MaxWire
		var carrier *Server
		carrier, wire = NewCarrier(last, hop)
		go carrier.Run(ctx)
	}
	srv := NewServer(wire, startEcho(ctx, t), srvCfg)
	srv.streamDial = func(context.Context, string) (net.Conn, error) {
		near, far := net.Pipe()
		context.AfterFunc(ctx, func() { far.Close() })
		go feed(far, size, new(atomic.Int64))
		return near, nil
	}
	go srv.Run(ctx)

	app := &vpnPort{out: make(chan []byte, 8), in: make(chan []byte, 8)}
	var cli *Client
	if how == gridStraight {
		// One path with the delay of both hops and the loss of both.
		entry := path(srvConn.LocalAddr().(*net.UDPAddr), 1-(1-hopLoss)*(1-hopLoss), 2*hopDelay, 1)
		cli = NewPacketClient(app, []*net.UDPAddr{entry}, cliCfg, 5*time.Second)
	} else {
		mid := udpListen(t)
		defer mid.Close()
		go NewMiddle(mid, path(last.LocalAddr().(*net.UDPAddr), hopLoss, hopDelay, 2), hop, hop).Run(ctx)
		cli = NewCarriedClientVia(app, []*net.UDPAddr{path(mid.LocalAddr().(*net.UDPAddr), hopLoss, hopDelay, 1)}, hop, cliCfg, 5*time.Second)
	}
	began := time.Now()
	if err := cli.Start(ctx); err != nil {
		t.Fatal(err)
	}
	shook := time.Since(began)
	c, err := cli.OpenStream("source.test:9")
	if err != nil {
		return fmt.Sprintf("loss %2.0f%% a hop, %s: no stream: %v", 100*hopLoss, how, err)
	}
	_ = c.SetReadDeadline(time.Now().Add(120 * time.Second))
	start := time.Now()
	n, err := io.CopyN(io.Discard, c, int64(size))
	took := time.Since(start)
	note := ""
	if err != nil {
		note = fmt.Sprintf(" (%v)", err)
	}
	return fmt.Sprintf("loss %2.0f%% a hop, %s: session up in %v; %d of %d MB in %v, %.1f Mbit/s%s",
		100*hopLoss, how, shook.Round(time.Millisecond), n>>20, size>>20, took.Round(10*time.Millisecond), float64(n)*8/took.Seconds()/1e6, note)
}
