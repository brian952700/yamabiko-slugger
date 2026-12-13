// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"log"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// A chain must come back when the server at its far end restarts. The server
// answers the middle's old session with silence, and the client below keeps
// hearing the middle, so only the middle's own segment can notice.
func TestChainRecoversWhenItsServerRestarts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK: crypto.DerivePSK("chain restart test pre-shared key, long"),
		Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto,
		Idle: 30 * time.Second, Failover: time.Second,
	}
	echo := startEcho(ctx, t)
	srv := udpListen(t)
	defer srv.Close()
	serve := func(c context.Context) chan struct{} {
		done := make(chan struct{})
		go func() { defer close(done); _ = NewServer(srv, echo, cfg).Run(c) }()
		return done
	}
	first, stopFirst := context.WithCancel(ctx)
	firstDone := serve(first)

	mid := udpListen(t)
	defer mid.Close()
	go NewMiddle(mid, srv.LocalAddr().(*net.UDPAddr), cfg, cfg).Run(ctx)
	local := udpListen(t)
	defer local.Close()
	if err := NewClient(local, mid.LocalAddr().(*net.UDPAddr), cfg, 0).Start(ctx); err != nil {
		t.Fatal(err)
	}
	app, err := net.DialUDP("udp", nil, local.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	buf := make([]byte, 2048)
	echoes := func(wait time.Duration) bool {
		if _, err := app.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		_ = app.SetReadDeadline(time.Now().Add(wait))
		n, err := app.Read(buf)
		return err == nil && string(buf[:n]) == "ping"
	}
	for up := time.Now().Add(5 * time.Second); !echoes(200 * time.Millisecond); {
		if time.Now().After(up) {
			t.Fatal("the chain never came up")
		}
	}

	// The server restarts: the same address, none of its sessions.
	stopFirst()
	<-firstDone
	serve(ctx)
	restarted := time.Now()
	for !echoes(100 * time.Millisecond) {
		if time.Since(restarted) > 10*time.Second {
			t.Fatal("the chain did not recover within 10s of its server restarting")
		}
	}
	t.Logf("recovered %v after the server restarted", time.Since(restarted).Round(100*time.Millisecond))
}

// syncBuffer is a bytes.Buffer safe to log into from several goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *syncBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *syncBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// The other side of the same watch: a segment whose next hop is answering must
// keep its session however long the traffic runs.
func TestLiveChainKeepsItsSegment(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK: crypto.DerivePSK("live chain test pre-shared key, long"),
		Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto,
		Idle: 30 * time.Second, Failover: time.Second,
	}
	echo := startEcho(ctx, t)
	srv := udpListen(t)
	defer srv.Close()
	go NewServer(srv, echo, cfg).Run(ctx)
	var midLog syncBuffer
	upCfg := cfg
	upCfg.Logger = log.New(&midLog, "", 0)
	mid := udpListen(t)
	defer mid.Close()
	go NewMiddle(mid, srv.LocalAddr().(*net.UDPAddr), cfg, upCfg).Run(ctx)
	local := udpListen(t)
	defer local.Close()
	if err := NewClient(local, mid.LocalAddr().(*net.UDPAddr), cfg, 0).Start(ctx); err != nil {
		t.Fatal(err)
	}
	app, err := net.DialUDP("udp", nil, local.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	buf := make([]byte, 2048)
	echoed := 0
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); {
		_, _ = app.Write([]byte("ping"))
		_ = app.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if n, err := app.Read(buf); err == nil && string(buf[:n]) == "ping" {
			echoed++
		}
	}
	if echoed == 0 {
		t.Fatal("nothing echoed through the chain")
	}
	if ups := strings.Count(midLog.String(), "segment up"); ups != 1 {
		t.Fatalf("the segment came up %d times over 4s of live traffic, want once:\n%s", ups, midLog.String())
	}
}
