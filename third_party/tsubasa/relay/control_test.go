// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// Every socket a client opens to its server goes through Config.Control
// before it connects -- the first path's and the others' -- and a Control
// that refuses stops the client from starting.
func TestClientSocketsGoThroughControl(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	base := Config{
		PSK:     crypto.DerivePSK("control test pre-shared key, long enough"),
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
	}
	upstream := startEcho(ctx, t)
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, upstream, base).Run(ctx)
	server := srvConn.LocalAddr().(*net.UDPAddr)

	var mu sync.Mutex
	var seen []string
	cfg := base
	cfg.Paths = 3
	cfg.Control = func(network, address string, c syscall.RawConn) error {
		mu.Lock()
		seen = append(seen, network+" "+address)
		mu.Unlock()
		return c.Control(func(uintptr) {}) // the socket is there to be set up
	}
	localConn := udpListen(t)
	defer localConn.Close()
	cli := NewClient(localConn, server, cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}
	mu.Lock()
	got := append([]string(nil), seen...)
	mu.Unlock()
	// The three of a session with three paths, and the one that is made only
	// to be asked which address it leaves from (Config.wayOut): that one has
	// to be set up as the others are, or it would answer for another way out.
	if len(got) != 4 {
		t.Fatalf("Control ran for %d sockets, not the 3 of a session with three paths and the one asked its way out: %v", len(got), got)
	}
	for _, s := range got {
		if s != "udp4 "+server.String() {
			t.Errorf("Control was given %q, want %q", s, "udp4 "+server.String())
		}
	}

	// A Control that refuses: no socket, no session.
	refused := errors.New("not by this interface")
	cfg.Control = func(string, string, syscall.RawConn) error { return refused }
	local2 := udpListen(t)
	defer local2.Close()
	startCtx, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	if err := NewClient(local2, server, cfg, 0).Start(startCtx); err == nil {
		t.Fatal("a client whose sockets are refused started")
	}
}
