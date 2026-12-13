// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/binary"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// soleSession waits for the server's one session and returns its id and the
// address its peer sends from.
func soleSession(t *testing.T, s *Server) (uint32, *net.UDPAddr) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		s.mu.Lock()
		for id, ss := range s.sessions {
			s.mu.Unlock()
			peer, _ := ss.snapshot()
			return id, peer
		}
		s.mu.Unlock()
	}
	t.Fatal("no session came up")
	return 0, nil
}

// strays are datagrams an outsider could put on the path from the server's
// address: one that names another session, one that names this session but does
// not authenticate, and one too short to be anything.
func strays(sid uint32) [][]byte {
	other := make([]byte, 64)
	binary.BigEndian.PutUint32(other, sid+1)
	forged := make([]byte, 64)
	binary.BigEndian.PutUint32(forged, sid)
	return [][]byte{other, forged, {1, 2, 3, 4, 5}}
}

// Datagrams that do not authenticate must leave the session alone. A client used
// to re-handshake on each one (at most every second and a half), so anyone able to
// put a datagram on the path could keep resetting the tunnel -- and so could the
// server itself, still sending an old session's traffic to a NAT mapping a
// restarted client had inherited.
func TestStrayDatagramsDoNotResetTheSession(t *testing.T) {
	for _, obfsOn := range []bool{false, true} {
		name := "plain"
		if obfsOn {
			name = "obfs"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cfg := Config{
				PSK: crypto.DerivePSK("stray datagram test pre-shared key, long"),
				Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto,
				Idle: 30 * time.Second, Obfs: obfsOn,
			}
			echo := startEcho(ctx, t)
			srv := udpListen(t)
			defer srv.Close()
			server := NewServer(srv, echo, cfg)
			go server.Run(ctx)

			var logs syncBuffer
			ccfg := cfg
			ccfg.Logger = log.New(&logs, "", 0)
			local := udpListen(t)
			defer local.Close()
			if err := NewClient(local, srv.LocalAddr().(*net.UDPAddr), ccfg, 0).Start(ctx); err != nil {
				t.Fatal(err)
			}
			sid, peer := soleSession(t, server)

			// Past the window in which a second handshake was refused as too soon,
			// then strays for long enough that the old code acted on them.
			time.Sleep(1600 * time.Millisecond)
			for end := time.Now().Add(1200 * time.Millisecond); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
				for _, d := range strays(sid) {
					if _, err := srv.WriteToUDP(d, peer); err != nil {
						t.Fatal(err)
					}
				}
			}
			time.Sleep(300 * time.Millisecond)
			if ups := strings.Count(logs.String(), "tunnel up"); ups != 1 {
				t.Fatalf("the tunnel came up %d times, want once:\n%s", ups, logs.String())
			}
			if strings.Contains(logs.String(), "tunnel read") {
				t.Fatalf("a stray was taken for a broken socket:\n%s", logs.String())
			}

			app, err := net.DialUDP("udp", nil, local.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer app.Close()
			if _, err := app.Write([]byte("still here")); err != nil {
				t.Fatal(err)
			}
			_ = app.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 2048)
			if n, err := app.Read(buf); err != nil || string(buf[:n]) != "still here" {
				t.Fatalf("echo after the strays: %q, %v", buf[:n], err)
			}
		})
	}
}

// The same for a middle's segment toward its next hop.
func TestStrayDatagramsDoNotResetAMiddlesSegment(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK: crypto.DerivePSK("stray segment test pre-shared key, long"),
		Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second,
	}
	echo := startEcho(ctx, t)
	srv := udpListen(t)
	defer srv.Close()
	server := NewServer(srv, echo, cfg)
	go server.Run(ctx)

	var logs syncBuffer
	upCfg := cfg
	upCfg.Logger = log.New(&logs, "", 0)
	mid := udpListen(t)
	defer mid.Close()
	go NewMiddle(mid, srv.LocalAddr().(*net.UDPAddr), cfg, upCfg).Run(ctx)
	local := udpListen(t)
	defer local.Close()
	if err := NewClient(local, mid.LocalAddr().(*net.UDPAddr), cfg, 0).Start(ctx); err != nil {
		t.Fatal(err)
	}
	sid, peer := soleSession(t, server) // the middle's segment, as the server sees it

	time.Sleep(2100 * time.Millisecond) // a segment refused a second handshake for two seconds
	for end := time.Now().Add(1200 * time.Millisecond); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		for _, d := range strays(sid) {
			if _, err := srv.WriteToUDP(d, peer); err != nil {
				t.Fatal(err)
			}
		}
	}
	time.Sleep(300 * time.Millisecond)
	if ups := strings.Count(logs.String(), "segment up"); ups != 1 {
		t.Fatalf("the segment came up %d times, want once:\n%s", ups, logs.String())
	}
}
