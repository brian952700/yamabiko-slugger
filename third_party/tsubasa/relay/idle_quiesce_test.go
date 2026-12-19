// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// TestServerIdleQuiescence verifies that once a multipath+FEC+HARQ session goes
// idle (no application data for > serverQuietIdle), the server stops sending
// unsolicited FECCFG and PathProbes packets so mobile clients can enter
// cellular RRC_IDLE — while still replying with a single ACK to a client
// keepalive and resuming full data flow immediately when data returns.
func TestServerIdleQuiescence(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk := crypto.DerivePSK("idle-quiesce-test-psk")
	cfg := Config{
		PSK:     psk,
		MaxWire: 1360,
		Policy:  sizing.Auto,
		FEC: FECConfig{
			Enabled:       true,
			MaxGen:        16,
			MinRedundancy: 1,
			AdaptInterval: 200 * time.Millisecond, // fast adapt so unsolicited FECCFG would show up immediately
			HARQ:          true,
		},
	}

	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)

	// Open 2 client UDP sockets to trigger multipath on the server.
	c0, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c0.Close()
	c1, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()

	// 1-RTT handshake (noPQ, same as mobile Swift/Android/Windows clients).
	cliCfg := cfg
	cliCfg.noPQ = true
	init, err := cliCfg.newInitiator()
	if err != nil {
		t.Fatal(err)
	}
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c0.Write(hello); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, maxDatagram)
	_ = c0.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c0.Read(buf)
	if err != nil {
		t.Fatalf("handshake read: %v", err)
	}
	sess, err := init.Finish(buf[:n])
	if err != nil {
		t.Fatalf("handshake finish: %v", err)
	}
	cl, err := link.New(sess, sizing.Window{}, 1360, sizing.Auto)
	if err != nil {
		t.Fatal(err)
	}
	cl.EnableFEC(16, 1)
	cl.EnableHARQ(link.HARQConfig{})
	cl.OpenPaths(2)

	// Send one packet on path 0 and one keepalive on path 1 so the server opens both paths.
	wires, err := cl.Encode([]byte("hello-before-idle"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wires {
		_, _ = c0.Write(w)
	}
	for _, w := range cl.Flush() {
		_, _ = c0.Write(w)
	}
	// Trigger path 1 discovery via PathProbes
	for _, w := range cl.PathProbes() {
		if (w[4] & 0x7f) == 1 {
			_, _ = c1.Write(w)
		} else {
			_, _ = c0.Write(w)
		}
	}

	// Drain initial traffic/ACKs/FECCFG for serverQuietIdle + 1s.
	drainUntil := time.Now().Add(serverQuietIdle + 1200*time.Millisecond)
	for time.Now().Before(drainUntil) {
		_ = c0.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, _ = c0.Read(buf)
		_ = c1.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, _ = c1.Read(buf)
	}

	// Now observe 2.5 seconds of complete silence (adaptInterval is 200ms, so without
	// idle quiescence we would see >= 12 FECCFG + PathProbes packets!).
	unsolicited := 0
	quietEnd := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(quietEnd) {
		_ = c0.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := c0.Read(buf); err == nil {
			unsolicited++
		}
		_ = c1.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := c1.Read(buf); err == nil {
			unsolicited++
		}
	}
	if unsolicited != 0 {
		t.Fatalf("server emitted %d unsolicited packet(s) during idle quiescence window, want 0", unsolicited)
	}

	// Client sends 1 keepalive -> server replies with 1 keepalive echo + 1 ACK and stays silent again.
	if _, err := c0.Write(cl.Keepalive()); err != nil {
		t.Fatal(err)
	}
	acks := 0
	kaEnd := time.Now().Add(1 * time.Second)
	for time.Now().Before(kaEnd) {
		_ = c0.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if n, err := c0.Read(buf); err == nil {
			_, _ = cl.Decode(buf[:n])
			acks++
		}
	}
	if acks < 1 || acks > 2 {
		t.Fatalf("after 1 client keepalive, got %d server packet(s), want 1..2 (keepalive echo + ACK)", acks)
	}

	// Client sends real data -> echo must return immediately!
	wires, err = cl.Encode([]byte("wake-up-echo"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wires {
		_, _ = c0.Write(w)
	}
	for _, w := range cl.Flush() {
		_, _ = c0.Write(w)
	}
	gotEcho := false
	wakeEnd := time.Now().Add(2 * time.Second)
	for time.Now().Before(wakeEnd) && !gotEcho {
		_ = c0.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if n, err := c0.Read(buf); err == nil {
			evs, err := cl.Decode(buf[:n])
			if err == nil {
				for _, ev := range evs {
					if ev.Type == link.EventData && string(ev.Data) == "wake-up-echo" {
						gotEcho = true
					}
				}
			}
		}
	}
	if !gotEcho {
		t.Fatal("did not receive echoed application datagram after waking from idle quiescence")
	}
}
