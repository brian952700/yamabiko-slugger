// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// TestServerSilentToProbes is the active-probe-resistance guard: an
// unauthenticated prober (garbage, a malformed init, or a replayed valid init)
// must get ZERO bytes back, so the port cannot be fingerprinted by poking it.
// The crypto package proves Accept rejects these; this proves the server's
// packet path actually stays dark end-to-end.
func TestServerSilentToProbes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		PSK:     crypto.DerivePSK("probe-resistance test pre-shared key, long enough"),
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
	}
	upstream := startEcho(ctx, t)
	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	go NewServer(srvConn, upstream, cfg).Run(ctx)

	probe, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()

	mustBeSilent := func(name string, send []byte) {
		t.Helper()
		if _, err := probe.Write(send); err != nil {
			t.Fatalf("%s: write: %v", name, err)
		}
		_ = probe.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		buf := make([]byte, maxDatagram)
		if n, rerr := probe.Read(buf); rerr == nil {
			t.Errorf("%s: server replied with %d bytes — should stay silent", name, n)
		}
	}

	// 1) Random-ish garbage of assorted lengths.
	for _, n := range []int{1, 4, 16, 72, 200, 1400} {
		g := make([]byte, n)
		for i := range g {
			g[i] = byte(i*31 + n + 7)
		}
		mustBeSilent(fmt.Sprintf("garbage-%d", n), g)
	}

	// 2) A packet shaped like an init (4 zero bytes => IsInit) but garbage body.
	bad := make([]byte, 72)
	for i := 4; i < len(bad); i++ {
		bad[i] = byte(i * 13)
	}
	mustBeSilent("malformed-init", bad)

	// 3) A *valid* init is answered once; replaying the identical bytes is silent.
	init, err := crypto.NewInitiator(cfg.PSK)
	if err != nil {
		t.Fatal(err)
	}
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := probe.Write(hello); err != nil {
		t.Fatal(err)
	}
	_ = probe.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := probe.Read(make([]byte, maxDatagram)); err != nil {
		t.Fatalf("a valid init should be answered once: %v", err)
	}
	mustBeSilent("replayed-init", hello)
}
