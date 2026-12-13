// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux || windows

package relay

import (
	"context"
	"net"
	"testing"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

// The socket a server reads its upstream service's replies from must get the wire
// sockets' buffer, not the OS default. Whenever the session falls behind for a
// moment -- a descheduled host, a busy core -- the replies pile up there, and at a
// small host's default (256 KiB) a stall of under a second drops them before the
// tunnel ever sees them.
func TestUpstreamSocketsGetTheWireBuffer(t *testing.T) {
	service := udpListen(t)
	defer service.Close()
	addr := service.LocalAddr().(*net.UDPAddr)
	plain, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	osDefault := recvBuffer(t, plain)

	cfg := Config{PSK: crypto.DerivePSK("upstream socket buffer test pre-shared key")}
	wire := udpListen(t)
	defer wire.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, tc := range []struct {
		name string
		open func(context.Context, uint32) (upConn, error)
	}{
		{"server", NewServer(wire, addr, cfg).newUpstream},
		{"stream server", NewStreamServer(ln, addr, cfg).newUpstream},
	} {
		up, err := tc.open(context.Background(), 1)
		if err != nil {
			t.Fatalf("%s: open upstream: %v", tc.name, err)
		}
		got := recvBuffer(t, up.(*udpUpstream).c)
		_ = up.Close()
		t.Logf("%s: upstream socket receive buffer %d bytes (OS default %d)", tc.name, got, osDefault)
		if got <= osDefault {
			t.Errorf("%s: upstream socket receive buffer %d bytes, no bigger than the OS default %d", tc.name, got, osDefault)
		}
	}
}
