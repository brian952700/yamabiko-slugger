// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// Clients of one server reach each other only where the server says so. With
// ClientToClient a packet from one for another's inner address is handed to
// that client by the server itself, and never reaches the device: no system's
// forwarding is asked. Without it the packet goes nowhere, and a stream to a
// client's address is refused. A client that came through a chain of relays
// is a client like the others.
func TestClientsReachEachOtherOnlyWhereTheServerSaysSo(t *testing.T) {
	for _, reach := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		cfg := Config{
			PSK: crypto.DerivePSK("client to client test pre-shared key, long"),
			Win: sizing.Window{}, MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second,
		}
		chain := cfg
		chain.PSK = crypto.DerivePSK("the chain's key in the client to client test")
		dev := &fakeDevice{reads: make(chan []byte, 8), wrote: make(chan []byte, 8), done: make(chan struct{})}
		direct, last, mid := udpListen(t), udpListen(t), udpListen(t)
		srvCfg := cfg
		srvCfg.ClientToClient, srvCfg.Carried = reach, &Carried{Conn: last, PSK: chain.PSK}
		srv := newMultiTunServerHub(direct, newTunHub(dev), srvCfg)
		srv.hubExternal = false // as NewMultiTunServer: this server runs the hub
		go srv.Run(ctx)
		go NewMiddle(mid, last.LocalAddr().(*net.UDPAddr), chain, chain).Run(ctx)

		// Three clients, each known to the server by a packet from its address:
		// two that reach it directly and one through the relay.
		apps := map[string]*vpnPort{}
		for _, addr := range []string{"10.9.0.2", "10.9.0.3", "10.9.0.4"} {
			app := &vpnPort{out: make(chan []byte, 8), in: make(chan []byte, 8)}
			cli := NewPacketClient(app, []*net.UDPAddr{direct.LocalAddr().(*net.UDPAddr)}, cfg, 0)
			if addr == "10.9.0.4" {
				carried := cfg
				carried.MaxWire, _ = CarriedSizes(0)
				cli = NewCarriedClientVia(app, []*net.UDPAddr{mid.LocalAddr().(*net.UDPAddr)}, chain, carried, 0)
			}
			if err := cli.Start(ctx); err != nil {
				t.Fatalf("the client at %s: %v", addr, err)
			}
			app.out <- ipPacket(addr, "192.0.2.1")
			select {
			case <-dev.wrote:
			case <-time.After(5 * time.Second):
				t.Fatalf("the first packet of the client at %s did not reach the device", addr)
			}
			apps[addr] = app
		}
		for _, way := range [][2]string{{"10.9.0.2", "10.9.0.3"}, {"10.9.0.3", "10.9.0.2"}, {"10.9.0.2", "10.9.0.4"}, {"10.9.0.4", "10.9.0.3"}} {
			from, to := way[0], way[1]
			apps[from].out <- ipPacket(from, to)
			select {
			case pkt := <-apps[to].in:
				if src, dst, _ := innerIPs(pkt); !reach || src.String() != from || dst.String() != to {
					t.Fatalf("clients reach each other: %v; the client at %s was given a packet from %v for %v", reach, to, src, dst)
				}
			case pkt := <-dev.wrote:
				src, dst, _ := innerIPs(pkt)
				t.Fatalf("a packet from %v for %v, another client, was given to the device", src, dst)
			case <-time.After(700 * time.Millisecond):
				if reach {
					t.Fatalf("a packet from %s did not reach the client at %s", from, to)
				}
			}
		}
		dctx, stop := context.WithTimeout(ctx, 300*time.Millisecond)
		c, err := srv.dialTarget("tcp")(dctx, "10.9.0.3:80")
		stop()
		if c != nil {
			c.Close()
		}
		if refused := err != nil && strings.Contains(err.Error(), "a client's address"); refused == reach {
			t.Fatalf("clients reach each other: %v; a stream to a client's address: %v", reach, err)
		}
		cancel()
		close(dev.done)
		for _, c := range []*net.UDPConn{direct, last, mid} {
			c.Close()
		}
	}
}
