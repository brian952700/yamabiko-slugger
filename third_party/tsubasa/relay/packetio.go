// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"time"
)

// PacketIO is the application side of a VPN-mode Client: a source/sink of raw IP
// packets. A TUN device is the usual one; the SOCKS/HTTP inbound supplies a
// netstack-backed one (no TUN). ReadPacket should block briefly and, when nothing
// arrives, return ErrNoPacket, so the relay loop re-checks its context and reads
// again. Any other error is a failure of the application side: the stream
// transport ends its session on one and dials a fresh one.
type PacketIO interface {
	ReadPacket() ([]byte, error)
	WritePacket(pkt []byte) error
	Close() error
}

// ErrNoPacket is what a PacketIO's ReadPacket returns when nothing arrived within
// its wait.
var ErrNoPacket = errUpTimeout

// NewPacketClient is a VPN-mode UDP client over a custom packet source/sink
// (instead of a TUN device) — used by the SOCKS inbound, whose netstack
// originates the IP packets carried over the tunnel.
func NewPacketClient(app PacketIO, servers []*net.UDPAddr, cfg Config, keepalive time.Duration) *Client {
	if _, ok := app.(barePort); ok {
		cfg.bare = true // it carries for others: what they send bare goes on bare (carry.go)
	}
	return &Client{app: app, servers: cloneServers(servers), cfg: cfg, keepalive: keepalive, obf: cfg.newObf()}
}

// NewStreamPacketClient is the stream-transport (TCP/TLS) variant of
// NewPacketClient.
func NewStreamPacketClient(app PacketIO, dial func(context.Context) (net.Conn, error), cfg Config) *StreamClient {
	return &StreamClient{app: app, dial: dial, cfg: cfg}
}
