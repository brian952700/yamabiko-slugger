// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
)

// Middle is a chained relay node: it terminates a downstream tsubasa session (as
// a Server) and, per session, originates an upstream tsubasa session to the next
// hop (a clientSegment), splicing application payloads between them. Each segment
// keeps its own sizing / FEC / CC, so nothing is shared end-to-end except the
// payload -- and because every segment is unreliable (pace + FEC, never
// retransmit) the nesting cannot meltdown the way nested reliable tunnels do.
//
//	client ──tsubasa──▶ Middle(node1) ──tsubasa──▶ Middle(node2) ──tsubasa──▶ Server(node3) ──udp──▶ upstream
//
// For link-aware reporting, each Middle emits its own upstream-segment STATUS
// downstream every StatusEvery, and forwards any further-upstream STATUS one hop
// closer to the client, which assembles the per-hop picture.
type Middle struct {
	srv         *Server
	next        *net.UDPAddr
	upCfg       Config
	statusEvery time.Duration
}

// NewMiddle builds a middle node. conn is the already-listening downstream socket
// (faces the client side); next is the next hop's tsubasa-server address. downCfg
// shapes/keys the downstream session; upCfg shapes/keys the upstream segment (the
// two segments may use different windows, FEC and PSKs). Both segments always
// measure, since link-aware reporting needs per-hop RTT/loss/bandwidth.
func NewMiddle(conn packetWire, next *net.UDPAddr, downCfg, upCfg Config) *Middle {
	m := &Middle{next: next, upCfg: upCfg, statusEvery: 2 * time.Second}
	m.upCfg.Measure = true // measure the upstream segment for STATUS
	downCfg.Measure = true // ACK downstream so the client can measure its hop
	m.srv = NewServer(conn, nil, downCfg)
	m.srv.newUpstream = func(ctx context.Context, sid uint32) (upConn, error) {
		sendDown := func(hs link.HopStatus) {
			s := hs // capture by value; sendControl seals it per current peer
			m.srv.sendControl(sid, func(l *link.Link) []byte { return l.EncodeStatus(s) })
		}
		return newClientSegment(ctx, m.next, m.upCfg, sendDown, m.statusEvery), nil
	}
	return m
}

// SetStatusInterval overrides how often a node emits its own segment status
// (default 2s). Call before Run.
func (m *Middle) SetStatusInterval(d time.Duration) {
	if d > 0 {
		m.statusEvery = d
	}
}

// Run serves until ctx is cancelled.
func (m *Middle) Run(ctx context.Context) error { return m.srv.Run(ctx) }
