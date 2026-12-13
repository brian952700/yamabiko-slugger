// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package relay

import "net"

// udpSocketBufferFallbacks are the SO_RCVBUF/SO_SNDBUF sizes tried in descending
// order on non-Linux systems (especially Darwin/iOS, where requesting a single
// 8 MiB value above kern.ipc.maxsockbuf fails with ENOBUFS and leaves SO_SNDBUF
// at Darwin's tiny 9,216-byte default!).
var udpSocketBufferFallbacks = []int{
	1 << 20, // 1 MiB per path (4 MiB across 4 paths: 2x+ 100Mbps BDP without starving iOS memory)
	512 << 10,
	256 << 10,
}

// setUDPBuffers enlarges a wire socket's send/receive buffers to the largest
// size the OS kernel accepts.
func setUDPBuffers(c *net.UDPConn) {
	for _, sz := range udpSocketBufferFallbacks {
		if c.SetReadBuffer(sz) == nil {
			break
		}
	}
	for _, sz := range udpSocketBufferFallbacks {
		if c.SetWriteBuffer(sz) == nil {
			break
		}
	}
}

// ListenUDP opens a UDP socket on addr. SO_REUSEPORT multi-worker receive is
// Linux-only, so reusePort is ignored here (the relay runs single-worker).
func ListenUDP(addr string, _ bool) (*net.UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	setUDPBuffers(c)
	return c, nil
}

// reusePortConns returns just the base socket; SO_REUSEPORT is Linux-only.
func reusePortConns(base packetWire, _ int) []packetWire {
	return []packetWire{base}
}
