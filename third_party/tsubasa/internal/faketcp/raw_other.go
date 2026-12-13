// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package faketcp

import (
	"net/netip"
	"time"
)

// Dial is unsupported off Linux (fake-TCP needs raw sockets + RST suppression).
func Dial(localIP netip.Addr, localPort uint16, server netip.AddrPort, isn uint32, timeout time.Duration) (WireConn, error) {
	return nil, ErrUnsupported
}

// Listen is unsupported off Linux.
func Listen(port uint16, baseISN uint32) (WirePacketConn, error) {
	return nil, ErrUnsupported
}
