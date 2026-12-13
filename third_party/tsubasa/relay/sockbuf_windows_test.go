// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package relay

import (
	"net"
	"testing"

	"golang.org/x/sys/windows"
)

// recvBuffer reports a UDP socket's SO_RCVBUF as Winsock holds it.
func recvBuffer(t *testing.T, c *net.UDPConn) int {
	t.Helper()
	rc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	var gerr error
	if err := rc.Control(func(fd uintptr) {
		n, gerr = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_RCVBUF)
	}); err != nil {
		t.Fatal(err)
	}
	if gerr != nil {
		t.Fatal(gerr)
	}
	return n
}
