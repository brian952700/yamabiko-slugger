// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build freebsd

package relay

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// A wire socket here ends with a receive buffer near the system's limit, not
// with the 42 KB a refused request would leave it.
func TestWireSocketBufferIsGrown(t *testing.T) {
	limit, err := unix.SysctlUint64("kern.ipc.maxsockbuf")
	if err != nil {
		t.Skipf("kern.ipc.maxsockbuf: %v", err)
	}
	c, err := ListenUDP("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	plain, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	size := func(c *net.UDPConn) (n int) {
		rc, err := c.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		_ = rc.Control(func(fd uintptr) { n, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF) })
		return n
	}
	got, was := size(c), size(plain)
	want := min(int(limit)/2, udpSocketBuffer)
	t.Logf("receive buffer %d (a plain socket: %d; kern.ipc.maxsockbuf %d)", got, was, limit)
	if got < want {
		t.Fatalf("a wire socket's receive buffer is %d, under %d", got, want)
	}
}
