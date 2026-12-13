// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package faketcp

import (
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// readLoops counts the raw-socket read loops still running.
func readLoops() int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return strings.Count(string(buf[:n]), "faketcp.(*rawSock).readLoop")
}

// rawTCPSockets counts the TCP raw sockets alive in this network namespace -- in
// the kernel, not the fd table: a socket a blocked recvfrom still holds outlives
// its fd.
func rawTCPSockets(t *testing.T) int {
	t.Helper()
	b, err := os.ReadFile("/proc/net/raw")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) > 1 && strings.HasSuffix(f[1], ":0006") { // local address is IP:protocol
			n++
		}
	}
	return n
}

// A closed wire must take its read loop and its raw socket with it. A recvfrom
// blocked on an fd is not woken when another thread closes the fd, so a wire that
// only closed it left the loop blocked for good, and the socket alive under it.
func TestClosingTheWireEndsItsReadLoop(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("raw sockets need root")
	}
	old := iptablesExec
	defer func() { iptablesExec = old }()
	iptablesExec = func(...string) ([]byte, error) { return nil, nil } // leave the host firewall alone

	loops, socks := readLoops(), rawTCPSockets(t)
	lo := netip.MustParseAddr("127.0.0.1")
	// Nothing answers: the dial times out and closes its wire itself.
	if _, err := Dial(lo, 40301, netip.AddrPortFrom(lo, 40302), 1, 300*time.Millisecond); err == nil {
		t.Fatal("a dial nothing answers came up")
	}
	l, err := Listen(40303, 7)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for readLoops() > loops || rawTCPSockets(t) > socks {
		if time.Now().After(deadline) {
			t.Fatalf("after closing both wires: %d read loops still running (was %d), %d raw TCP sockets alive (was %d)",
				readLoops(), loops, rawTCPSockets(t), socks)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
