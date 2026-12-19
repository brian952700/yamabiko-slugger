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

// A listener on a range of ports answers a flow from the port it came to,
// whichever of the range that is, and takes nothing for a port outside it.
// It changes the firewall of the network namespace it runs in: run it only in
// one of its own (TSUBASA_TEST_NETNS=1).
func TestAListenerOnARangeAnswersFromThePortAFlowCameTo(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("TSUBASA_TEST_NETNS") != "1" {
		t.Skip("raw sockets and the firewall of a network namespace of its own")
	}
	l, err := ListenPorts(40310, 40312, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	lo := netip.MustParseAddr("127.0.0.1")
	for i, port := range []uint16{40310, 40312} {
		c, err := Dial(lo, 40320+uint16(i), netip.AddrPortFrom(lo, port), 1, 2*time.Second)
		if err != nil {
			t.Fatalf("a flow to port %d of the range: %v", port, err)
		}
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		_ = l.SetReadDeadline(time.Now().Add(time.Second))
		n, from, err := l.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "hello" || from.Port() != 40320+uint16(i) {
			t.Fatalf("the listener read %q from %v: %v", buf[:n], from, err)
		}
		if _, err := l.WriteTo([]byte("back"), from); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if n, err := c.Read(buf); err != nil || string(buf[:n]) != "back" {
			t.Fatalf("the answer on port %d: %q %v", port, buf[:n], err)
		}
		c.Close()
	}
	if c, err := Dial(lo, 40330, netip.AddrPortFrom(lo, 40313), 1, 500*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("a flow to a port outside the range came up")
	}
}

// A listener told whose SYNs to answer answers those, and hands the flow of a
// SYN it refuses, from that SYN on, to the stranger's handler.
func TestAListenerAnswersTheSYNsItIsToldTo(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("TSUBASA_TEST_NETNS") != "1" {
		t.Skip("raw sockets and the firewall of a network namespace of its own")
	}
	w, err := ListenPorts(40340, 40340, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	l := w.(*Listener)
	strange := make(chan segment, 16)
	l.Admit(func(isn uint32, _ netip.AddrPort) bool { return isn == 4242 }, func(raw []byte) {
		if s, err := parsePacket(raw); err == nil {
			strange <- s
		}
	})
	lo := netip.MustParseAddr("127.0.0.1")
	c, err := Dial(lo, 40341, netip.AddrPortFrom(lo, 40340), 4242, 2*time.Second)
	if err != nil {
		t.Fatalf("a SYN the listener is told to answer: %v", err)
	}
	c.Close()
	// One SYN, no more: Dial sends it again only after 300 ms.
	if _, err := Dial(lo, 40342, netip.AddrPortFrom(lo, 40340), 1, 200*time.Millisecond); err == nil {
		t.Fatal("a SYN the listener is told not to answer was answered")
	}
	select {
	case s := <-strange:
		if s.flags&flagSYN == 0 || s.srcPort != 40342 || s.seq != 1 {
			t.Fatalf("the stranger's handler first got %+v, not its SYN", s)
		}
	case <-time.After(time.Second):
		t.Fatal("the stranger's SYN did not reach its handler")
	}
}
