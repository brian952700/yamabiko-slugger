// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package faketcp

import (
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// readLoops counts the WinDivert read loops still running.
func readLoops() int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return strings.Count(string(buf[:n]), "faketcp.(*rawSock).readLoop")
}

// needDivert skips unless this test can open WinDivert: elevated, with
// WinDivert.dll and its driver beside the test binary.
func needDivert(t *testing.T) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("WinDivert needs an administrator")
	}
	if _, err := os.Stat(divertPath); err != nil {
		t.Skip("WinDivert.dll is not beside the test binary")
	}
}

// A wire whose handshake never completes is closed by Dial, and the read loop,
// blocked in a receive, goes with it: the handle is not left open for good.
func TestAWireThatNeverOpensLeavesNoReadLoop(t *testing.T) {
	needDivert(t)
	before := readLoops()
	// Nothing listens on the discard port of this computer, and nothing of
	// the flow leaves it.
	_, err := Dial(netip.MustParseAddr("127.0.0.1"), 0x8000|uint16(time.Now().UnixNano()&0x7fff), netip.MustParseAddrPort("127.0.0.1:9"), 1, time.Second)
	if err == nil {
		t.Fatal("a handshake with nothing completed")
	}
	if !strings.Contains(err.Error(), "handshake timed out") {
		t.Fatalf("Dial failed before the handshake: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for readLoops() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := readLoops(); n > before {
		t.Fatalf("%d read loops still running after the wire was closed", n-before)
	}
}
