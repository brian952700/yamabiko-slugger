// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package netcfg

import (
	"net"
	"testing"

	"golang.org/x/sys/windows"
)

// On this machine, as it is: the way out for a public address is a connected
// interface with an address of its own, and for a malformed address none.
func TestInterfaceOutsideReadsTheTable(t *testing.T) {
	idx := InterfaceOutside("no-such-adapter", "203.0.113.9:443")
	if idx == 0 {
		t.Skip("this machine has no route to a public address")
	}
	ifc, err := net.InterfaceByIndex(idx)
	if err != nil {
		t.Fatalf("interface %d: %v", idx, err)
	}
	if ifc.Flags&net.FlagUp == 0 {
		t.Errorf("the way out, %s, is not up", ifc.Name)
	}
	if addrs, _ := ifc.Addrs(); len(addrs) == 0 {
		t.Errorf("the way out, %s, has no address", ifc.Name)
	}
	// Skipping that interface gives another, or none: never the same.
	if again := InterfaceOutside(ifc.Name, "203.0.113.9:443"); again == idx {
		t.Errorf("with %s left out the way out is still interface %d", ifc.Name, idx)
	}
	for _, bad := range []string{"", "example.com:443", "not an address"} {
		if got := InterfaceOutside("no-such-adapter", bad); got != 0 {
			t.Errorf("%q: interface %d", bad, got)
		}
	}
	t.Logf("203.0.113.9 leaves by %s (#%d); without it, by #%d", ifc.Name, idx, InterfaceOutside(ifc.Name, "203.0.113.9:443"))
}

// Interface metrics are read as the system has them: small numbers, one for
// every interface a default route is on, and the gateway chosen is on an
// interface that is connected. (Read at the wrong stride they came out as
// 16843009 for one interface and 0 for a disconnected one, which then won.)
func TestInterfaceMetricsAndTheGatewayChosen(t *testing.T) {
	metrics := winInterfaceMetrics(windows.AF_INET)
	if len(metrics) == 0 {
		t.Skip("no IPv4 interfaces")
	}
	for idx, m := range metrics {
		// Automatic metrics run from 5 to 75; one set by hand may be up to
		// 9999 or so. Nothing is in the millions.
		if m > 100000 {
			t.Errorf("interface %d has metric %d", idx, m)
		}
	}
	_, up := winInterfaceStates()
	rows, err := winForwardRows(windows.AF_INET)
	if err != nil {
		t.Fatal(err)
	}
	connected := false
	for i := range rows {
		r := &rows[i]
		if r.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		if _, ok := metrics[r.InterfaceIndex]; !ok {
			t.Errorf("the default route on interface %d has no interface metric", r.InterfaceIndex)
		}
		connected = connected || up[r.InterfaceIndex]
	}
	gw, idx, err := winDefaultGateway(0)
	if err != nil {
		t.Skipf("no default route: %v", err)
	}
	if connected && !up[uint32(idx)] {
		t.Errorf("the gateway chosen, %s on interface %d, is on an interface that is not connected, though a connected one has a default route", gw, idx)
	}
	t.Logf("gateway %s on interface %d (metric %d, connected %v)", gw, idx, metrics[uint32(idx)], up[uint32(idx)])
}
