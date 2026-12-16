// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package netcfg

import (
	"errors"
	"net/netip"
	"os/exec"
	"sort"
	"testing"

	"golang.org/x/sys/windows"
)

// The routing table as the IP Helper API gives it must be the table netsh
// prints: the same prefixes on the same interfaces by the same gateways. It is
// this machine's own table, read twice, so a route that changed in between gets
// one more try.
func TestRouteTableFromTheAPIMatchesNetsh(t *testing.T) {
	var onlyAPI, onlyNetsh []routeSpec
	for attempt := 0; attempt < 3; attempt++ {
		both, err := winRouteSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		api := map[routeSpec]bool{} // netsh shows IPv4 here: compare that
		for r := range both {
			if p, err := netip.ParsePrefix(r.prefix); err == nil && p.Addr().Is4() {
				api[r] = true
			}
		}
		out, err := exec.Command("netsh", "interface", "ipv4", "show", "route").Output()
		if err != nil {
			t.Skipf("no netsh to compare with: %v", err)
		}
		netsh := parseWindowsRoutes(string(out))
		if len(netsh) < 5 {
			t.Fatalf("netsh gave %d routes: nothing to compare with", len(netsh))
		}
		onlyAPI, onlyNetsh = nil, nil
		for r := range api {
			if !netsh[r] {
				onlyAPI = append(onlyAPI, r)
			}
		}
		for r := range netsh {
			if !api[r] {
				onlyNetsh = append(onlyNetsh, r)
			}
		}
		if len(onlyAPI) == 0 && len(onlyNetsh) == 0 {
			t.Logf("%d routes, the same from both", len(api))
			return
		}
	}
	t.Fatalf("the two tables differ.\nonly from the API: %v\nonly from netsh: %v", onlyAPI, onlyNetsh)
}

// The default gateway chosen is on a hardware interface when there is one, and
// among several, the one with the lowest metric.
func TestDefaultGatewayIsOnHardware(t *testing.T) {
	gw, idx, err := winDefaultGateway(0)
	if err != nil {
		t.Skipf("this machine has no default route: %v", err)
	}
	rows, err := winForwardRows(windows.AF_INET)
	if err != nil {
		t.Fatal(err)
	}
	var defaults []string
	chosen := false
	for i := range rows {
		if r, ok := specOf(&rows[i]); ok && r.prefix == "0.0.0.0/0" && r.gateway != "" {
			defaults = append(defaults, r.iface+" via "+r.gateway)
			chosen = chosen || (r.gateway == gw && r.iface == itoa(idx))
		}
	}
	sort.Strings(defaults)
	t.Logf("default routes (interface via gateway): %v; chosen: %d via %s", defaults, idx, gw)
	if !chosen {
		t.Fatalf("the choice, %d via %s, is not one of the default routes", idx, gw)
	}
	row := windows.MibIfRow2{InterfaceIndex: uint32(idx)}
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row); err != nil {
		t.Fatal(err)
	}
	hw := row.InterfaceAndOperStatusFlags&1 != 0
	anyHW := false
	for i := range rows {
		if r, ok := specOf(&rows[i]); ok && r.prefix == "0.0.0.0/0" && r.gateway != "" {
			other := windows.MibIfRow2{InterfaceIndex: rows[i].InterfaceIndex}
			if windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &other) == nil && other.InterfaceAndOperStatusFlags&1 != 0 {
				anyHW = true
			}
		}
	}
	if anyHW && !hw {
		t.Fatalf("interface %d was chosen, a virtual one, though a hardware interface has a default route", idx)
	}
	// The tunnel's own interface is never the answer.
	if _, again, err := winDefaultGateway(uint32(idx)); err == nil && again == idx {
		t.Fatalf("interface %d was chosen though it was to be skipped", idx)
	}
}

// A route this process may not add is refused by the system, and the refusal is
// reported, with the route in it. (Run elevated this adds and removes a host
// route to a documentation address.)
func TestWriteRoutesReportsWhatFailed(t *testing.T) {
	gw, idx, err := winDefaultGateway(0)
	if err != nil {
		t.Skipf("no default route: %v", err)
	}
	r := []routeSpec{{"198.51.100.77/32", itoa(idx), gw}}
	err = winWriteRoutes(r, false)
	if err == nil {
		snap, _ := winRouteSnapshot()
		if !snap[r[0]] {
			t.Error("the add reported success and the route is not in the table")
		}
		if err := winWriteRoutes(r, true); err != nil {
			t.Fatalf("removing the test route: %v", err)
		}
		if snap, _ = winRouteSnapshot(); snap[r[0]] {
			t.Fatal("the test route is still there after its removal")
		}
		return
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("adding a route without the right to: %v, want access denied (anything else means the request itself was malformed)", err)
	}
	// Malformed requests are refused before any call is made.
	for _, bad := range []routeSpec{{"not-a-prefix", itoa(idx), gw}, {"198.51.100.77/32", "0", gw}, {"198.51.100.77/32", itoa(idx), "nope"}, {"2001:db8::/32", itoa(idx), gw}} {
		if err := winWriteRoutes([]routeSpec{bad}, false); err == nil || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Errorf("%+v: %v, want it refused as malformed", bad, err)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// An IPv6 host route is a row of its family: the /128, its interface, and
// a link-local gateway as IPv6 routers announce themselves; a gateway of the
// other family is refused.
func TestRowForIPv6(t *testing.T) {
	row, err := rowFor(routeSpec{"2001:db8::1/128", "7", "fe80::1"})
	if err != nil {
		t.Fatal(err)
	}
	dst, _ := addrOf(&row.DestinationPrefix.Prefix)
	gw, _ := addrOf(&row.NextHop)
	if row.DestinationPrefix.Prefix.Family != windows.AF_INET6 || dst.String() != "2001:db8::1" ||
		row.DestinationPrefix.PrefixLength != 128 || gw.String() != "fe80::1" || row.InterfaceIndex != 7 {
		t.Fatalf("row %v/%d via %v on %d", dst, row.DestinationPrefix.PrefixLength, gw, row.InterfaceIndex)
	}
	if spec, ok := specOf(&row); !ok || spec != (routeSpec{"2001:db8::1/128", "7", "fe80::1"}) {
		t.Fatalf("read back as %v, %v", spec, ok)
	}
	if _, err := rowFor(routeSpec{"2001:db8::1/128", "7", "192.168.1.1"}); err == nil {
		t.Fatal("an IPv4 gateway was taken for an IPv6 route")
	}
	if _, err := rowFor(routeSpec{"203.0.113.9/32", "7", "fe80::1"}); err == nil {
		t.Fatal("an IPv6 gateway was taken for an IPv4 route")
	}
}
