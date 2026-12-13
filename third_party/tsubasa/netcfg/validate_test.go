// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"net"
	"testing"
)

func TestNormalizeIPv4CIDRs(t *testing.T) {
	got, err := normalizeIPv4CIDRs([]string{" 192.0.2.7/24 ", "", "198.51.100.0/25", "192.0.2.1/24"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.0/24", "198.51.100.0/25"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestNormalizeIPv4CIDRsRejectsUnsafeInput(t *testing.T) {
	for _, in := range [][]string{
		{"not-a-cidr"},
		{"2001:db8::/32"},
		{"192.0.2.0/24\nroute del 0.0.0.0/0"},
	} {
		if _, err := normalizeIPv4CIDRs(in); err == nil {
			t.Fatalf("expected error for %q", in[0])
		}
	}
}

func TestValidateMTU(t *testing.T) {
	for _, mtu := range []int{1, 1380, maxMTU} {
		if err := validateMTU(mtu); err != nil {
			t.Fatalf("validateMTU(%d): %v", mtu, err)
		}
	}
	for _, mtu := range []int{0, -1, maxMTU + 1} {
		if err := validateMTU(mtu); err == nil {
			t.Fatalf("validateMTU(%d) should fail", mtu)
		}
	}
}

func TestValidateInterfaceName(t *testing.T) {
	for _, name := range []string{"tsub0", "yamabiko 1"} {
		if err := validateInterfaceName(name); err != nil {
			t.Fatalf("validateInterfaceName(%q): %v", name, err)
		}
	}
	for _, name := range []string{"", "   ", "tsub0\nroute del 0.0.0.0/0", "tsub0\x00x"} {
		if err := validateInterfaceName(name); err == nil {
			t.Fatalf("validateInterfaceName(%q) should fail", name)
		}
	}
}

func TestServerIPv4Prefixes(t *testing.T) {
	got, err := serverIPv4Prefixes([]*net.UDPAddr{
		{IP: net.ParseIP("203.0.113.9"), Port: 15300},
		{IP: net.ParseIP("203.0.113.9"), Port: 15301},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "203.0.113.9/32" {
		t.Fatalf("server prefixes = %v", got)
	}
	if _, err := serverIPv4Prefixes([]*net.UDPAddr{{IP: net.ParseIP("2001:db8::1"), Port: 15300}}); err == nil {
		t.Fatal("expected non-IPv4 server to error")
	}
}

func TestParseLinuxDefaultRouteKeepsFieldsOnOneLine(t *testing.T) {
	out := "default via 192.0.2.1 dev eth0 metric 100\n" +
		"default via 198.51.100.1 dev eth1 metric 200\n"
	gw, iface, err := parseLinuxDefaultRoute(out)
	if err != nil || gw != "192.0.2.1" || iface != "eth0" {
		t.Fatalf("route = (%q, %q, %v)", gw, iface, err)
	}
	if _, _, err := parseLinuxDefaultRoute("unreachable default\n"); err == nil {
		t.Fatal("expected no-default-route error")
	}
}

func TestParseWindowsDefaultRouteChoosesLowestMetric(t *testing.T) {
	out := `
Publish  Type      Met  Prefix         Idx  Gateway/Interface Name
No       Manual    50   0.0.0.0/0     18   192.168.1.1
No       Manual    10   0.0.0.0/0     7    10.0.0.1
No       Manual    bad  0.0.0.0/0     3    172.16.0.1
`
	gw, idx, err := parseWindowsDefaultRoute(out)
	if err != nil || gw != "10.0.0.1" || idx != 7 {
		t.Fatalf("route = %s idx=%d err=%v, want 10.0.0.1 idx=7", gw, idx, err)
	}
}
