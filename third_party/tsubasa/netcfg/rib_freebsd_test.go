// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build freebsd

package netcfg

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A route out of an interface, and a host route by way of a gateway, made
// through the routing socket, are read back from the table as made, and are
// gone once deleted.
func TestRIBWritesAndReads(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	out, err := exec.Command("ifconfig", "tun", "create").Output()
	if err != nil {
		t.Skipf("no tun interface to route to: %v", err)
	}
	tun := strings.TrimSpace(string(out))
	defer exec.Command("ifconfig", tun, "destroy").Run()
	// Made by ifconfig the device is point-to-point, which takes a peer's
	// address in place of a prefix length.
	if out, err := exec.Command("ifconfig", tun, "inet", "10.123.0.1", "10.123.0.2", "up").CombinedOutput(); err != nil {
		t.Fatalf("%v (%s)", err, strings.TrimSpace(string(out)))
	}
	net := routeSpec{prefix: "198.18.42.0/24", iface: tun}
	host := routeSpec{prefix: "198.18.43.7/32", iface: tun, gateway: "10.123.0.2"}
	for _, r := range []routeSpec{net, host} {
		if err := ribWrite(r, false); err != nil {
			t.Fatalf("add %v: %v", r, err)
		}
	}
	have, err := ribRoutes(unix.AF_INET)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []routeSpec{net, host} {
		if !have[r] {
			var near []string
			for h := range have {
				if strings.HasPrefix(h.prefix, "198.18.") {
					near = append(near, h.prefix+" "+h.iface+" "+h.gateway)
				}
			}
			t.Errorf("%v not read back; the table has %v", r, near)
		}
	}
	if err := writeRIBRoutes([]routeSpec{net, host}, true); err != nil {
		t.Fatal(err)
	}
	have, _ = ribRoutes(unix.AF_INET)
	if have[net] || have[host] {
		t.Fatal("routes left after delete")
	}
	if gw, iface, err := ribDefault(unix.AF_INET); err != nil || gw == "" || iface == "" {
		t.Errorf("default route: %q %q %v", gw, iface, err)
	}
}

// Routes for single addresses, into the tunnel and out by the default
// gateway, are made through the routing socket as NewHostRoutes's callers
// have them made, made once however often they are asked for, and gone at
// Close.
func TestHostRoutesOnTheRoutingSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	gw, wan, err := DefaultRoute()
	if err != nil {
		t.Skipf("no default route to send addresses out by: %v", err)
	}
	out, err := exec.Command("ifconfig", "tun", "create").Output()
	if err != nil {
		t.Skipf("no tun interface to route to: %v", err)
	}
	tun := strings.TrimSpace(string(out))
	defer exec.Command("ifconfig", tun, "destroy").Run()
	if out, err := exec.Command("ifconfig", tun, "inet", "10.123.1.1", "10.123.1.2", "up").CombinedOutput(); err != nil {
		t.Fatalf("%v (%s)", err, strings.TrimSpace(string(out)))
	}
	h, err := NewHostRoutes(tun)
	if err != nil {
		t.Fatal(err)
	}
	in, direct := netip.MustParseAddr("198.18.44.5"), netip.MustParseAddr("198.18.44.6")
	for i := 0; i < 2; i++ { // the second time, the routes are there already
		if err := h.Set(in, true); err != nil {
			t.Fatalf("into the tunnel: %v", err)
		}
		if err := h.Set(direct, false); err != nil {
			t.Fatalf("out by the gateway: %v", err)
		}
	}
	want := []routeSpec{
		{prefix: "198.18.44.5/32", iface: tun},
		{prefix: "198.18.44.6/32", iface: wan, gateway: gw},
	}
	have, err := ribRoutes(unix.AF_INET)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range want {
		if !have[r] {
			var near []string
			for x := range have {
				if strings.HasPrefix(x.prefix, "198.18.44.") {
					near = append(near, x.prefix+" "+x.iface+" "+x.gateway)
				}
			}
			t.Errorf("%v is not in the table, which has %v", r, near)
		}
	}
	if h.Len() != 2 {
		t.Errorf("holds %d routes, not 2", h.Len())
	}
	h.Close()
	have, _ = ribRoutes(unix.AF_INET)
	for _, r := range want {
		if have[r] {
			t.Errorf("%v is left after Close", r)
		}
	}
}
