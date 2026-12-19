// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build darwin

package netcfg

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/AFK-in-RL/tsubasa/tun"
)

// Every address but 203.0.113.0/24, as networks kept off the tunnel: the
// test must not take the traffic of the machine it runs on.
var allButTestNet = []string{"0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/5", "200.0.0.0/7", "202.0.0.0/8",
	"203.0.0.0/18", "203.0.64.0/19", "203.0.96.0/20", "203.0.112.0/24", "203.0.114.0/23", "203.0.116.0/22",
	"203.0.120.0/21", "203.0.128.0/17", "203.1.0.0/16", "203.2.0.0/15", "203.4.0.0/14", "203.8.0.0/13",
	"203.16.0.0/12", "203.32.0.0/11", "203.64.0.0/10", "203.128.0.0/9", "204.0.0.0/6", "208.0.0.0/4"}

func routeGoesBy(t *testing.T, args ...string) string {
	t.Helper()
	out, _ := exec.Command("route", append([]string{"-n", "get"}, args...)...).CombinedOutput()
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "interface:" {
			return f[1]
		}
	}
	return ""
}

// The adapter's address, a split tunnel's routes, the IPv6 sink and the
// resolvers, made on a real utun and taken out again.
func TestTheAdapterOnMacOS(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dev, err := tun.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	name := dev.Name()
	if err := SetupTun(name, "10.124.0.2/24", 1380); err != nil {
		t.Fatal(err)
	}
	if by := routeGoesBy(t, "10.124.0.77"); by != name {
		t.Fatalf("the adapter's subnet goes by %q, want %s", by, name)
	}
	gw, wan, err := DefaultRoute()
	if err != nil {
		t.Fatalf("no default route to keep the direct networks on: %v", err)
	}
	t.Logf("adapter %s; default route by %s on %s", name, gw, wan)

	undo, err := SetupSplitRoutes(allButTestNet, name, []*net.UDPAddr{{IP: net.IPv4(192, 0, 2, 77), Port: 1}, {IP: net.IPv4(127, 0, 0, 1), Port: 1}})
	if err != nil {
		t.Fatal(err)
	}
	undone := false
	defer func() {
		if !undone {
			undo()
		}
	}()
	if by := routeGoesBy(t, "203.0.113.5"); by != name {
		t.Errorf("an address of the tunnel's goes by %q, want %s", by, name)
	}
	for _, off := range []string{"1.1.1.1", "198.51.100.9", "192.0.2.77"} {
		if by := routeGoesBy(t, off); by != wan {
			t.Errorf("%s, kept off the tunnel, goes by %q, want %s", off, by, wan)
		}
	}
	sink, err := SinkIPv6(name)
	if err != nil {
		t.Errorf("the IPv6 sink: %v", err)
	} else {
		if by := routeGoesBy(t, "-inet6", "2001:db8::1"); by != name {
			t.Errorf("IPv6 goes by %q, want %s", by, name)
		}
		sink()
	}
	undo()
	undone = true
	if by := routeGoesBy(t, "203.0.113.5"); by == name {
		t.Errorf("an address of the tunnel's still goes by %s after the routes were taken out", name)
	}
	left, err := ribSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	for r := range left {
		if r.gateway == gw && (r.prefix == "192.0.2.77/32" || r.prefix == "203.0.112.0/24") {
			t.Errorf("route %v was left behind", r)
		}
	}

	// The resolvers: every service gets ours, a second run finds what the
	// first found (as when the first was killed), and all have their own back.
	list, err := run("networksetup", "-listallnetworkservices")
	if err != nil {
		t.Fatal(err)
	}
	services := macServices(list)
	read := func() map[string][]string {
		m := map[string][]string{}
		for _, s := range services {
			out, _ := run("networksetup", "-getdnsservers", s)
			m[s] = macDNSServers(out)
		}
		return m
	}
	before := read()
	t.Logf("network services and their resolvers: %v", before)
	if _, err := SetupDNS(name, []netip.Addr{netip.MustParseAddr("203.0.113.53")}); err != nil {
		t.Fatal(err)
	}
	for s, got := range read() {
		if !reflect.DeepEqual(got, []string{"203.0.113.53"}) {
			t.Errorf("%s has resolvers %v while the tunnel is up", s, got)
		}
	}
	back, err := SetupDNS(name, []netip.Addr{netip.MustParseAddr("203.0.113.54")})
	if err != nil {
		t.Fatal(err)
	}
	back()
	if after := read(); !reflect.DeepEqual(after, before) {
		t.Errorf("the resolvers after are %v, before they were %v", after, before)
	}
	if _, err := os.Stat(dnsJournal); err == nil {
		t.Errorf("%s is still there", dnsJournal)
	}
}
