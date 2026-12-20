// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build darwin

package netcfg

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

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

// The adapter's IPv6 address beside its IPv4 one and routes of both families
// through it, made on a real utun: a packet for the IPv6 route comes out of
// the device, from the adapter's address, and the routes go when undone.
func TestTheAdaptersIPv6OnMacOS(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dev, err := tun.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	name := dev.Name()
	if err := SetupTun(name, "10.125.0.2/24,fd7d:9::2/64", 1380); err != nil {
		t.Fatal(err)
	}
	if out, _ := run("ifconfig", name); !strings.Contains(out, "inet6 fd7d:9::2 ") {
		t.Fatalf("the adapter has no fd7d:9::2:\n%s", out)
	}
	undo, err := SetupRoutes([]string{"198.51.100.0/24", "2001:db8:95::/48"}, name, nil)
	if err != nil {
		t.Fatal(err)
	}
	undone := false
	defer func() {
		if !undone {
			undo()
		}
	}()
	routed := [][]string{{"10.125.0.77"}, {"-inet6", "fd7d:9::77"}, {"198.51.100.9"}, {"-inet6", "2001:db8:95::9"}}
	for _, to := range routed {
		if by := routeGoesBy(t, to...); by != name {
			t.Errorf("%v goes by %q, want %s", to, by, name)
		}
	}

	far := net.ParseIP("2001:db8:95::9")
	c, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: far, Port: 9})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	said := []byte("out by the adapter, over IPv6")
	if _, err := c.Write(said); err != nil {
		t.Fatal(err)
	}
	_ = dev.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2000)
	for {
		n, err := dev.Read(buf)
		if err != nil {
			t.Fatalf("the packet did not come out of the device: %v", err)
		}
		if n >= 48 && buf[0]>>4 == 6 && buf[6] == 17 && bytes.HasSuffix(buf[:n], said) {
			break // the system sends other things of its own on a new interface
		}
	}
	if src, dst := net.IP(buf[8:24]), net.IP(buf[24:40]); !src.Equal(net.ParseIP("fd7d:9::2")) || !dst.Equal(far) {
		t.Errorf("the packet read is from %v to %v", src, dst)
	}

	undo()
	undone = true
	for _, to := range routed[2:] {
		if by := routeGoesBy(t, to...); by == name {
			t.Errorf("%v still goes by %s after the routes were taken out", to, name)
		}
	}

	// A route by a link-local gateway is its interface's: so is the server
	// of a tunnel kept on an IPv6 default gateway, which is nearly always
	// link-local.
	byLL := routeSpec{prefix: "2001:db8:96::/48", iface: name, gateway: "fe80::2"}
	if err := ribWrite(byLL, false); err != nil {
		t.Fatal(err)
	}
	defer ribWrite(byLL, true)
	table, err := ribSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !table[byLL] {
		for r := range table {
			if r.prefix == byLL.prefix {
				t.Logf("the table has %+v", r)
			}
		}
		t.Errorf("a route by a link-local gateway on %s is not in the table as it was written", name)
	}
}
