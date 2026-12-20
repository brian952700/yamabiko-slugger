// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// A TUN is given one address of a family, of either or of both; its networks
// are what a gateway is told.
func TestTunAddrsOfBothFamilies(t *testing.T) {
	v4, v6, err := tunAddrs(" 10.9.0.2/24 , fd09::2/64 ")
	if err != nil || v4 != netip.MustParsePrefix("10.9.0.2/24") || v6 != netip.MustParsePrefix("fd09::2/64") {
		t.Fatalf("got %v, %v (%v)", v4, v6, err)
	}
	if nets, err := TunSubnets("fd09::2/64,10.9.0.2/24"); err != nil || nets != "10.9.0.0/24,fd09::/64" {
		t.Fatalf("the networks: %q (%v)", nets, err)
	}
	if nets, err := TunSubnets("10.9.0.2/24"); err != nil || nets != "10.9.0.0/24" {
		t.Fatalf("the network of one address: %q (%v)", nets, err)
	}
	for _, bad := range []string{"", ",", "10.9.0.2/24,10.9.1.2/24", "fd09::2/64,fd0a::2/64", "10.9.0.2", "10.9.0.2/24,nonsense"} {
		if _, _, err := tunAddrs(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	if a, six, err := tunAddrs4("10.9.0.2/24,fd09::2/64"); err != nil || a != "10.9.0.2/24" || six != netip.MustParsePrefix("fd09::2/64") {
		t.Fatalf("an IPv4 address with an IPv6 one beside it: %q, %v (%v)", a, six, err)
	}
	if _, _, err := tunAddrs4("fd09::2/64"); err == nil {
		t.Fatal("an IPv6 address alone was taken where the IPv4 one is needed")
	}
}

// The IPv6 address goes on without duplicate address detection, which would
// hold it back; and a TUN with one family is given that one alone.
func TestLinuxTunCommands(t *testing.T) {
	got := linuxTunCommands("tsub0", netip.MustParsePrefix("10.9.0.2/24"), netip.MustParsePrefix("fd09::2/64"), 1380)
	want := [][]string{
		{"addr", "add", "10.9.0.2/24", "dev", "tsub0"},
		{"-6", "addr", "add", "fd09::2/64", "dev", "tsub0", "nodad"},
		{"link", "set", "dev", "tsub0", "mtu", "1380"},
		{"link", "set", "dev", "tsub0", "up"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if got := linuxTunCommands("tsub0", netip.Prefix{}, netip.MustParsePrefix("fd09::2/64"), 1380); len(got) != 3 || got[0][0] != "-6" {
		t.Fatalf("an IPv6 address alone: %v", got)
	}
}

// All of IPv6 goes into the tunnel as two halves, as all of IPv4 does, and an
// IPv6 server those cover keeps its own way out; IPv4 routes pin no IPv6
// server and IPv6 routes no IPv4 one.
func TestTunnelRoutesOfBothFamilies(t *testing.T) {
	servers4, servers6, err := serverPrefixes([]*net.UDPAddr{{IP: net.ParseIP("192.0.2.1")}, {IP: net.ParseIP("2001:db8::1")}})
	if err != nil {
		t.Fatal(err)
	}
	pins6, err := pinsFor([]string{"::/0"}, servers6)
	if err != nil || !reflect.DeepEqual(pins6, []string{"2001:db8::1/128"}) {
		t.Fatalf("the IPv6 servers kept out of ::/0: %v (%v)", pins6, err)
	}
	if pins, _ := pinsFor([]string{"::/0"}, servers4); len(pins) != 0 {
		t.Fatalf("IPv6 routes pinned an IPv4 server: %v", pins)
	}
	if pins, _ := pinsFor([]string{"fd00::/8"}, servers6); len(pins) != 0 {
		t.Fatalf("a route that does not cover the server pinned it: %v", pins)
	}
	got := tunnelRouteSpecs([]string{"::/0"}, pins6, "tsub0", "eth0", "fe80::1")
	want := []routeSpec{{"2001:db8::1/128", "eth0", "fe80::1"}, {"::/1", "tsub0", ""}, {"8000::/1", "tsub0", ""}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	v4, v6, err := splitCIDRs([]string{" 0.0.0.0/0", "fd09::5/64", "", "10.1.2.3/8", "fd09::/64"})
	if err != nil || !reflect.DeepEqual(v4, []string{"0.0.0.0/0", "10.0.0.0/8"}) || !reflect.DeepEqual(v6, []string{"fd09::/64"}) {
		t.Fatalf("got %v and %v (%v)", v4, v6, err)
	}
}

// A gateway's IPv6 rules are the three its IPv4 ones are; without ip6tables
// they are a table of nft's ip6 family, whose name has no colon in it; and
// forwarding is left on for another gateway's IPv6 rules, not for IPv4 ones.
func TestGatewayRulesForIPv6(t *testing.T) {
	rules := gateway6Rules("fd09::/64", "eth0")
	if len(rules) != 3 || rules[0][1] != "nat" || !reflect.DeepEqual(rules[0][2:8], []string{"-A", "POSTROUTING", "-s", "fd09::/64", "-o", "eth0"}) {
		t.Fatalf("got %v", rules)
	}
	for _, r := range rules {
		if r[len(r)-1] != gatewayIptTag {
			t.Fatalf("a rule without the gateway's mark: %v", r)
		}
	}
	add, del := gateway6NftCommands("fd09::/64", "eth0")
	table := gatewayNftTable("fd09::/64")
	if strings.ContainsAny(table, ":/.") || len(add) != 3 || add[0][2] != "ip6" || add[0][3] != table ||
		!reflect.DeepEqual(add[2][5:], []string{"ip6", "saddr", "fd09::/64", "oifname", "eth0", "masquerade"}) ||
		!reflect.DeepEqual(del, []string{"delete", "table", "ip6", table}) {
		t.Fatalf("table %q: add %v, del %v", table, add, del)
	}
	if !otherGateways6("-A POSTROUTING -s fd0a::/64 -m comment --comment "+gatewayIptTag+" -j MASQUERADE", "") {
		t.Fatal("another gateway's ip6tables rule was not seen")
	}
	if !otherGateways6("", "table ip filter\ntable ip6 "+gatewayNftTable("fd0a::/64")+"\n") {
		t.Fatal("another gateway's ip6 table was not seen")
	}
	if otherGateways6("", "table ip "+gatewayNftTable("10.9.0.0/24")+"\n") {
		t.Fatal("an IPv4 gateway's table was taken for an IPv6 one")
	}
}

// The other systems give the adapter its IPv6 address with their own tools.
func TestTun6CommandsOfOtherSystems(t *testing.T) {
	six := netip.MustParsePrefix("fd09::2/64")
	win := windowsTun6Commands("tsub0", six, 1380)
	want := [][]string{
		{"interface", "ipv6", "set", "interface", "interface=tsub0", "dadtransmits=0", "store=active"},
		{"interface", "ipv6", "add", "address", "interface=tsub0", "address=fd09::2/64", "store=active"},
		{"interface", "ipv6", "set", "subinterface", "tsub0", "mtu=1380", "store=active"},
	}
	if !reflect.DeepEqual(win, want) {
		t.Fatalf("netsh: %v", win)
	}
	if got := bsdTun6Args("tun0", six); !reflect.DeepEqual(got, []string{"tun0", "inet6", "fd09::2", "prefixlen", "64"}) {
		t.Fatalf("ifconfig: %v", got)
	}
}

// FreeBSD's gateway names the address an IPv6 subnet leaves as, and keeps
// router advertisements coming only where the interface takes them.
func TestFreeBSDGatewayForIPv6(t *testing.T) {
	if got := pfGateway6Rules("fd09::/64", "vtnet0", "2001:db8::7"); got != "nat on vtnet0 inet6 from fd09::/64 to any -> 2001:db8::7\n" {
		t.Fatalf("got %q", got)
	}
	takes := "vtnet0: flags=1008843<UP> metric 0 mtu 1500\n\tinet6 fe80::1%vtnet0 prefixlen 64 scopeid 0x1\n\tnd6 options=23<PERFORMNUD,ACCEPT_RTADV,AUTO_LINKLOCAL>\n"
	if !nd6AcceptsRA(takes) || nd6AcceptsRA(strings.Replace(takes, "ACCEPT_RTADV,", "", 1)) || nd6AcceptsRA("") {
		t.Fatal("whether an interface takes router advertisements was misread")
	}
}
