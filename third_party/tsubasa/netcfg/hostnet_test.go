// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestIPv6SinkCommands(t *testing.T) {
	if got, want := linuxIPv6SinkArgs("yamabiko0", true), []string{"-6", "route", "add", "2000::/3", "dev", "yamabiko0", "metric", "1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("linux add: %q", got)
	}
	if got, want := linuxIPv6SinkArgs("yamabiko0", false), []string{"-6", "route", "del", "2000::/3", "dev", "yamabiko0", "metric", "1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("linux del: %q", got)
	}
	if got, want := windowsIPv6SinkArgs(42, true), []string{"interface", "ipv6", "add", "route", "prefix=2000::/3", "interface=42", "store=active"}; !reflect.DeepEqual(got, want) {
		t.Errorf("windows add: %q", got)
	}
	if got, want := windowsIPv6SinkArgs(42, false), []string{"interface", "ipv6", "delete", "route", "prefix=2000::/3", "interface=42", "store=active"}; !reflect.DeepEqual(got, want) {
		t.Errorf("windows delete: %q", got)
	}
}

func TestDNSCommands(t *testing.T) {
	servers := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	if got, want := linuxDNSCommands("yamabiko0", servers), [][]string{
		{"dns", "yamabiko0", "1.1.1.1", "8.8.8.8"},
		{"domain", "yamabiko0", "~."},
		{"default-route", "yamabiko0", "true"},
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("linux: %q", got)
	}
	if got, want := windowsDNSCommands("yamabiko0", servers), [][]string{
		{"interface", "ipv4", "set", "dnsservers", "name=yamabiko0", "source=static", "address=1.1.1.1", "register=none", "validate=no"},
		{"interface", "ipv4", "add", "dnsservers", "name=yamabiko0", "address=8.8.8.8", "index=2", "validate=no"},
		{"interface", "ipv4", "set", "interface", "interface=yamabiko0", "metric=1"},
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("windows: %q", got)
	}
}

func TestDNSServersMustBeIPv4(t *testing.T) {
	for _, bad := range []string{"2606:4700:4700::1111", "0.0.0.0", "224.0.0.1"} {
		if validateDNSServers([]netip.Addr{netip.MustParseAddr(bad)}) == nil {
			t.Errorf("%s accepted as a DNS server", bad)
		}
	}
	if err := validateDNSServers([]netip.Addr{netip.MustParseAddr("1.1.1.1")}); err != nil {
		t.Error(err)
	}
}

// The nft form of a gateway's NAT: one table of its own, one rule, and a removal
// that takes the table and nothing else.
func TestGatewayNftCommands(t *testing.T) {
	add, del := gatewayNftCommands("10.9.0.0/24", "eth0")
	var lines []string
	for _, a := range add {
		lines = append(lines, strings.Join(a, " "))
	}
	want := []string{
		"add table ip tsubasa_gw_10_9_0_0_24",
		"add chain ip tsubasa_gw_10_9_0_0_24 postrouting { type nat hook postrouting priority 100 ; }",
		"add rule ip tsubasa_gw_10_9_0_0_24 postrouting ip saddr 10.9.0.0/24 oifname eth0 masquerade",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("add commands:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if got := strings.Join(del, " "); got != "delete table ip tsubasa_gw_10_9_0_0_24" {
		t.Fatalf("removal is %q", got)
	}
	// A second gateway on the host, with another subnet, has another table:
	// neither's start or stop removes the other's.
	_, del2 := gatewayNftCommands("10.10.0.0/24", "eth0")
	if del2[len(del2)-1] == del[len(del)-1] {
		t.Fatalf("two gateways share the table %s", del2[len(del2)-1])
	}
}

// Forwarding stays on while another gateway's rules are on the host.
func TestOtherGateways(t *testing.T) {
	ipt := "-P POSTROUTING ACCEPT\n-A POSTROUTING -s 10.9.0.0/24 -o eth0 -m comment --comment tsubasa-gw -j MASQUERADE\n"
	lan := "-A POSTROUTING -o yamabiko0 -m comment --comment yamabiko-lan -j MASQUERADE\n"
	nft := "table ip filter\ntable ip tsubasa_gw_10_10_0_0_24\ntable inet firewalld\n"
	old := "table ip tsubasa_gw\n"
	for _, c := range []struct {
		name     string
		ipt, nft string
		want     bool
	}{
		{"nothing of ours", "-P POSTROUTING ACCEPT\n-A POSTROUTING -o eth0 -j MASQUERADE\n", "table ip filter\ntable ip nat\n", false},
		{"an iptables gateway", ipt, "", true},
		{"yamabiko's gateway for a LAN", lan, "", true},
		{"an nft gateway", "", nft, true},
		{"an nft gateway of an older build", "", old, true},
		{"a table that only resembles one", "", "table ip not_tsubasa_gw\n", false},
		{"no output at all", "", "", false},
	} {
		if got := otherGateways(c.ipt, c.nft); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
