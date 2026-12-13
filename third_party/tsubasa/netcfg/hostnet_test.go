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
		"add table ip tsubasa_gw",
		"add chain ip tsubasa_gw postrouting { type nat hook postrouting priority 100 ; }",
		"add rule ip tsubasa_gw postrouting ip saddr 10.9.0.0/24 oifname eth0 masquerade",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("add commands:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if got := strings.Join(del, " "); got != "delete table ip tsubasa_gw" {
		t.Fatalf("removal is %q", got)
	}
}
