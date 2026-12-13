// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"fmt"
	"net/netip"
	"strconv"
)

// GlobalIPv6 is the IPv6 global unicast space: everything a host reaches beyond
// its own links. Routing it into the TUN is what keeps IPv6 from leaving by the
// physical interface while a tunnel that only carries IPv4 is up.
const GlobalIPv6 = "2000::/3"

// The commands below are built here, apart from running them, so their shape is
// under test on every platform.

// linuxIPv6SinkArgs is the `ip` invocation that routes GlobalIPv6 into tun (add)
// or takes the route out again.
func linuxIPv6SinkArgs(tun string, add bool) []string {
	verb := "del"
	if add {
		verb = "add"
	}
	return []string{"-6", "route", verb, GlobalIPv6, "dev", tun, "metric", "1"}
}

// windowsIPv6SinkArgs is the same for netsh; the route lives in the active store
// only and goes when the adapter does.
func windowsIPv6SinkArgs(tunIndex int, add bool) []string {
	if add {
		return []string{"interface", "ipv6", "add", "route", "prefix=" + GlobalIPv6, "interface=" + strconv.Itoa(tunIndex), "store=active"}
	}
	return []string{"interface", "ipv6", "delete", "route", "prefix=" + GlobalIPv6, "interface=" + strconv.Itoa(tunIndex), "store=active"}
}

// gatewayNftTable is the nft table a gateway's NAT rule lives in: a table of its
// own, so that taking it out again is one command and touches nothing else.
const gatewayNftTable = "tsubasa_gw"

// gatewayNftCommands are the nft invocations that masquerade tunSubnet out of
// wan, and the one that undoes them, for a host without the iptables command
// (a current Debian installs only nft). A table cannot open a path through
// another table's forward chain: where a firewall drops forwarded packets, its
// own rules have to let the subnet through.
func gatewayNftCommands(tunSubnet, wan string) (add [][]string, del []string) {
	t := gatewayNftTable
	return [][]string{
		{"add", "table", "ip", t},
		{"add", "chain", "ip", t, "postrouting", "{ type nat hook postrouting priority 100 ; }"},
		{"add", "rule", "ip", t, "postrouting", "ip", "saddr", tunSubnet, "oifname", wan, "masquerade"},
	}, []string{"delete", "table", "ip", t}
}

// validateDNSServers checks the resolvers to hand to the TUN: IPv4 only, since
// the tunnel carries IPv4.
func validateDNSServers(servers []netip.Addr) error {
	for _, s := range servers {
		if !s.Is4() || s.IsUnspecified() || s.IsMulticast() {
			return fmt.Errorf("netcfg: DNS server %v is not a usable IPv4 address", s)
		}
	}
	return nil
}

// linuxDNSCommands are the resolvectl invocations that make servers the system's
// resolvers through tun: its DNS servers, the routing domain "~." that sends
// every name its way, and the default-route flag.
func linuxDNSCommands(tun string, servers []netip.Addr) [][]string {
	dns := []string{"dns", tun}
	for _, s := range servers {
		dns = append(dns, s.String())
	}
	return [][]string{dns, {"domain", tun, "~."}, {"default-route", tun, "true"}}
}

// windowsDNSCommands are the netsh invocations that give the TUN adapter servers
// as its resolvers, and the lowest interface metric so Windows asks them first.
func windowsDNSCommands(tun string, servers []netip.Addr) [][]string {
	var out [][]string
	for i, s := range servers {
		if i == 0 {
			out = append(out, []string{"interface", "ipv4", "set", "dnsservers", "name=" + tun, "source=static", "address=" + s.String(), "register=none", "validate=no"})
		} else {
			out = append(out, []string{"interface", "ipv4", "add", "dnsservers", "name=" + tun, "address=" + s.String(), "index=" + strconv.Itoa(i+1), "validate=no"})
		}
	}
	return append(out, []string{"interface", "ipv4", "set", "interface", "interface=" + tun, "metric=1"})
}
