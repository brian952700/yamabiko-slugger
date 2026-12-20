// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"net/netip"
	"strings"
)

// SystemResolvers (one for each system) is the resolvers the machine was
// given for the interface its traffic leaves by: its own network's, which
// answer as for a client there. IPv4, and none that only this machine can
// reach. Nil where they cannot be read.

// usableResolvers keeps the IPv4 addresses of list that another host could
// be, each once.
func usableResolvers(list []string) []netip.Addr {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, s := range list {
		s, _, _ = strings.Cut(strings.TrimSpace(s), "%") // a zone
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}

// resolvectlServers is the servers `resolvectl dns LINK` prints:
// "Link 2 (eth0): 192.0.2.1 2001:db8::1".
func resolvectlServers(out string) []string {
	var servers []string
	for _, line := range strings.Split(out, "\n") {
		if _, rest, ok := strings.Cut(line, "):"); ok {
			servers = append(servers, strings.Fields(rest)...)
		}
	}
	return servers
}

// scutilServers is the nameservers `scutil --dns` lists for the resolvers of
// the interface ifName, or of every resolver when none names it.
func scutilServers(out, ifName string) []string {
	var all, own, block []string
	mine := false
	flush := func() {
		all = append(all, block...)
		if mine {
			own = append(own, block...)
		}
		block, mine = nil, false
	}
	for _, line := range strings.Split(out, "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch {
		case strings.HasPrefix(key, "resolver #"):
			flush()
		case ok && strings.HasPrefix(key, "nameserver["):
			block = append(block, val)
		case ok && key == "if_index": // "6 (en0)"
			mine = strings.HasSuffix(val, "("+ifName+")")
		}
	}
	flush()
	if len(own) > 0 {
		return own
	}
	return all
}
