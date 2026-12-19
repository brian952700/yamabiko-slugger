// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"net/netip"
	"strings"
)

// The macOS backend's reading of networksetup(8), kept free of build tags so
// that it is tested everywhere.

// macServices is the network services that `networksetup
// -listallnetworkservices` lists and that are on: its first line is a note,
// and a service that is off has an asterisk before its name.
func macServices(out string) []string {
	var services []string
	for i, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if i == 0 || line == "" || strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services
}

// macDNSServers is the resolvers `networksetup -getdnsservers SERVICE`
// prints, one to a line; a service with none set of its own, which uses its
// network's, gets a sentence instead.
func macDNSServers(out string) []string {
	var servers []string
	for _, line := range strings.Split(out, "\n") {
		if a, err := netip.ParseAddr(strings.TrimSpace(line)); err == nil {
			servers = append(servers, a.String())
		}
	}
	return servers
}
