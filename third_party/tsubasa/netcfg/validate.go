// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

const maxMTU = 65535

func validateMTU(mtu int) error {
	if mtu <= 0 || mtu > maxMTU {
		return fmt.Errorf("netcfg: mtu %d out of range 1..%d", mtu, maxMTU)
	}
	return nil
}

func validateInterfaceName(name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("netcfg: interface name is empty")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return fmt.Errorf("netcfg: interface name %q contains control character", name)
		}
	}
	return nil
}

func normalizeIPv4CIDRs(cidrs []string) ([]string, error) {
	out := make([]string, 0, len(cidrs))
	seen := make(map[string]bool, len(cidrs))
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(raw)
		if err != nil || !pfx.Addr().Is4() {
			return nil, fmt.Errorf("netcfg: invalid IPv4 CIDR %q", raw)
		}
		normalized := pfx.Masked().String()
		if !seen[normalized] {
			seen[normalized] = true
			out = append(out, normalized)
		}
	}
	return out, nil
}

// serverPrefixes are the servers as host routes, each once: IPv4 /32s and
// IPv6 /128s (an IPv4-mapped IPv6 address is its IPv4 one).
func serverPrefixes(servers []*net.UDPAddr) (v4, v6 []string, err error) {
	seen := make(map[string]bool, len(servers))
	for _, s := range servers {
		if s == nil {
			continue
		}
		a, ok := netip.AddrFromSlice(s.IP)
		if !ok || a.Unmap().IsUnspecified() {
			return nil, nil, fmt.Errorf("netcfg: server address %q is not an address", s.IP)
		}
		a = a.Unmap()
		p := netip.PrefixFrom(a, a.BitLen()).String()
		if seen[p] {
			continue
		}
		seen[p] = true
		if a.Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return v4, v6, nil
}

// splitRouteSpecs is a split tunnel: the servers and the direct set out the
// physical gateways, the rest of IPv4 into tun as the two halves 0.0.0.0/1 and
// 128.0.0.0/1 (more specific than the real default route, which stays as a
// fallback). IPv6 servers are pinned too, out the IPv6 gateway: the host's
// IPv6 may be routed into the tunnel (SinkIPv6), and the tunnel's own
// packets to such a server with it.
func splitRouteSpecs(direct, servers4, servers6 []string, tun, wan4, gw4, wan6, gw6 string) []routeSpec {
	var routes []routeSpec
	for _, pfx := range servers4 { // server IPs direct (no wire loop)
		routes = append(routes, routeSpec{pfx, wan4, gw4})
	}
	for _, pfx := range servers6 {
		routes = append(routes, routeSpec{pfx, wan6, gw6})
	}
	for _, c := range direct { // the direct set (China etc.) via the old gateway
		routes = append(routes, routeSpec{c, wan4, gw4})
	}
	for _, half := range []string{"0.0.0.0/1", "128.0.0.0/1"} { // default via tunnel
		routes = append(routes, routeSpec{half, tun, ""})
	}
	return routes
}

func parseLinuxDefaultRoute(out string) (gw, iface string, err error) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "default" {
			continue
		}
		var candidateGW, candidateIface string
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "via":
				candidateGW = fields[i+1]
			case "dev":
				candidateIface = fields[i+1]
			}
		}
		if candidateIface != "" {
			return candidateGW, candidateIface, nil
		}
	}
	return "", "", fmt.Errorf("no default route")
}

func parseWindowsDefaultRoute(out string) (gw string, idx int, err error) {
	bestMetric := math.MaxInt
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		// netsh columns: Publish Type Metric Prefix Idx Gateway/InterfaceName.
		if len(fields) < 6 || fields[3] != "0.0.0.0/0" {
			continue
		}
		metric, metricErr := strconv.Atoi(fields[2])
		candidateIdx, idxErr := strconv.Atoi(fields[4])
		if metricErr != nil || idxErr != nil || candidateIdx <= 0 || metric >= bestMetric {
			continue
		}
		candidateGW := fields[5]
		if ip := net.ParseIP(candidateGW); ip == nil || ip.To4() == nil {
			continue
		}
		bestMetric, gw, idx = metric, candidateGW, candidateIdx
	}
	if idx == 0 {
		return "", 0, fmt.Errorf("no default route")
	}
	return gw, idx, nil
}
