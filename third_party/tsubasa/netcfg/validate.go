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

func serverIPv4Prefixes(servers []*net.UDPAddr) ([]string, error) {
	out := make([]string, 0, len(servers))
	seen := make(map[string]bool, len(servers))
	for _, s := range servers {
		if s == nil {
			continue
		}
		ip4 := s.IP.To4()
		if ip4 == nil {
			return nil, fmt.Errorf("netcfg: server address %q is not IPv4", s.IP)
		}
		prefix := net.IP(ip4).String() + "/32"
		if !seen[prefix] {
			seen[prefix] = true
			out = append(out, prefix)
		}
	}
	return out, nil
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
