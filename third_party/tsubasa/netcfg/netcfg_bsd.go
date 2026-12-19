// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build freebsd || darwin

// Package netcfg on FreeBSD and macOS: routes through the routing socket
// (rib_bsd.go), with the same journal of routes as on Linux, by which a run
// removes what a killed one left -- what tsubasa-tun and yamabiko's adapter
// mode need. The TUN address, DNS and the gateway's NAT are each system's
// own (netcfg_freebsd.go, netcfg_darwin.go). yamabiko's gateway for a LAN
// is Linux's alone.
package netcfg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func run(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %v (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// DefaultRoute returns the default gateway and the interface it is on.
func DefaultRoute() (gw, iface string, err error) { return ribDefault(unix.AF_INET) }

func ribSnapshot() (map[routeSpec]bool, error) { return ribRoutes(unix.AF_UNSPEC) }

// offHost is the prefixes that are not addresses of this machine. A server
// at one of its own addresses is reached without leaving it, whatever the
// routes say, and a route to such an address cannot be added: it is there.
func offHost(prefixes []string) []string {
	own := map[string]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					own[netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()).String()] = true
				}
			}
		}
	}
	var out []string
	for _, p := range prefixes {
		if !own[p] {
			out = append(out, p)
		}
	}
	return out
}

// SetupRoutes routes each CIDR through the tunnel, keeping the servers on
// the default gateway when a route would cover them, and returns a func that
// takes the routes out again. 0.0.0.0/0 goes in as its two halves, so the
// default route stays.
func SetupRoutes(cidrs []string, tunName string, servers []*net.UDPAddr) (func(), error) {
	if err := validateInterfaceName(tunName); err != nil {
		return nil, err
	}
	cidrs, err := normalizeIPv4CIDRs(cidrs)
	if err != nil {
		return nil, err
	}
	pins, err := requiredServerPins(cidrs, servers)
	if err != nil {
		return nil, err
	}
	pins = offHost(pins)
	var gw, wan string
	if len(pins) > 0 {
		if gw, wan, err = DefaultRoute(); err != nil {
			return nil, fmt.Errorf("tunnel routes need a default route to pin server IPs: %w", err)
		}
	}
	return installRoutesJournaled(newRouteJournal(tunName), tunnelRouteSpecs(cidrs, pins, tunName, wan, gw), ribSnapshot, writeRIBRoutes)
}

// SetupSplitRoutes builds yamabiko's split tunnel, as on Linux: everything
// through tunName as the two halves of the address space, but for
// directCIDRs and the servers, which keep the default gateway.
func SetupSplitRoutes(directCIDRs []string, tunName string, servers []*net.UDPAddr) (func(), error) {
	if err := validateInterfaceName(tunName); err != nil {
		return nil, err
	}
	directCIDRs, err := normalizeIPv4CIDRs(directCIDRs)
	if err != nil {
		return nil, err
	}
	servers4, servers6, err := serverPrefixes(servers)
	if err != nil {
		return nil, err
	}
	servers4, servers6 = offHost(servers4), offHost(servers6)
	gw, wan, err := DefaultRoute()
	if err != nil {
		return nil, fmt.Errorf("split tunnel needs a default gateway: %v", err)
	}
	var gw6, wan6 string
	if len(servers6) > 0 {
		if gw6, wan6, err = ribDefault(unix.AF_INET6); err != nil {
			return nil, fmt.Errorf("an IPv6 server needs an IPv6 default route to reach it by: %v", err)
		}
	}
	routes := splitRouteSpecs(directCIDRs, servers4, servers6, tunName, wan, gw, wan6, gw6)
	return installRoutesJournaled(newRouteJournal(tunName), routes, ribSnapshot, writeRIBRoutes)
}

// SinkIPv6 routes the host's global IPv6 into tunName, where a client that
// refuses IPv6 answers it, and returns a func that takes the route out.
func SinkIPv6(tunName string) (func(), error) {
	if err := validateInterfaceName(tunName); err != nil {
		return nil, err
	}
	r := routeSpec{prefix: "2000::/3", iface: tunName}
	if err := ribWrite(r, false); err != nil {
		return nil, err
	}
	return func() { _ = ribWrite(r, true) }, nil
}

// NewHostRoutes keeps single addresses in or out of the tunnel (the names
// desk's routes), through the routing socket.
func NewHostRoutes(tunName string) (*HostRoutes, error) {
	if err := validateInterfaceName(tunName); err != nil {
		return nil, err
	}
	gw, wan, err := DefaultRoute()
	if err != nil {
		return nil, fmt.Errorf("netcfg: single-address routes need a default gateway: %v", err)
	}
	add := func(r routeSpec) (bool, error) {
		err := ribWrite(r, false)
		if errors.Is(err, unix.EEXIST) {
			return true, nil
		}
		return false, err
	}
	del := func(r routeSpec) error {
		if err := ribWrite(r, true); err != nil && !errors.Is(err, unix.ESRCH) {
			return err
		}
		return nil
	}
	var j *hostJournal
	if rj := newRouteJournal(tunName); rj != nil {
		j = openHostJournal(filepath.Join(filepath.Dir(rj.Path), "hosts-"+journalName(tunName)+".log"), rj.Boot, ribSnapshot, del)
	}
	return newHostRoutes(routeSpec{iface: tunName}, routeSpec{iface: wan, gateway: gw}, add, del, j), nil
}

// SetupLANGateway is Linux's alone for now.
func SetupLANGateway([]string, string, netip.Addr) (func(), error) {
	return nil, errors.New("netcfg: the LAN gateway (gateway.enabled) runs on Linux only")
}
