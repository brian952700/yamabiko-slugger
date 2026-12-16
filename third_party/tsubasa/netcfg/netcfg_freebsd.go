// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build freebsd

// Package netcfg on FreeBSD: the TUN address (ifconfig), routes (the routing
// socket, rib_freebsd.go), the gateway's NAT (pf), and DNS (resolvconf) --
// what tsubasa-tun and yamabiko's adapter mode need, with the same journal of
// routes as on Linux, by which a run removes what a killed one left.
// yamabiko's gateway for a LAN is Linux's alone.
package netcfg

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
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

// SetupTun gives the interface its address and MTU and brings it up. The
// device is in broadcast mode (tun.Open), so the address's subnet is routed
// to it, as on Linux.
func SetupTun(name, addr string, mtu int) error {
	if err := validateInterfaceName(name); err != nil {
		return err
	}
	if err := validateMTU(mtu); err != nil {
		return err
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("netcfg: tun-addr %q: %w", addr, err)
	}
	if !p.Addr().Is4() {
		return fmt.Errorf("netcfg: tun-addr %q is not IPv4", addr)
	}
	_, err = run("ifconfig", name, "inet", p.String(), "mtu", fmt.Sprint(mtu), "up")
	return err
}

// SetupGateway turns on IPv4 forwarding and NATs tunSubnet out the WAN
// interface with pf, and returns a func that undoes both. pf is shared with
// whatever else the host filters with, so:
//
//   - pf off with no rules: tsubasa loads its one NAT rule, turns pf on, and
//     on exit flushes it and turns it off again (loading the module first if
//     need be, and unloading it after);
//   - pf in use, with `nat-anchor "tsubasa"` in its ruleset: the rule goes in
//     that anchor, which is emptied on exit;
//   - pf in use without it: it fails, saying what to add, rather than touch
//     the host's rules.
func SetupGateway(tunSubnet string) (func(), error) {
	subnets, err := normalizeIPv4CIDRs([]string{tunSubnet})
	if err != nil {
		return nil, err
	}
	if len(subnets) != 1 {
		return nil, fmt.Errorf("netcfg: gateway subnet is empty")
	}
	tunSubnet = subnets[0]
	_, wan, err := DefaultRoute()
	if err != nil {
		return nil, err
	}
	var undo []func()
	revert := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}
	fail := func(err error) (func(), error) { revert(); return nil, err }

	prev, err := run("sysctl", "-n", "net.inet.ip.forwarding")
	if err != nil {
		return nil, err
	}
	prev = strings.TrimSpace(prev)
	if _, err := run("sysctl", "net.inet.ip.forwarding=1"); err != nil {
		return nil, err
	}
	undo = append(undo, func() { _, _ = run("sysctl", "net.inet.ip.forwarding="+prev) })

	if exec.Command("kldstat", "-q", "-m", "pf").Run() != nil {
		if _, err := run("kldload", "pf"); err != nil {
			return fail(err)
		}
		undo = append(undo, func() { _, _ = run("kldunload", "pf") })
	}
	info, err := run("pfctl", "-s", "info")
	if err != nil {
		return fail(err)
	}
	nat, _ := run("pfctl", "-s", "nat")
	rules, _ := run("pfctl", "-s", "rules")
	enabled, hasAnchor, empty := pfState(info, nat, rules)
	ruleset := pfGatewayRules(tunSubnet, wan)
	load := func(args ...string) error {
		cmd := exec.Command("pfctl", append(args, "-f", "-")...)
		cmd.Stdin = strings.NewReader(ruleset)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("pfctl %s -f -: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	switch {
	case hasAnchor:
		if err := load("-a", pfAnchor); err != nil {
			return fail(err)
		}
		undo = append(undo, func() { _, _ = run("pfctl", "-a", pfAnchor, "-F", "all") })
		if !enabled {
			if _, err := run("pfctl", "-e"); err != nil {
				return fail(err)
			}
			undo = append(undo, func() { _, _ = run("pfctl", "-d") })
		}
		log.Printf("netcfg: gateway on — NAT %s out %s, in pf anchor %q (will revert on exit)", tunSubnet, wan, pfAnchor)
	case !enabled && empty:
		if err := load(); err != nil {
			return fail(err)
		}
		undo = append(undo, func() { _, _ = run("pfctl", "-F", "all") })
		if _, err := run("pfctl", "-e"); err != nil {
			return fail(err)
		}
		undo = append(undo, func() { _, _ = run("pfctl", "-d") })
		log.Printf("netcfg: gateway on — NAT %s out %s, pf turned on with this rule alone (will revert on exit)", tunSubnet, wan)
	default:
		return fail(fmt.Errorf("netcfg: pf is in use here, and -gateway does not change a host's own rules: "+
			"add the line\n\tnat-anchor %q\nto the NAT part of /etc/pf.conf and reload it (pfctl -f /etc/pf.conf), "+
			"or NAT %s out %s yourself and leave -gateway off", pfAnchor, tunSubnet, wan))
	}
	return revert, nil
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

// SetupDNS makes servers the system's only resolvers by way of resolvconf(8),
// as the interface tunName's, and returns a func that takes them out. Where
// /etc/resolv.conf names resolvers that resolvconf was not told of -- a file
// kept by hand, as on a host with a static address -- it fails and the file
// is left as it was: resolvconf writes the file anew, and would lose them.
//
// A run that is killed leaves its entry, and with it a resolv.conf that
// names resolvers only the tunnel reaches, until the next run (which
// replaces the entry, and takes it out when it stops) or `resolvconf -d`.
func SetupDNS(tunName string, servers []netip.Addr) (func(), error) {
	if len(servers) == 0 {
		return func() {}, nil
	}
	if err := validateInterfaceName(tunName); err != nil {
		return nil, err
	}
	if err := validateDNSServers(servers); err != nil {
		return nil, err
	}
	var conf strings.Builder
	for _, s := range servers {
		fmt.Fprintf(&conf, "nameserver %s\n", s)
	}
	current, _ := os.ReadFile("/etc/resolv.conf")
	listed, _ := exec.Command("resolvconf", "-l").Output()
	if byHand := unmanagedNameservers(string(current), string(listed)); len(byHand) > 0 {
		return nil, fmt.Errorf("netcfg: /etc/resolv.conf here is kept by hand, not by resolvconf (which does not know %s)", strings.Join(byHand, ", "))
	}
	// -x: these alone while the tunnel is up, as on Linux.
	cmd := exec.Command("resolvconf", "-x", "-a", tunName)
	cmd.Stdin = strings.NewReader(conf.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("resolvconf -x -a %s: %v (%s)", tunName, err, strings.TrimSpace(string(out)))
	}
	return func() { _ = exec.Command("resolvconf", "-d", tunName).Run() }, nil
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
