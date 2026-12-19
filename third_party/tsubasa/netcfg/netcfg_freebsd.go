// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build freebsd

package netcfg

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"strings"
)

// FreeBSD's own: the TUN address (ifconfig), the gateway's NAT (pf) and DNS
// (resolvconf).

// ribSkip says a route of the table is not one to read: none here.
func ribSkip(flags int) bool { return false }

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
