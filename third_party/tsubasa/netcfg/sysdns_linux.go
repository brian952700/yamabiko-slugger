// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package netcfg

import (
	"net/netip"
	"os"
	"os/exec"
)

// SystemResolvers: the link's own under systemd-resolved, or the resolvers
// resolved was given, or resolv.conf's.
func SystemResolvers(_ int, ifName string) []netip.Addr {
	if validateInterfaceName(ifName) == nil {
		if out, err := exec.Command("resolvectl", "dns", ifName).Output(); err == nil {
			if a := usableResolvers(resolvectlServers(string(out))); len(a) > 0 {
				return a
			}
		}
	}
	for _, path := range []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"} {
		if b, err := os.ReadFile(path); err == nil {
			if a := usableResolvers(resolvNameservers(string(b))); len(a) > 0 {
				return a
			}
		}
	}
	return nil
}
