// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build freebsd || darwin

package netcfg

import (
	"net/netip"
	"os"
	"os/exec"
	"runtime"
)

// SystemResolvers: on macOS what `scutil --dns` has for the interface, on
// FreeBSD resolv.conf's.
func SystemResolvers(_ int, ifName string) []netip.Addr {
	if runtime.GOOS == "darwin" {
		out, err := exec.Command("scutil", "--dns").Output()
		if err != nil {
			return nil
		}
		return usableResolvers(scutilServers(string(out), ifName))
	}
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	return usableResolvers(resolvNameservers(string(b)))
}
