// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import "strings"

// The FreeBSD backend's reading of resolv.conf text, kept free of build tags
// so that it is tested everywhere.

// resolvNameservers is the nameserver lines of resolv.conf text, in order.
func resolvNameservers(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
			out = append(out, f[1])
		}
	}
	return out
}

// unmanagedNameservers is the nameservers of /etc/resolv.conf that
// `resolvconf -l` does not list: ones written by hand or by an installer.
// resolvconf(8) writes the file anew from what it has been told, so adding
// the tunnel's resolvers through it and taking them out again would leave a
// file without those; SetupDNS leaves such a file alone.
func unmanagedNameservers(resolvConf, listed string) []string {
	known := map[string]bool{}
	for _, s := range resolvNameservers(listed) {
		known[s] = true
	}
	var out []string
	for _, s := range resolvNameservers(resolvConf) {
		if !known[s] {
			out = append(out, s)
		}
	}
	return out
}
