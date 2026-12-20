// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"fmt"
	"strings"
)

// The FreeBSD backend's pf text, kept free of build tags so that it is tested
// everywhere.

// pfGatewayRules is the pf ruleset that NATs subnet out wan.
func pfGatewayRules(subnet, wan string) string {
	return fmt.Sprintf("nat on %s inet from %s to any -> (%s)\n", wan, subnet, wan)
}

// pfGateway6Rules is the same for an IPv6 subnet, which leaves as src: one
// address of wan's, named, where "(wan)" would mean its link-local one too.
func pfGateway6Rules(subnet, wan, src string) string {
	return fmt.Sprintf("nat on %s inet6 from %s to any -> %s\n", wan, subnet, src)
}

// nd6AcceptsRA reads an interface's ifconfig for whether it takes router
// advertisements.
func nd6AcceptsRA(ifconfig string) bool {
	for _, line := range strings.Split(ifconfig, "\n") {
		if strings.Contains(line, "nd6 options=") && strings.Contains(line, "ACCEPT_RTADV") {
			return true
		}
	}
	return false
}

// pfAnchor is the anchor tsubasa loads its NAT rule into when pf is already
// in use; the main ruleset has to call it (nat-anchor "tsubasa").
const pfAnchor = "tsubasa"

// pfState reads `pfctl -s info` (is pf filtering?) and the main ruleset's
// NAT and filter rules (`pfctl -s nat`, `pfctl -s rules`).
func pfState(info, nat, rules string) (enabled, hasAnchor, empty bool) {
	for _, line := range strings.Split(info, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "Status:" {
			enabled = f[1] == "Enabled"
		}
	}
	hasAnchor = strings.Contains(nat, `nat-anchor "`+pfAnchor+`"`)
	empty = strings.TrimSpace(nat) == "" && strings.TrimSpace(rules) == ""
	return
}
