// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"net/netip"
	"strings"
	"testing"
)

func TestLANGatewayRules(t *testing.T) {
	r := lanGatewayRules([]string{"192.168.1.0/24"}, "yamabiko0", "eth0", netip.MustParseAddr("1.1.1.1"))
	var all []string
	for _, x := range r {
		all = append(all, strings.Join(x, " "))
		if !strings.Contains(strings.Join(x, " "), "--comment "+lanTag) {
			t.Errorf("untagged rule: %v", x)
		}
	}
	joined := strings.Join(all, "\n")
	for _, want := range []string{
		"-t nat -A POSTROUTING -s 192.168.1.0/24 -o yamabiko0 -j MASQUERADE",
		"-t nat -A POSTROUTING -s 192.168.1.0/24 -o eth0 -j MASQUERADE",
		"-t nat -A PREROUTING -s 192.168.1.0/24 -p udp --dport 53 -j DNAT --to-destination 1.1.1.1:53",
		"-t nat -A PREROUTING -s 192.168.1.0/24 -p tcp --dport 53 -j DNAT --to-destination 1.1.1.1:53",
		"-I FORWARD -s 192.168.1.0/24 -j ACCEPT",
		"-I FORWARD -d 192.168.1.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-t mangle -A FORWARD -o yamabiko0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("no rule %q in\n%s", want, joined)
		}
	}
	if u := strings.Join(undoRule(r[4]), " "); !strings.HasPrefix(u, "-D FORWARD -s 192.168.1.0/24") {
		t.Errorf("undo of an -I: %q", u)
	}
	if u := strings.Join(undoRule(r[0]), " "); !strings.HasPrefix(u, "-t nat -D POSTROUTING") {
		t.Errorf("undo of an -A: %q", u)
	}
}

func TestLANGatewayNets(t *testing.T) {
	onLink := []netip.Prefix{netip.MustParsePrefix("192.168.1.5/24"), netip.MustParsePrefix("10.9.0.2/24"),
		netip.MustParsePrefix("198.51.100.37/24"), netip.MustParsePrefix("fd00::5/64")}
	tun := netip.MustParsePrefix("10.9.0.0/24")
	if got := strings.Join(LANGatewayNets(nil, onLink, tun), ","); got != "192.168.1.0/24" {
		t.Fatalf("from the links: %s (want the private LAN, not the tunnel's, a public one or IPv6)", got)
	}
	given := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}
	if got := strings.Join(LANGatewayNets(given, onLink, tun), ","); got != "100.64.0.0/10" {
		t.Fatalf("given: %s", got)
	}
}
