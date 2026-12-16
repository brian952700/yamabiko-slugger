// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"net/netip"
	"testing"
)

// The wire's way out is what the table says without the tunnel's adapter:
// the pin or the default route on the connected network, the LAN's own
// interface for a server there, and never an interface that is not connected.
func TestWayOutside(t *testing.T) {
	const eth, wlan, zt, tun = 14, 16, 15, 40
	row := func(prefix string, iface uint32, metric uint64, up bool) routeRow {
		return routeRow{netip.MustParsePrefix(prefix), iface, metric, up}
	}
	rows := []routeRow{
		row("0.0.0.0/0", eth, 25, true),
		row("0.0.0.0/0", wlan, 5, false), // kept by the system though Wi-Fi is off, with the better metric
		row("0.0.0.0/1", tun, 5, true),
		row("128.0.0.0/1", tun, 5, true),
		row("203.0.113.164/32", eth, 25, true), // a server kept off the tunnel
		row("192.168.1.0/24", eth, 25, true),
		row("192.168.1.0/24", wlan, 30, false),
		row("10.20.30.0/24", zt, 35, true),
		row("10.9.0.0/24", tun, 5, true),
		row("::/0", eth, 25, true),
		row("2000::/3", tun, 5, true),
	}
	for _, c := range []struct {
		dst  string
		skip uint32
		want uint32
		ok   bool
	}{
		{"203.0.113.164", tun, eth, true}, // the pinned server
		{"198.51.100.37", tun, eth, true}, // a server with no pin: the default route, not the tunnel's half
		{"198.51.100.37", 0, tun, true},   // with the adapter counted, the table says the tunnel: what the wire must not take
		{"10.20.30.7", tun, zt, true},     // a server on another network of the host
		{"192.168.1.9", tun, eth, true},   // the LAN, by the connected interface of the two on it
		{"2001:db8:8:24::a", tun, eth, true},
		{"2001:db8:8:24::a", 0, tun, true},
		{"::ffff:198.51.100.37", tun, eth, true}, // an IPv4 address in IPv6 form
		{"10.9.0.1", tun, eth, true},             // the tunnel's own subnet, without the tunnel: the default route
	} {
		got, ok := wayOutside(rows, netip.MustParseAddr(c.dst), c.skip)
		if got != c.want || ok != c.ok {
			t.Errorf("%s skipping %d: interface %d (%v), want %d (%v)", c.dst, c.skip, got, ok, c.want, c.ok)
		}
	}
	// Wi-Fi alone, off: there is no way out, and that is said.
	if got, ok := wayOutside([]routeRow{row("0.0.0.0/0", wlan, 5, false), row("0.0.0.0/1", tun, 5, true)}, netip.MustParseAddr("8.8.8.8"), tun); ok {
		t.Errorf("no connected interface: interface %d", got)
	}
}
