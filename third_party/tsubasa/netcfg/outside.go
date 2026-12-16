// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import "net/netip"

// routeRow is a row of a routing table, as far as choosing a destination's
// way out needs it.
type routeRow struct {
	prefix netip.Prefix
	iface  uint32
	metric uint64 // the route's and its interface's together
	up     bool   // the interface is connected
}

// wayOutside is the interface the system would send dst by if the interface
// skip (the tunnel's adapter) were not there: the longest prefix that holds
// dst, then the lowest metric, among the routes of connected interfaces. A
// client whose adapter takes the host's traffic sends its own wire this way,
// bound to the interface, so that the wire never rides in the tunnel -- nor
// in a route on an interface that is no longer connected, which a system can
// keep in its table.
func wayOutside(rows []routeRow, dst netip.Addr, skip uint32) (iface uint32, ok bool) {
	dst = dst.Unmap()
	var best routeRow
	for _, r := range rows {
		if r.iface == skip || !r.up || !r.prefix.IsValid() || r.prefix.Addr().Is4() != dst.Is4() || !r.prefix.Contains(dst) {
			continue
		}
		if !ok || r.prefix.Bits() > best.prefix.Bits() || (r.prefix.Bits() == best.prefix.Bits() && r.metric < best.metric) {
			best, ok = r, true
		}
	}
	return best.iface, ok
}
