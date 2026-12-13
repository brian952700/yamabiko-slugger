// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package netcfg

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Routes are read and written through the IP Helper API rather than netsh. A
// split tunnel is some 8800 routes: as a netsh script they took seven seconds to
// install and seven and a half to remove, and a console window that is closed
// gives its process about five before it is killed -- with the routes half gone.

var (
	iphlpapi                     = windows.NewLazySystemDLL("iphlpapi.dll")
	procInitializeIpForwardEntry = iphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2    = iphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2    = iphlpapi.NewProc("DeleteIpForwardEntry2")
)

func sockaddr4(a netip.Addr) (s windows.RawSockaddrInet) {
	in := (*windows.RawSockaddrInet4)(unsafe.Pointer(&s))
	in.Family = windows.AF_INET
	in.Addr = a.As4()
	return s
}

func addr4Of(s *windows.RawSockaddrInet) (netip.Addr, bool) {
	if s.Family != windows.AF_INET {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(s)).Addr), true
}

// winForwardRows returns a copy of the IPv4 routing table.
func winForwardRows() ([]windows.MibIpForwardRow2, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return nil, fmt.Errorf("netcfg: read the routing table: %w", err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	return append([]windows.MibIpForwardRow2(nil), unsafe.Slice(&table.Table[0], table.NumEntries)...), nil
}

// specOf is a table row as a routeSpec: prefix, interface index, and the gateway,
// empty for an on-link route.
func specOf(row *windows.MibIpForwardRow2) (routeSpec, bool) {
	dst, ok := addr4Of(&row.DestinationPrefix.Prefix)
	if !ok || row.InterfaceIndex == 0 {
		return routeSpec{}, false
	}
	p, err := dst.Prefix(int(row.DestinationPrefix.PrefixLength))
	if err != nil {
		return routeSpec{}, false
	}
	gateway := ""
	if gw, ok := addr4Of(&row.NextHop); ok && !gw.IsUnspecified() {
		gateway = gw.String()
	}
	return routeSpec{p.String(), strconv.FormatUint(uint64(row.InterfaceIndex), 10), gateway}, true
}

func winRouteSnapshot() (map[routeSpec]bool, error) {
	rows, err := winForwardRows()
	if err != nil {
		return nil, err
	}
	routes := make(map[routeSpec]bool, len(rows))
	for i := range rows {
		if r, ok := specOf(&rows[i]); ok {
			routes[r] = true
		}
	}
	if len(routes) == 0 {
		return nil, errors.New("netcfg: the routing table read back empty")
	}
	return routes, nil
}

// rowFor builds the table row for r. Routes made this way live in the active
// store: they are gone at the next boot, and with their interface.
func rowFor(r routeSpec) (windows.MibIpForwardRow2, error) {
	var row windows.MibIpForwardRow2
	_, _, _ = procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
	p, err := netip.ParsePrefix(r.prefix)
	if err != nil || !p.Addr().Is4() {
		return row, fmt.Errorf("netcfg: route prefix %q is not an IPv4 prefix", r.prefix)
	}
	idx, err := strconv.ParseUint(r.iface, 10, 32)
	if err != nil || idx == 0 {
		return row, fmt.Errorf("netcfg: route interface %q is not an interface index", r.iface)
	}
	gw := netip.IPv4Unspecified() // on-link
	if r.gateway != "" {
		if gw, err = netip.ParseAddr(r.gateway); err != nil || !gw.Is4() {
			return row, fmt.Errorf("netcfg: route gateway %q is not an IPv4 address", r.gateway)
		}
	}
	row.InterfaceIndex = uint32(idx)
	row.DestinationPrefix.Prefix = sockaddr4(p.Masked().Addr())
	row.DestinationPrefix.PrefixLength = uint8(p.Bits())
	row.NextHop = sockaddr4(gw)
	row.Metric = 0
	return row, nil
}

// winWriteRoutes adds the routes, or with del removes them. Adding one that is
// there and removing one that is not are not errors: what matters is the table
// afterwards, which the caller reads back.
func winWriteRoutes(routes []routeSpec, del bool) error {
	proc, verb := procCreateIpForwardEntry2, "add"
	if del {
		proc, verb = procDeleteIpForwardEntry2, "delete"
	}
	var first error
	failed := 0
	for _, r := range routes {
		row, err := rowFor(r)
		if err == nil {
			code, _, _ := proc.Call(uintptr(unsafe.Pointer(&row)))
			switch windows.Errno(code) {
			case 0, windows.ERROR_OBJECT_ALREADY_EXISTS, windows.ERROR_NOT_FOUND:
			default:
				err = fmt.Errorf("netcfg: %s route %s on interface %s via %q: %w", verb, r.prefix, r.iface, r.gateway, windows.Errno(code))
			}
		}
		if err != nil {
			if failed++; first == nil {
				first = err
			}
		}
	}
	if failed > 1 {
		return fmt.Errorf("%w (and %d more)", first, failed-1)
	}
	return first
}

// winDefaultGateway returns the gateway and interface index of the default route
// the physical network is reached by: among the default routes with a gateway,
// those on hardware interfaces come before any on a virtual one (another VPN's
// adapter, a virtual switch), and within either group the one Windows itself
// would use, lowest route metric plus interface metric. skip, when non-zero, is
// an interface never to choose: the tunnel's own.
func winDefaultGateway(skip uint32) (gw string, idx int, err error) {
	rows, err := winForwardRows()
	if err != nil {
		return "", 0, err
	}
	ifMetric := make(map[uint32]uint32)
	var ipTable *windows.MibIpInterfaceTable
	if err := windows.GetIpInterfaceTable(windows.AF_INET, &ipTable); err == nil {
		for _, r := range unsafe.Slice(&ipTable.Table[0], ipTable.NumEntries) {
			ifMetric[r.InterfaceIndex] = r.Metric
		}
		windows.FreeMibTable(unsafe.Pointer(ipTable))
	}
	hardware := make(map[uint32]bool)
	var ifTable *windows.MibIfTable2
	if err := windows.GetIfTable2Ex(windows.MibIfTableNormal, &ifTable); err == nil {
		for i := range unsafe.Slice(&ifTable.Table[0], ifTable.NumEntries) {
			r := &unsafe.Slice(&ifTable.Table[0], ifTable.NumEntries)[i]
			hardware[r.InterfaceIndex] = r.InterfaceAndOperStatusFlags&1 != 0 // HardwareInterface
		}
		windows.FreeMibTable(unsafe.Pointer(ifTable))
	}
	type cand struct {
		gw     netip.Addr
		idx    uint32
		hw     bool
		metric uint64
	}
	var cands []cand
	for i := range rows {
		r := &rows[i]
		dst, ok := addr4Of(&r.DestinationPrefix.Prefix)
		next, ok2 := addr4Of(&r.NextHop)
		if !ok || !ok2 || r.DestinationPrefix.PrefixLength != 0 || !dst.IsUnspecified() || next.IsUnspecified() || r.InterfaceIndex == skip {
			continue
		}
		cands = append(cands, cand{next, r.InterfaceIndex, hardware[r.InterfaceIndex], uint64(r.Metric) + uint64(ifMetric[r.InterfaceIndex])})
	}
	if len(cands) == 0 {
		return "", 0, errors.New("no default route")
	}
	sort.SliceStable(cands, func(a, b int) bool {
		if cands[a].hw != cands[b].hw {
			return cands[a].hw
		}
		return cands[a].metric < cands[b].metric
	})
	return cands[0].gw.String(), int(cands[0].idx), nil
}
