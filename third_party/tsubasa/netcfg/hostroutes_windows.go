// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package netcfg

import (
	"fmt"
	"path/filepath"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

// NewHostRoutes makes single-address routes beside the split routes of the
// adapter tunName: through it, or by the physical network's default gateway.
func NewHostRoutes(tunName string) (*HostRoutes, error) {
	tunIdx, err := winIfIndex(tunName)
	if err != nil {
		return nil, err
	}
	gw, wanIdx, err := winDefaultGateway(uint32(tunIdx))
	if err != nil {
		return nil, fmt.Errorf("netcfg: single-address routes need a default route: %w", err)
	}
	var j *hostJournal
	if rj := newRouteJournal(tunName); rj != nil {
		j = openHostJournal(filepath.Join(filepath.Dir(rj.Path), "hosts-"+journalName(tunName)+".log"), rj.Boot, winRouteSnapshot, winDelRoute)
	}
	return newHostRoutes(routeSpec{iface: strconv.Itoa(tunIdx)}, routeSpec{iface: strconv.Itoa(wanIdx), gateway: gw}, winAddRoute, winDelRoute, j), nil
}

func winAddRoute(r routeSpec) (existed bool, err error) {
	row, err := rowFor(r)
	if err != nil {
		return false, err
	}
	code, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	switch windows.Errno(code) {
	case 0:
		return false, nil
	case windows.ERROR_OBJECT_ALREADY_EXISTS:
		return true, nil
	}
	return false, fmt.Errorf("add route %s on interface %s via %q: %w", r.prefix, r.iface, r.gateway, windows.Errno(code))
}

func winDelRoute(r routeSpec) error {
	return winWriteRoutes([]routeSpec{r}, true)
}
