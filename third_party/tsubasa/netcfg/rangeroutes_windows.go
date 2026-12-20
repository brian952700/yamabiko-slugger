// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package netcfg

import (
	"fmt"
	"strconv"
)

// NewRangeRoutes keeps routes for networks beside the split routes of the
// adapter tunName: through it, or by the physical network's default gateway.
func NewRangeRoutes(tunName string) (*RangeRoutes, error) {
	tunIdx, err := winIfIndex(tunName)
	if err != nil {
		return nil, err
	}
	gw, wanIdx, err := winDefaultGateway(uint32(tunIdx))
	if err != nil {
		return nil, fmt.Errorf("netcfg: routes for networks need a default route: %w", err)
	}
	return newRangeRoutes(routeSpec{iface: strconv.Itoa(tunIdx)}, routeSpec{iface: strconv.Itoa(wanIdx), gateway: gw}, winRouteSnapshot, winWriteRoutes, rangeJournal(tunName)), nil
}
