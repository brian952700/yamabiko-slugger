// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package netcfg

import "fmt"

// NewRangeRoutes keeps routes for networks beside the split routes of
// tunName: through it, or by the gateway of the default route.
func NewRangeRoutes(tunName string) (*RangeRoutes, error) {
	if err := validateInterfaceName(tunName); err != nil {
		return nil, err
	}
	gw, wan, err := DefaultRoute()
	if err != nil || gw == "" {
		return nil, fmt.Errorf("netcfg: routes for networks need a default gateway: %v", err)
	}
	return newRangeRoutes(routeSpec{iface: tunName}, routeSpec{iface: wan, gateway: gw}, linuxRouteSnapshot, writeLinuxRoutes, rangeJournal(tunName)), nil
}
