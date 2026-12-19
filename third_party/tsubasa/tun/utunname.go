// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package tun

import "strconv"

// The macOS backend's reading of an interface name, kept free of build tags
// so that it is tested everywhere.

// utunUnit is the unit to ask the utun control for: n+1 for the name utunN,
// which is that interface or an error, and 0 for any other name, which the
// system answers with the lowest utun that is free. macOS names these
// interfaces itself, so a name like yamabiko0 cannot be had.
func utunUnit(name string) uint32 {
	const prefix = "utun"
	if len(name) <= len(prefix) || name[:len(prefix)] != prefix {
		return 0
	}
	n, err := strconv.ParseUint(name[len(prefix):], 10, 16)
	if err != nil {
		return 0
	}
	return uint32(n) + 1
}
