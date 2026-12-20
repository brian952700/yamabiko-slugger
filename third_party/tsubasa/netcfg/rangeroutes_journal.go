// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux || windows || freebsd || darwin

package netcfg

import "path/filepath"

// rangeJournal is the journal of tunName's range routes, beside the one of
// its split routes.
func rangeJournal(tunName string) *routeJournal {
	rj := newRouteJournal(tunName)
	if rj == nil {
		return nil
	}
	return &routeJournal{Path: filepath.Join(filepath.Dir(rj.Path), "ranges-"+journalName(tunName)+".json"), Boot: rj.Boot}
}
