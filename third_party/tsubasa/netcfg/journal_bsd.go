// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build freebsd || darwin

package netcfg

import (
	"path/filepath"

	"golang.org/x/sys/unix"
)

// newRouteJournal is the journal for the routes of the tunnel interface tun, or
// nil when the boot time cannot be read (then nothing is journaled). /var/run
// is cleared at boot, as the routes are.
func newRouteJournal(tun string) *routeJournal {
	tv, err := unix.SysctlTimeval("kern.boottime")
	if err != nil || tv.Sec == 0 {
		return nil
	}
	return &routeJournal{Path: filepath.Join("/var/run/tsubasa", "routes-"+journalName(tun)+".json"), Boot: tv.Sec}
}
