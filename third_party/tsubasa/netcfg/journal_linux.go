// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package netcfg

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// newRouteJournal is the journal for the routes of the tunnel interface tun, or
// nil when the boot time cannot be read (then nothing is journaled). /run is
// cleared at boot, as the routes are.
func newRouteJournal(tun string) *routeJournal {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(sc.Text(), "btime "); ok {
			if boot, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64); err == nil {
				return &routeJournal{Path: filepath.Join("/run/tsubasa", "routes-"+journalName(tun)+".json"), Boot: boot}
			}
		}
	}
	return nil
}
