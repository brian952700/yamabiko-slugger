// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package netcfg

import (
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// newRouteJournal is the journal for the routes of the tunnel adapter tun, kept
// under %ProgramData%, which an elevated process can write and an ordinary user
// cannot.
func newRouteJournal(tun string) *routeJournal {
	dir := os.Getenv("ProgramData")
	if dir == "" {
		return nil
	}
	boot := time.Now().Add(-windows.DurationSinceBoot()).Unix()
	return &routeJournal{Path: filepath.Join(dir, "tsubasa", "routes-"+journalName(tun)+".json"), Boot: boot}
}
