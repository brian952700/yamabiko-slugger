// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

// routeJournal is a file that names the routes a run has added, written before
// they are added and removed when they have been taken out again. A run that is
// killed, crashes or loses power takes nothing out: the routes through its tunnel
// interface go with the interface, but the ones that keep traffic off the tunnel
// -- some 8800 of them for a split tunnel -- point at the physical gateway and
// stay, and the next run, finding them there, would take them for someone else's
// and leave them for good. With the journal the next run knows them for its own
// and removes them first.
//
// The routes are in the active store and do not outlive a boot, so neither does
// a journal: one written under another boot is ignored.
type routeJournal struct {
	Path string
	Boot int64 // when this system booted, Unix seconds
}

type journalFile struct {
	Boot   int64       `json:"boot"`
	Routes [][3]string `json:"routes"` // prefix, interface, gateway
}

// bootSlack is how far two readings of the same boot's time may differ: on
// Windows it is computed from the uptime.
const bootSlack = 90

// load returns the routes of a journal left under this boot, if there is one.
func (j *routeJournal) load() ([]routeSpec, bool) {
	b, err := os.ReadFile(j.Path)
	if err != nil {
		return nil, false
	}
	var f journalFile
	if json.Unmarshal(b, &f) != nil {
		return nil, false
	}
	if d := f.Boot - j.Boot; d > bootSlack || d < -bootSlack {
		return nil, false
	}
	routes := make([]routeSpec, 0, len(f.Routes))
	for _, r := range f.Routes {
		routes = append(routes, routeSpec{r[0], r[1], r[2]})
	}
	return routes, true
}

// save records routes as this run's, replacing the file in one step.
func (j *routeJournal) save(routes []routeSpec) error {
	f := journalFile{Boot: j.Boot, Routes: make([][3]string, 0, len(routes))}
	for _, r := range routes {
		f.Routes = append(f.Routes, [3]string{r.prefix, r.iface, r.gateway})
	}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(j.Path), 0o700); err != nil {
		return err
	}
	tmp := j.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, j.Path)
}

func (j *routeJournal) clear() { _ = os.Remove(j.Path) }

// installRoutesJournaled is installRoutes for a process that may die before it
// reverts: it first removes what a journal says an earlier run left behind, then
// journals what it is about to add. j == nil is installRoutes.
func installRoutesJournaled(j *routeJournal, wanted []routeSpec, snapshot routeSnapshot, write routeWriter) (func(), error) {
	if j == nil {
		return installRoutes(wanted, snapshot, write)
	}
	now, err := snapshot()
	if err != nil {
		return nil, fmt.Errorf("read routes before install: %w", err)
	}
	if left, ok := j.load(); ok {
		var stale []routeSpec
		for _, r := range left {
			if now[r] {
				stale = append(stale, r)
			}
		}
		if len(stale) > 0 {
			if err := write(stale, true); err != nil {
				return nil, fmt.Errorf("remove %d routes left by a run that did not exit cleanly: %w", len(stale), err)
			}
			log.Printf("netcfg: removed %d routes left by a run that did not exit cleanly", len(stale))
			for _, r := range stale {
				delete(now, r)
			}
		}
	}
	j.clear() // also one from another boot, or one that does not parse

	seen := make(map[routeSpec]bool)
	var mine []routeSpec
	for _, r := range wanted {
		if !now[r] && !seen[r] { // what is there already is not this run's, and never goes in the journal
			mine = append(mine, r)
			seen[r] = true
		}
	}
	if len(mine) > 0 {
		if err := j.save(mine); err != nil {
			// Without a journal the routes are still installed and still reverted
			// on a clean exit; only the recovery after a kill is lost. Say so.
			log.Printf("netcfg: cannot record the routes being added in %s (%v); if this run is killed they will be left behind", j.Path, err)
		}
	}
	revert, err := installRoutes(wanted, snapshot, write)
	if err != nil {
		j.clear() // installRoutes has taken out what it put in
		return nil, err
	}
	return func() {
		revert()
		j.clear()
	}, nil
}

// journalName is tun as a file name: the characters an interface name may hold
// that a file name may not become underscores.
func journalName(tun string) string {
	b := []byte(tun)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.':
		default:
			b[i] = '_'
		}
	}
	return string(b)
}
