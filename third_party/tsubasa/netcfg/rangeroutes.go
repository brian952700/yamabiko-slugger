// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"fmt"
	"log"
	"net/netip"
	"sort"
	"sync"
)

// RangeRoutes keeps routes for IPv4 networks beside a tunnel's split routes,
// as a set that is replaced whole: each network through the tunnel, or
// outside it by the physical gateway. The narrowest route that holds an
// address has it, so a network set here goes its way inside a wider one that
// goes the other. It removes only routes it made; a network that has a route
// already keeps it. What it made is journaled as the split routes are, in a
// file of its own, and a run that was killed has its routes removed by the
// next.
type RangeRoutes struct {
	mu          sync.Mutex
	tunnel, out routeSpec // prefix left empty
	snapshot    routeSnapshot
	write       routeWriter
	journal     *routeJournal // nil: none
	mine        map[routeSpec]bool
}

func newRangeRoutes(tunnel, out routeSpec, snapshot routeSnapshot, write routeWriter, j *routeJournal) *RangeRoutes {
	r := &RangeRoutes{tunnel: tunnel, out: out, snapshot: snapshot, write: write, journal: j, mine: map[routeSpec]bool{}}
	if j == nil {
		return r
	}
	if left, ok := j.load(); ok {
		if now, err := snapshot(); err == nil {
			var stale []routeSpec
			for _, s := range left {
				if now[s] {
					stale = append(stale, s)
				}
			}
			if len(stale) > 0 && write(stale, true) == nil {
				log.Printf("netcfg: removed %d routes for networks left by a run that did not exit cleanly", len(stale))
			}
		}
	}
	j.clear()
	return r
}

// Set makes the set these: outside by the physical gateway, inside through
// the tunnel. Routes of its own that are in neither go first. It returns how
// many of the networks have no route of its making: one was there already.
func (r *RangeRoutes) Set(outside, inside []netip.Prefix) (kept int, err error) {
	want := map[routeSpec]bool{}
	for _, side := range []struct {
		nets []netip.Prefix
		spec routeSpec
	}{{inside, r.tunnel}, {outside, r.out}} {
		for _, p := range side.nets {
			if !p.Addr().Is4() {
				return 0, fmt.Errorf("netcfg: %v is not an IPv4 network", p)
			}
			s := side.spec
			s.prefix = p.Masked().String()
			want[s] = true
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var gone []routeSpec
	for s := range r.mine {
		if !want[s] {
			gone = append(gone, s)
		}
	}
	if len(gone) > 0 {
		sortSpecs(gone)
		if err := r.write(gone, true); err != nil {
			return 0, fmt.Errorf("netcfg: remove %d routes for networks: %w", len(gone), err)
		}
		for _, s := range gone {
			delete(r.mine, s)
		}
	}
	now, err := r.snapshot()
	if err != nil {
		return 0, fmt.Errorf("netcfg: read routes: %w", err)
	}
	// A network with any route, whoever made it and wherever it goes, is not
	// given a second: where two may stand side by side nobody could say which
	// has the traffic, and where they may not the add fails.
	taken := make(map[string]bool, len(now))
	for s := range now {
		taken[s.prefix] = true
	}
	var add []routeSpec
	for s := range want {
		switch {
		case r.mine[s]:
		case taken[s.prefix]:
			kept++
		default:
			add = append(add, s)
		}
	}
	if len(add) == 0 {
		r.record()
		return kept, nil
	}
	sortSpecs(add)
	for _, s := range add { // journaled before they are made
		r.mine[s] = true
	}
	r.record()
	werr := r.write(add, false)
	after, serr := r.snapshot()
	missing := 0
	for _, s := range add {
		if serr == nil && !after[s] {
			delete(r.mine, s)
			missing++
		}
	}
	r.record()
	if missing > 0 {
		return kept, fmt.Errorf("netcfg: %d of %d routes for networks were not made: %v", missing, len(add), werr)
	}
	return kept, nil
}

// Len is how many routes it holds.
func (r *RangeRoutes) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.mine)
}

// Close takes out every route it made.
func (r *RangeRoutes) Close() {
	if _, err := r.Set(nil, nil); err != nil {
		log.Printf("%v", err)
	}
}

func (r *RangeRoutes) record() {
	if r.journal == nil {
		return
	}
	if len(r.mine) == 0 {
		r.journal.clear()
		return
	}
	all := make([]routeSpec, 0, len(r.mine))
	for s := range r.mine {
		all = append(all, s)
	}
	sortSpecs(all)
	if err := r.journal.save(all); err != nil {
		log.Printf("netcfg: cannot record the routes for networks in %s (%v); if this run is killed they will be left behind", r.journal.Path, err)
	}
}

func sortSpecs(s []routeSpec) {
	sort.Slice(s, func(i, j int) bool { return s[i].prefix < s[j].prefix })
}
