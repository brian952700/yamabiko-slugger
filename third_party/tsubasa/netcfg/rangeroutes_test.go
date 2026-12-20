// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// rangeTable is a routing table that takes routes in batches, as the systems'
// writers do, and holds one route to a network.
type rangeTable struct {
	routes map[routeSpec]bool
	writes []string // "+3" or "-2": each batch, and how many routes it had
	refuse string   // a network no route can be added for

	journal *routeJournal
	early   int // routes made before the journal had them
}

func (f *rangeTable) snapshot() (map[routeSpec]bool, error) {
	out := map[routeSpec]bool{}
	for r := range f.routes {
		out[r] = true
	}
	return out, nil
}

func (f *rangeTable) write(rs []routeSpec, del bool) error {
	sign := "+"
	if del {
		sign = "-"
	}
	f.writes = append(f.writes, sign+string(rune('0'+len(rs))))
	recorded, _ := f.journal.load()
	var err error
	for _, r := range rs {
		if !del && !slices.Contains(recorded, r) {
			f.early++
		}
		switch {
		case del:
			delete(f.routes, r)
		case r.prefix == f.refuse:
			err = errors.New("refused")
		default:
			f.routes[r] = true
		}
	}
	return err
}

func (f *rangeTable) has() string {
	var out []string
	for r := range f.routes {
		via := "tunnel"
		if r.gateway != "" {
			via = "outside"
		}
		out = append(out, r.prefix+" "+via)
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func nets(list ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// The set is replaced whole: what is no longer in it goes, what is new comes,
// what stays is not touched; a network that has a route already keeps it and
// is never this set's to remove; and a run that was killed leaves a journal
// the next run clears the table by.
func TestRangeRoutesAreASetReplacedWhole(t *testing.T) {
	theirs := routeSpec{prefix: "198.51.100.0/24", iface: "eth0", gateway: "192.0.2.1"}
	journal := &routeJournal{Path: filepath.Join(t.TempDir(), "ranges.json"), Boot: 7}
	table := &rangeTable{routes: map[routeSpec]bool{theirs: true}, journal: journal}
	r := newRangeRoutes(tunSpec, directSpec, table.snapshot, table.write, journal)

	// The address bits past the mask are let go, as the systems do.
	kept, err := r.Set(nets("203.0.113.9/24", "198.51.100.0/24"), nets("192.0.2.128/25"))
	if err != nil || kept != 1 || r.Len() != 2 {
		t.Fatalf("first set: kept %d, holds %d, %v", kept, r.Len(), err)
	}
	if got := table.has(); got != "192.0.2.128/25 tunnel, 198.51.100.0/24 outside, 203.0.113.0/24 outside" {
		t.Fatalf("table: %s", got)
	}
	// One stays, one goes, one comes, and the one that was there before is
	// now wanted through the tunnel: it keeps the route it has.
	table.writes = nil
	kept, err = r.Set(nets("203.0.113.0/24"), nets("10.1.0.0/16", "198.51.100.0/24"))
	if err != nil || kept != 1 {
		t.Fatalf("second set: kept %d, %v", kept, err)
	}
	if got := table.has(); got != "10.1.0.0/16 tunnel, 198.51.100.0/24 outside, 203.0.113.0/24 outside" {
		t.Fatalf("table: %s", got)
	}
	if got := strings.Join(table.writes, " "); got != "-1 +1" {
		t.Fatalf("writes: %s (what stays is not written again)", got)
	}
	// A network moved from outside to the tunnel: its route goes before the
	// other comes, there being one route to a network.
	if _, err := r.Set(nil, nets("203.0.113.0/24", "10.1.0.0/16")); err != nil {
		t.Fatal(err)
	}
	if got := table.has(); got != "10.1.0.0/16 tunnel, 198.51.100.0/24 outside, 203.0.113.0/24 tunnel" {
		t.Fatalf("table: %s", got)
	}
	// One that cannot be made is said, is not held, and does not undo the rest.
	table.refuse = "10.9.0.0/16"
	if _, err := r.Set(nets("10.9.0.0/16", "10.8.0.0/16"), nets("10.1.0.0/16")); err == nil || !strings.Contains(err.Error(), "1 of 2") {
		t.Fatalf("a route that fails: %v", err)
	}
	if got := table.has(); got != "10.1.0.0/16 tunnel, 10.8.0.0/16 outside, 198.51.100.0/24 outside" || r.Len() != 2 {
		t.Fatalf("table: %s, holds %d", got, r.Len())
	}

	if table.early != 0 {
		t.Fatalf("%d routes were made before the journal had them: killed then, the run would leave them", table.early)
	}

	// The run is killed here. The next finds the journal and takes out what
	// was this set's, and nothing else.
	next := newRangeRoutes(tunSpec, directSpec, table.snapshot, table.write, &routeJournal{Path: journal.Path, Boot: 7})
	if got := table.has(); got != "198.51.100.0/24 outside" || next.Len() != 0 {
		t.Fatalf("after a killed run: %s", got)
	}
	// A journal of another boot names routes that boot took with it.
	if _, err := next.Set(nets("10.8.0.0/16"), nil); err != nil {
		t.Fatal(err)
	}
	_ = newRangeRoutes(tunSpec, directSpec, table.snapshot, table.write, &routeJournal{Path: journal.Path, Boot: 7_000_000})
	if got := table.has(); got != "10.8.0.0/16 outside, 198.51.100.0/24 outside" {
		t.Fatalf("a journal of another boot was acted on: %s", got)
	}
	// Closed, nothing of its own is left, and the journal is gone.
	again := newRangeRoutes(tunSpec, directSpec, table.snapshot, table.write, &routeJournal{Path: journal.Path, Boot: 9_000_000})
	if _, err := again.Set(nil, nets("10.7.0.0/16")); err != nil {
		t.Fatal(err)
	}
	again.Close()
	if _, ok := (&routeJournal{Path: journal.Path, Boot: 9_000_000}).load(); ok || again.Len() != 0 || strings.Contains(table.has(), "10.7.0.0") {
		t.Fatalf("after Close: %s", table.has())
	}
	if _, err := r.Set(nets("2001:db8::/32"), nil); err == nil {
		t.Fatal("an IPv6 network was taken")
	}
}
