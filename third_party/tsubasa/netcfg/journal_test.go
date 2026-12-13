// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"os"
	"path/filepath"
	"testing"
)

// fakeTable is a routing table to install into: snapshot and write as the real
// ones behave.
type fakeTable map[routeSpec]bool

func (f fakeTable) snapshot() (map[routeSpec]bool, error) {
	out := make(map[routeSpec]bool, len(f))
	for r := range f {
		out[r] = true
	}
	return out, nil
}

func (f fakeTable) write(routes []routeSpec, del bool) error {
	for _, r := range routes {
		if del {
			delete(f, r)
		} else {
			f[r] = true
		}
	}
	return nil
}

var (
	lan     = routeSpec{"192.168.1.0/24", "eth0", ""}            // there before any run
	chinaA  = routeSpec{"1.0.1.0/24", "eth0", "192.168.1.1"}     // kept off the tunnel
	chinaB  = routeSpec{"1.0.2.0/23", "eth0", "192.168.1.1"}     // kept off the tunnel
	already = routeSpec{"203.0.113.0/24", "eth0", "192.168.1.1"} // wanted, and there before any run
	wanted  = []routeSpec{chinaA, chinaB, already}
)

// A run that is killed reverts nothing. The next run finds its routes in the
// journal, removes them before it installs its own, and after a clean exit the
// table is what it was before either run -- with what was there before both
// still there.
func TestRoutesLeftByAKilledRunAreRemovedByTheNext(t *testing.T) {
	table := fakeTable{lan: true, already: true}
	j := &routeJournal{Path: filepath.Join(t.TempDir(), "state", "routes-tun0.json"), Boot: 1000}

	if _, err := installRoutesJournaled(j, wanted, table.snapshot, table.write); err != nil {
		t.Fatal(err)
	}
	// ...and the run dies here: no revert.
	if !table[chinaA] || !table[chinaB] {
		t.Fatal("the first run installed nothing")
	}
	left, ok := j.load()
	if !ok || len(left) != 2 {
		t.Fatalf("the journal of the killed run holds %v, want the two routes it added (not the one that was there already)", left)
	}

	// Without the journal the next run takes those two for someone else's.
	plain := fakeTable{}
	for r := range table {
		plain[r] = true
	}
	revert, err := installRoutes(wanted, plain.snapshot, plain.write)
	if err != nil {
		t.Fatal(err)
	}
	revert()
	if !plain[chinaA] || !plain[chinaB] {
		t.Fatal("a run without a journal removed the killed run's routes: this test's premise is gone")
	}

	revert, err = installRoutesJournaled(j, wanted, table.snapshot, table.write)
	if err != nil {
		t.Fatal(err)
	}
	if !table[chinaA] || !table[chinaB] || !table[already] {
		t.Fatal("the second run's routes are not all in place")
	}
	revert()
	if len(table) != 2 || !table[lan] || !table[already] {
		t.Fatalf("after the second run's clean exit the table is %v, want what was there before either run", table)
	}
	if _, err := os.Stat(j.Path); !os.IsNotExist(err) {
		t.Fatalf("a journal is left after a clean exit: %v", err)
	}
}

// A journal from another boot names routes that boot's end already removed. It
// must not be acted on: routes that match it now were put there by someone else.
func TestJournalFromAnotherBootIsIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes-tun0.json")
	if err := (&routeJournal{Path: path, Boot: 1000}).save([]routeSpec{chinaA}); err != nil {
		t.Fatal(err)
	}
	table := fakeTable{lan: true, chinaA: true} // chinaA is there, and not this program's
	j := &routeJournal{Path: path, Boot: 500000}
	revert, err := installRoutesJournaled(j, []routeSpec{chinaA, chinaB}, table.snapshot, table.write)
	if err != nil {
		t.Fatal(err)
	}
	revert()
	if !table[chinaA] {
		t.Fatal("a route was removed on the word of a journal from another boot")
	}
	if table[chinaB] {
		t.Fatal("the run's own route was not reverted")
	}
	// The same boot read twice may differ by a little (it is computed from the uptime).
	near := &routeJournal{Path: path, Boot: 1000 + bootSlack}
	_ = (&routeJournal{Path: path, Boot: 1000}).save([]routeSpec{chinaA})
	if _, ok := near.load(); !ok {
		t.Fatalf("a journal %d s off was taken for another boot's", bootSlack)
	}
}

// A journal that does not parse is put aside, not obeyed and not fatal.
func TestUnreadableJournalIsPutAside(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes-tun0.json")
	if err := os.WriteFile(path, []byte("{half a jour"), 0o600); err != nil {
		t.Fatal(err)
	}
	table := fakeTable{lan: true}
	revert, err := installRoutesJournaled(&routeJournal{Path: path, Boot: 1000}, []routeSpec{chinaA}, table.snapshot, table.write)
	if err != nil {
		t.Fatal(err)
	}
	if !table[chinaA] {
		t.Fatal("nothing was installed")
	}
	revert()
	if len(table) != 1 {
		t.Fatalf("table after revert: %v", table)
	}
}

func TestJournalName(t *testing.T) {
	for in, want := range map[string]string{"yamabiko0": "yamabiko0", "tun 0/../x": "tun_0_.._x", "r\u00e9seau 2": "r__seau_2"} {
		if got := journalName(in); got != want {
			t.Errorf("journalName(%q) = %q, want %q", in, got, want)
		}
	}
}
