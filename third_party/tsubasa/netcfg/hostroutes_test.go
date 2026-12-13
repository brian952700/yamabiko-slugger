// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// hostTable is a routing table: what is in it, and every add and delete made.
type hostTable struct {
	routes map[routeSpec]bool
	ops    []string
	fail   bool
}

func (f *hostTable) add(r routeSpec) (bool, error) {
	f.ops = append(f.ops, "add "+r.prefix+" "+r.iface+" "+r.gateway)
	if f.fail {
		return false, errors.New("refused")
	}
	if f.routes[r] {
		return true, nil
	}
	f.routes[r] = true
	return false, nil
}

func (f *hostTable) del(r routeSpec) error {
	f.ops = append(f.ops, "del "+r.prefix+" "+r.iface+" "+r.gateway)
	delete(f.routes, r)
	return nil
}

func (f *hostTable) snapshot() (map[routeSpec]bool, error) {
	out := map[routeSpec]bool{}
	for r := range f.routes {
		out[r] = true
	}
	return out, nil
}

var (
	tunSpec    = routeSpec{iface: "tun0"}
	directSpec = routeSpec{iface: "eth0", gateway: "192.0.2.1"}
)

func hostRig(t *testing.T, table *hostTable, path string, boot int64) *HostRoutes {
	t.Helper()
	j := openHostJournal(path, boot, table.snapshot, table.del)
	if j == nil {
		t.Fatal("no journal")
	}
	t.Cleanup(func() { // a run that was "killed" leaves it open
		if j.f != nil {
			_ = j.f.Close()
		}
	})
	return newHostRoutes(tunSpec, directSpec, table.add, table.del, j)
}

func TestHostRoutesSetClearAndOwnOnlyTheirOwn(t *testing.T) {
	table := &hostTable{routes: map[routeSpec]bool{}}
	h := hostRig(t, table, filepath.Join(t.TempDir(), "hosts.log"), 100)
	a, b := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("198.51.100.2")
	if err := h.Set(a, false); err != nil {
		t.Fatal(err)
	}
	if err := h.Set(b, true); err != nil {
		t.Fatal(err)
	}
	if err := h.Set(b, true); err != nil { // the same again: nothing to do
		t.Fatal(err)
	}
	want := []string{"add 203.0.113.1/32 eth0 192.0.2.1", "add 198.51.100.2/32 tun0 "}
	if !reflect.DeepEqual(table.ops, want) {
		t.Fatalf("ops %q, want %q", table.ops, want)
	}
	// The other way round: the old route goes before the new one comes.
	table.ops = nil
	if err := h.Set(a, true); err != nil {
		t.Fatal(err)
	}
	want = []string{"del 203.0.113.1/32 eth0 192.0.2.1", "add 203.0.113.1/32 tun0 "}
	if !reflect.DeepEqual(table.ops, want) {
		t.Fatalf("ops %q, want %q", table.ops, want)
	}
	// A route someone else made is left alone, said so, and not taken out.
	c := netip.MustParseAddr("203.0.113.3")
	theirs := routeSpec{"203.0.113.3/32", "eth0", "192.0.2.1"}
	table.routes[theirs] = true
	table.ops = nil
	if err := h.Set(c, false); err == nil || !errors.Is(err, errHostRouteTaken) {
		t.Fatalf("Set over a route that is not ours: %v", err)
	}
	if err := h.Clear(c); err != nil {
		t.Fatal(err)
	}
	h.Close()
	if !table.routes[theirs] {
		t.Fatal("a route that was not ours was taken out")
	}
	if len(table.routes) != 1 {
		t.Fatalf("left behind: %v", table.routes)
	}
	for _, op := range table.ops {
		if strings.HasPrefix(op, "del 203.0.113.3") {
			t.Fatalf("deleted a route that was not ours: %q", table.ops)
		}
	}
	if h.Len() != 0 {
		t.Fatalf("Len = %d after Close", h.Len())
	}
	if err := h.Set(netip.MustParseAddr("2001:db8::1"), true); err == nil {
		t.Fatal("an IPv6 address was routed")
	}
}

// Killed with routes outside the tunnel made: the next run takes out those
// that are still there, and nothing else.
func TestHostRoutesLeftByAKilledRunAreRemoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts.log")
	table := &hostTable{routes: map[routeSpec]bool{}}
	h := hostRig(t, table, path, 100)
	for _, s := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		if err := h.Set(netip.MustParseAddr(s), false); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.Set(netip.MustParseAddr("198.51.100.9"), true); err != nil { // through the tunnel: never journaled
		t.Fatal(err)
	}
	if err := h.Clear(netip.MustParseAddr("203.0.113.2")); err != nil {
		t.Fatal(err)
	}
	// One of them someone took out by hand meanwhile; another route was added
	// that is not in the journal at all.
	delete(table.routes, routeSpec{"203.0.113.3/32", "eth0", "192.0.2.1"})
	other := routeSpec{"203.0.113.50/32", "eth0", "192.0.2.1"}
	table.routes[other] = true
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "198.51.100.9") {
		t.Fatalf("a route through the tunnel is in the journal:\n%s", b)
	}
	// The run is killed here: no Close, and its files closed by the system.
	// A line half written at the end.
	_ = h.journal.f.Close()
	h.journal.f = nil
	if f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		_, _ = f.WriteString("+203.0.113.7/32 eth0")
		_ = f.Close()
	}
	table.ops = nil
	h2 := hostRig(t, table, path, 130) // the same boot, read a little differently
	want := []string{"del 203.0.113.1/32 eth0 192.0.2.1"}
	if !reflect.DeepEqual(table.ops, want) {
		t.Fatalf("recovery %q, want %q", table.ops, want)
	}
	if !table.routes[other] {
		t.Fatal("a route the journal does not name was taken out")
	}
	// The journal now names nothing.
	if left := readHostJournal(path, 130); len(left) != 0 {
		t.Fatalf("the new journal holds %v", left)
	}
	h2.Close()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the journal is still there after a clean close: %v", err)
	}

	// A journal from another boot names routes that boot took with it.
	table2 := &hostTable{routes: map[routeSpec]bool{}}
	h3 := hostRig(t, table2, path, 100)
	if err := h3.Set(netip.MustParseAddr("203.0.113.1"), false); err != nil {
		t.Fatal(err)
	}
	table2.ops = nil
	hostRig(t, table2, path, 100+bootSlack+1)
	if len(table2.ops) != 0 {
		t.Fatalf("a journal from another boot was acted on: %q", table2.ops)
	}
}

// A run that makes and takes out many routes does not grow its journal
// without end, and the journal still names exactly the routes there are.
func TestHostJournalStaysSmall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts.log")
	table := &hostTable{routes: map[routeSpec]bool{}}
	h := hostRig(t, table, path, 100)
	keep := netip.MustParseAddr("198.51.100.1")
	if err := h.Set(keep, false); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5000; i++ {
		a := netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)})
		if err := h.Set(a, false); err != nil {
			t.Fatal(err)
		}
		if err := h.Clear(a); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(string(b), "\n"); lines > 1100 {
		t.Fatalf("the journal is %d lines for one route", lines)
	}
	left := readHostJournal(path, 100)
	if len(left) != 1 || left[0] != (routeSpec{"198.51.100.1/32", "eth0", "192.0.2.1"}) {
		t.Fatalf("the journal holds %v", left)
	}
}

func TestHostRouteThatFailsIsNotKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts.log")
	table := &hostTable{routes: map[routeSpec]bool{}, fail: true}
	h := hostRig(t, table, path, 100)
	if err := h.Set(netip.MustParseAddr("203.0.113.1"), false); err == nil {
		t.Fatal("a route that was refused reported made")
	}
	if h.Len() != 0 || len(readHostJournal(path, 100)) != 0 {
		t.Fatalf("a refused route is kept: %d, journal %v", h.Len(), readHostJournal(path, 100))
	}
}
