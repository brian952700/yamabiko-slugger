// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import "testing"

// An end asked to rest goes on repairing what it sends much of, in
// generations as wide as a flush interval fills with one repair each, and
// sends plain what it sends little of. The packet lost from a wide generation
// is rebuilt from its repair. An end let to widen and not asked to rest does
// the same with what it sends much of, and keeps the repairs of the rest.
func TestAnEndAskedToRestRepairsWhatItSendsMuchOf(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(16, 1)
	srv.EnableFEC(16, 1)
	interval := func(n int) [][]byte { // what the client puts on the wire for n datagrams and the flush that ends their interval
		t.Helper()
		var wires [][]byte
		for i := 0; i < n; i++ {
			w, err := cli.Encode(make([]byte, 600))
			if err != nil {
				t.Fatal(err)
			}
			wires = append(wires, w...)
		}
		return append(wires, cli.Flush()...)
	}
	if n := len(interval(200)); n != 213 {
		t.Fatalf("not asked to rest: 200 datagrams went as %d packets, want 213 (a repair to every 16)", n)
	}
	if _, err := cli.Decode(srv.EncodeFecRest(1)); err != nil || !cli.Resting() {
		t.Fatalf("the client did not take the word to rest (%v)", err)
	}
	interval(200) // the measure of what it sends is of the intervals before
	for i := 0; i < 3; i++ {
		if n := len(interval(200)); n != 202 {
			t.Fatalf("at rest and sending much: 200 datagrams went as %d packets, want 202 (generations of 128 and 72, a repair each)", n)
		}
	}

	wires := interval(200)
	delivered := 0
	for i, w := range wires {
		if i == 40 {
			continue // lost on the way
		}
		evs, err := srv.Decode(w)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range evs {
			if ev.Type == EventData {
				delivered++
			}
		}
	}
	if delivered != 200 || srv.Rebuilt() != 1 {
		t.Fatalf("one packet of a wide generation lost: %d of 200 datagrams delivered, %d rebuilt", delivered, srv.Rebuilt())
	}

	for i := 0; i < 20; i++ {
		interval(5)
	}
	if n := len(interval(5)); n != 5 {
		t.Fatalf("at rest and sending little: 5 datagrams went as %d packets", n)
	}
	// Let to widen and not asked to rest: the little it sends keeps its repairs.
	if _, err := cli.Decode(srv.EncodeFecWide(1, 0)); err != nil || cli.Resting() {
		t.Fatalf("the client did not take the word that the rest is over (%v)", err)
	}
	if n := len(interval(5)); n != 6 {
		t.Fatalf("let to widen and sending little: 5 datagrams went as %d packets, want 6", n)
	}
	interval(200)
	if n := len(interval(200)); n != 202 {
		t.Fatalf("let to widen and sending much: 200 datagrams went as %d packets, want 202", n)
	}
	if _, err := cli.Decode(srv.EncodeFecCfg(1, 0)); err != nil {
		t.Fatal(err)
	}
	if n := len(interval(200)); n != 213 {
		t.Fatalf("no longer let to widen: 200 datagrams went as %d packets, want 213", n)
	}
}
