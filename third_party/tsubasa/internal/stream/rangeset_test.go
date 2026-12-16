// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"math/rand"
	"testing"
)

// The set against a plain map of members, under random adds and removes.
func TestRangeSetAgainstAMap(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 200; round++ {
		var s rangeSet
		m := map[uint64]bool{}
		for op := 0; op < 60; op++ {
			a := uint64(rng.Intn(100))
			b := a + uint64(rng.Intn(15))
			if rng.Intn(3) == 0 {
				s.remove(a, b)
				for v := a; v < b; v++ {
					delete(m, v)
				}
			} else {
				s.add(a, b)
				for v := a; v < b; v++ {
					m[v] = true
				}
			}
			for v := uint64(0); v < 120; v++ {
				if s.contains(v) != m[v] {
					t.Fatalf("round %d op %d: contains(%d) = %v, want %v; set %v", round, op, v, s.contains(v), m[v], s.r)
				}
			}
			if s.size() != uint64(len(m)) {
				t.Fatalf("size %d, want %d", s.size(), len(m))
			}
			for i := 1; i < len(s.r); i++ {
				if s.r[i-1].end >= s.r[i].start {
					t.Fatalf("ranges touch or overlap: %v", s.r)
				}
			}
		}
	}
}

func TestRangeSetCoversAndPrefix(t *testing.T) {
	var s rangeSet
	s.add(10, 20)
	s.add(30, 40)
	if !s.covers(12, 18) || s.covers(15, 25) || !s.covers(5, 5) {
		t.Fatal("covers wrong")
	}
	if s.prefixEnd(10) != 20 || s.prefixEnd(25) != 25 || s.prefixEnd(35) != 40 {
		t.Fatal("prefixEnd wrong")
	}
	s.add(20, 30)
	if s.prefixEnd(10) != 40 || len(s.r) != 1 {
		t.Fatalf("adjacent ranges not merged: %v", s.r)
	}
	s.keepNewest(1)
	s.add(50, 60)
	s.keepNewest(1)
	if f, _ := s.first(); f.start != 50 {
		t.Fatalf("keepNewest kept %v", s.r)
	}
}

// Every method against a plain map of members, on sets of many ranges: what
// loss makes of them.
func TestRangeSetEveryMethodAgainstAMap(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	const width = 600
	for round := 0; round < 60; round++ {
		var s rangeSet
		m := map[uint64]bool{}
		in := func(a, b uint64) (all, some bool) {
			all = true
			for v := a; v < b; v++ {
				if m[v] {
					some = true
				} else {
					all = false
				}
			}
			return all, some
		}
		for op := 0; op < 400; op++ {
			a := uint64(rng.Intn(width))
			b := a + uint64(rng.Intn(6))
			switch rng.Intn(10) {
			case 0, 1, 2:
				s.remove(a, b)
				for v := a; v < b; v++ {
					delete(m, v)
				}
			case 3: // from the front, as the bytes sent again are taken
				if f, ok := s.first(); ok {
					s.remove(f.start, f.start+1+uint64(rng.Intn(3)))
					for v := f.start; v < f.start+3; v++ {
						if !s.contains(v) {
							delete(m, v)
						}
					}
				}
			case 4:
				if rng.Intn(8) == 0 {
					s.trimBelow(a)
					for v := uint64(0); v < a; v++ {
						delete(m, v)
					}
				}
			default:
				s.add(a, b)
				for v := a; v < b; v++ {
					m[v] = true
				}
			}
			if s.size() != uint64(len(m)) {
				t.Fatalf("round %d op %d: size %d, want %d", round, op, s.size(), len(m))
			}
			for i := range s.r {
				if s.r[i].start >= s.r[i].end || (i > 0 && s.r[i-1].end >= s.r[i].start) {
					t.Fatalf("round %d op %d: ranges empty, touching or out of order: %v", round, op, s.r)
				}
			}
			for probe := 0; probe < 25; probe++ {
				x := uint64(rng.Intn(width + 10))
				y := x + uint64(rng.Intn(12))
				if s.contains(x) != m[x] {
					t.Fatalf("round %d op %d: contains(%d) = %v", round, op, x, s.contains(x))
				}
				all, some := in(x, y)
				if s.covers(x, y) != all {
					t.Fatalf("round %d op %d: covers(%d, %d) = %v, want %v; %v", round, op, x, y, s.covers(x, y), all, s.r)
				}
				want := x
				for m[want] {
					want++
				}
				if got := s.prefixEnd(x); got != want {
					t.Fatalf("round %d op %d: prefixEnd(%d) = %d, want %d", round, op, x, got, want)
				}
				over := s.overlapping(x, y)
				if (len(over) > 0) != some {
					t.Fatalf("round %d op %d: overlapping(%d, %d) = %v, members there: %v", round, op, x, y, over, some)
				}
				for _, o := range over {
					if o.end <= x || o.start >= y {
						t.Fatalf("round %d op %d: overlapping(%d, %d) gave %v", round, op, x, y, o)
					}
				}
			}
			if f, ok := s.first(); ok != (len(m) > 0) || (ok && (!m[f.start] || (f.start > 0 && m[f.start-1]))) {
				t.Fatalf("round %d op %d: first = %v %v", round, op, f, ok)
			}
		}
		keep := 1 + rng.Intn(5)
		before := append([]span(nil), s.r...)
		s.keepNewest(keep)
		if len(before) > keep {
			before = before[len(before)-keep:]
		}
		var n uint64
		for i, x := range before {
			if s.r[i] != x {
				t.Fatalf("keepNewest(%d) kept %v, want %v", keep, s.r, before)
			}
			n += x.end - x.start
		}
		if len(s.r) != len(before) || s.size() != n {
			t.Fatalf("keepNewest(%d): %d ranges of size %d, want %d of %d", keep, len(s.r), s.size(), len(before), n)
		}
	}
}
