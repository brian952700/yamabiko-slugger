// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"reflect"
	"testing"
	"time"
)

// The probe is the ground truth every later measurement is compared against, so
// its own accounting is checked against a delivery pattern chosen in advance.
func TestStatsAgainstAKnownDeliveryPattern(t *testing.T) {
	st := newStats(200)
	lost := map[uint64]bool{3: true, 4: true, 5: true, 10: true, 150: true}
	late := uint64(40) // arrives after 140, i.e. 100 packets out of place
	for seq := uint64(0); seq < 200; seq++ {
		if lost[seq] || seq == late {
			continue
		}
		st.recv(seq, int64(time.Millisecond))
		if seq == 140 {
			st.recv(late, int64(time.Millisecond))
		}
	}
	st.recv(7, int64(time.Millisecond)) // a duplicate
	r := st.result(200, 0, 1000, 100, time.Second)

	if r.Lost != 5 || r.Received != 195 {
		t.Fatalf("lost/received = %d/%d, want 5/195", r.Lost, r.Received)
	}
	if want := (map[string]int64{"1": 2, "3": 1}); !reflect.DeepEqual(r.Bursts, want) {
		t.Fatalf("bursts = %v, want %v", r.Bursts, want)
	}
	if r.Duplicates != 1 {
		t.Fatalf("duplicates = %d, want 1", r.Duplicates)
	}
	if r.OutOfOrder != 1 || r.MaxReorder != 100 {
		t.Fatalf("out-of-order/max depth = %d/%d, want 1/100", r.OutOfOrder, r.MaxReorder)
	}
	if r.Reorder64 != 1 || r.Reorder256 != 0 {
		t.Fatalf("reordered >=64/>=256 = %d/%d, want 1/0", r.Reorder64, r.Reorder256)
	}
}

// A sequence beyond the pre-sized bitmap must grow it, not panic or be dropped.
func TestStatsGrowsPastItsInitialSize(t *testing.T) {
	st := newStats(10)
	for seq := uint64(0); seq < 5000; seq++ {
		st.recv(seq, 1)
	}
	if r := st.result(5000, 0, 1, 20, time.Second); r.Lost != 0 || r.Received != 5000 {
		t.Fatalf("lost/received = %d/%d, want 0/5000", r.Lost, r.Received)
	}
}
