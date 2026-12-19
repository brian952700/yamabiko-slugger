// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// What nft 1.0.6 listed on the client host during a run, cut to two tunnels.
const listing = `{"nftables": [{"metainfo": {"version": "1.0.6", "release_name": "Lester Gooch #5", "json_schema_version": 1}}, {"table": {"family": "inet", "name": "tsu_pb", "handle": 37}}, {"chain": {"family": "inet", "table": "tsu_pb", "name": "out", "handle": 1, "type": "filter", "hook": "output", "prio": 0, "policy": "accept"}}, {"chain": {"family": "inet", "table": "tsu_pb", "name": "in", "handle": 2, "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}}, {"rule": {"family": "inet", "table": "tsu_pb", "chain": "out", "handle": 3, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "203.0.113.7"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 39540}}, {"counter": {"packets": 2820, "bytes": 1335243}}]}}, {"rule": {"family": "inet", "table": "tsu_pb", "chain": "out", "handle": 5, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "203.0.113.7"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 39541}}, {"counter": {"packets": 36, "bytes": 7791}}]}}, {"rule": {"family": "inet", "table": "tsu_pb", "chain": "in", "handle": 4, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "203.0.113.7"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "sport"}}, "right": 39540}}, {"counter": {"packets": 2808, "bytes": 1339468}}]}}, {"rule": {"family": "inet", "table": "tsu_pb", "chain": "in", "handle": 6, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "203.0.113.7"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "sport"}}, "right": 39541}}, {"counter": {"packets": 71, "bytes": 33199}}]}}]}`

func TestTheCountersAreReadFromNftsListing(t *testing.T) {
	got, err := counters([]byte(listing))
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]wire{
		39540: {2820, 1335243, 2808, 1339468},
		39541: {36, 7791, 71, 33199},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if _, err := counters([]byte("Error: No such file or directory")); err == nil {
		t.Error("what is no listing was read as one")
	}
}

func aRow(arm string, sent, lost int64, p50 float64, wireBytes int64) row {
	r := row{Arm: arm, Profile: profile{200, 400, 30}, Wire: &wire{OutBytes: wireBytes}}
	r.probe = probe{Size: 400, Sent: sent, Lost: lost, LatP50: p50, LatP95: p50 + 10, LatP99: p50 + 20}
	r.Probe, _ = json.Marshal(r.probe)
	return r
}

func TestAnArmIsSummedOverItsRoundsAndHeldAgainstThePlainOne(t *testing.T) {
	rows := []row{
		aRow("plain", 1000, 100, 220, 480000), aRow("fec", 1000, 2, 210, 590000),
		aRow("plain", 1000, 140, 240, 480000), aRow("fec", 1000, 4, 230, 590000),
		aRow("plain", 1000, 60, 230, 480000),
	}
	sum := summarise(rows, []string{"plain", "fec", "quic"})
	near := func(got *float64, want float64) bool { return got != nil && math.Abs(*got-want) < 1e-9 }
	p, f, q := sum["plain"], sum["fec"], sum["quic"]
	if p.rounds != 3 || p.sent != 3000 || p.lost != 300 || !near(p.loss, 10) || !near(p.p50, 230) || !near(p.wirePerApp, 1.2) {
		t.Errorf("plain: %+v", p)
	}
	if f.rounds != 2 || !near(f.loss, 0.3) || !near(f.p50, 220) || !near(f.p99, 240) || !near(f.wirePerApp, 1.475) || !near(f.lossVsBase, 0.03) {
		t.Errorf("fec: %+v", f)
	}
	if q.rounds != 0 || q.loss != nil || q.p50 != nil || q.wirePerApp != nil || q.lossVsBase != nil {
		t.Errorf("an arm with no rounds: %+v", q)
	}
}

func TestThePreviousRunIsTheLatestWithTheSameLoadAndArms(t *testing.T) {
	dir := t.TempDir()
	put := func(name string, rows ...row) {
		var b []byte
		for _, r := range rows {
			line, _ := json.Marshal(r)
			b = append(append(b, line...), '\n')
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	other := aRow("plain", 10, 0, 1, 1)
	other.Profile.Rate = 50
	put("20260101T000000Z-a.jsonl", aRow("plain", 10, 1, 1, 1), aRow("fec", 10, 0, 1, 1))
	put("20260102T000000Z-b.jsonl", aRow("fec", 10, 0, 1, 1), aRow("plain", 10, 2, 1, 1))
	put("20260103T000000Z-c.jsonl", aRow("plain", 10, 3, 1, 1))      // other arms
	put("20260104T000000Z-d.jsonl", other, aRow("fec", 10, 0, 1, 1)) // another load
	put("20260105T000000Z-e.jsonl", aRow("plain", 10, 5, 1, 1), aRow("fec", 10, 0, 1, 1))
	name, rows := previous(dir, profile{200, 400, 30}, []string{"plain", "fec"}, filepath.Join(dir, "20260105T000000Z-e.jsonl"))
	if name != "20260102T000000Z-b.jsonl" || len(rows) != 2 || rows[1].probe.Lost != 2 {
		t.Errorf("previous run: %q with %d rows", name, len(rows))
	}
}
