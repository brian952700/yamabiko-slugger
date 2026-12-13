// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package metrics

import (
	"strings"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func sampleStats() (relay.Stats, []link.HopStatus) {
	s := relay.Stats{
		LastRTT: 40 * time.Millisecond, MinRTT: 30 * time.Millisecond,
		BtlBw: 12_500_000, // bytes/s -> 100 Mbit/s
		Loss:  0.02, Window: sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452, Delivered: 1000, Recovered: 20,
		BytesUp: 123456, BytesDown: 7890123, Secured: true,
	}
	hs := []link.HopStatus{{
		Hop: 1, MinRTT: 10 * time.Millisecond, Loss: 0.01,
		BtlBw: 12_500_000, Win: sizing.Window{Lo: 312, Hi: 532},
	}}
	return s, hs
}

func TestJSONSnapshot(t *testing.T) {
	s, hs := sampleStats()
	j := jsonSnapshot(s, hs)
	if j.RTTms != 40 || j.MinRTTms != 30 {
		t.Fatalf("rtt %v/%v", j.RTTms, j.MinRTTms)
	}
	if j.BtlBwMbps != 100 {
		t.Fatalf("btlbw %v Mbps (want 100)", j.BtlBwMbps)
	}
	if j.LossPct != 2 {
		t.Fatalf("loss %v%% (want 2)", j.LossPct)
	}
	if j.WindowLo != 312 || j.WindowHi != 532 {
		t.Fatalf("window [%d,%d]", j.WindowLo, j.WindowHi)
	}
	if len(j.Hops) != 1 || j.Hops[0].Hop != 1 || j.Hops[0].MinRTTms != 10 {
		t.Fatalf("hops %#v", j.Hops)
	}
	if j.BytesUp != 123456 || j.BytesDown != 7890123 || !j.Secured {
		t.Fatalf("traffic %d up, %d down, secured %v", j.BytesUp, j.BytesDown, j.Secured)
	}
}

func TestPrometheus(t *testing.T) {
	s, hs := sampleStats()
	p := prometheus(s, hs)
	for _, want := range []string{
		"tsubasa_rtt_ms 40",
		"tsubasa_btlbw_mbps 100",
		"tsubasa_loss_ratio 0.02",
		"tsubasa_window_hi 532",
		"tsubasa_delivered_total 1000",
		"tsubasa_recovered_total 20",
		`tsubasa_app_bytes_total{direction="up"} 123456`,
		`tsubasa_app_bytes_total{direction="down"} 7890123`,
		`tsubasa_hop_min_rtt_ms{hop="1"} 10`,
		"# TYPE tsubasa_rtt_ms gauge",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("prometheus output missing %q\n---\n%s", want, p)
		}
	}
}
