// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package metrics serves a tsubasa client's measured path quality over HTTP, for
// observability. It exposes a human-readable JSON snapshot at / and Prometheus
// text at /metrics, plus /healthz. Zero external deps (stdlib net/http).
package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/relay"
)

// Serve starts the metrics HTTP server on addr (e.g. "127.0.0.1:9300"), sourcing
// data from statsFn (required) and hopsFn (optional, may be nil). It returns a
// stop func that shuts the server down. The listener is bound synchronously so a
// bad addr fails fast.
func Serve(addr string, statsFn func() relay.Stats, hopsFn func() []link.HopStatus) (func(), error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte(prometheus(statsFn(), hops(hopsFn))))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(jsonSnapshot(statsFn(), hops(hopsFn)))
	})
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("metrics: server stopped: %v", err)
		}
	}()
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}, nil
}

// Prometheus renders a stats snapshot in Prometheus text exposition format, for
// callers that mount their own HTTP server (e.g. yamabiko's control plane).
func Prometheus(s relay.Stats, hs []link.HopStatus) string { return prometheus(s, hs) }

// Snapshot returns a JSON-marshalable view of a stats snapshot (incl. per-hop).
func Snapshot(s relay.Stats, hs []link.HopStatus) any { return jsonSnapshot(s, hs) }

func hops(fn func() []link.HopStatus) []link.HopStatus {
	if fn == nil {
		return nil
	}
	return fn()
}

type hopJSON struct {
	Hop       int     `json:"hop"`
	MinRTTms  float64 `json:"min_rtt_ms"`
	LossPct   float64 `json:"loss_pct"`
	BtlBwMbps float64 `json:"btlbw_mbps"`
	WinLo     int     `json:"window_lo"`
	WinHi     int     `json:"window_hi"`
}

type snapshot struct {
	RTTms     float64   `json:"rtt_ms"`
	MinRTTms  float64   `json:"min_rtt_ms"`
	BtlBwMbps float64   `json:"btlbw_mbps"`
	LossPct   float64   `json:"loss_pct"`
	WindowLo  int       `json:"window_lo"`
	WindowHi  int       `json:"window_hi"`
	MaxWire   int       `json:"max_wire"`
	Delivered uint64    `json:"delivered"`
	Recovered uint64    `json:"recovered"`
	BytesUp   uint64    `json:"bytes_up"`
	BytesDown uint64    `json:"bytes_down"`
	Secured   bool      `json:"secured"`
	Hops      []hopJSON `json:"hops,omitempty"`
}

func ms(d time.Duration) float64       { return float64(d) / float64(time.Millisecond) }
func mbps(bytesPerSec float64) float64 { return bytesPerSec * 8 / 1e6 }

func jsonSnapshot(s relay.Stats, hs []link.HopStatus) snapshot {
	out := snapshot{
		RTTms: ms(s.LastRTT), MinRTTms: ms(s.MinRTT), BtlBwMbps: mbps(s.BtlBw),
		LossPct: s.Loss * 100, WindowLo: s.Window.Lo, WindowHi: s.Window.Hi,
		MaxWire: s.MaxWire, Delivered: s.Delivered, Recovered: s.Recovered,
		BytesUp: s.BytesUp, BytesDown: s.BytesDown, Secured: s.Secured,
	}
	for _, h := range hs {
		out.Hops = append(out.Hops, hopJSON{
			Hop: h.Hop, MinRTTms: ms(h.MinRTT), LossPct: h.Loss * 100,
			BtlBwMbps: mbps(h.BtlBw), WinLo: h.Win.Lo, WinHi: h.Win.Hi,
		})
	}
	return out
}

// prometheus renders the snapshot as Prometheus text exposition format.
func prometheus(s relay.Stats, hs []link.HopStatus) string {
	var b strings.Builder
	g := func(name, help string, v float64) {
		b.WriteString("# HELP tsubasa_" + name + " " + help + "\n")
		b.WriteString("# TYPE tsubasa_" + name + " gauge\n")
		b.WriteString("tsubasa_" + name + " " + strconv.FormatFloat(v, 'f', -1, 64) + "\n")
	}
	g("rtt_ms", "last measured RTT in milliseconds", ms(s.LastRTT))
	g("min_rtt_ms", "minimum observed RTT in milliseconds", ms(s.MinRTT))
	g("btlbw_mbps", "estimated bottleneck bandwidth in Mbit/s", mbps(s.BtlBw))
	g("loss_ratio", "channel loss ratio 0..1 (after FEC: residual)", s.Loss)
	g("max_wire", "current max wire payload bytes", float64(s.MaxWire))
	g("window_lo", "drop window low edge (wire bytes)", float64(s.Window.Lo))
	g("window_hi", "drop window high edge (wire bytes)", float64(s.Window.Hi))
	// counters
	b.WriteString("# TYPE tsubasa_delivered_total counter\ntsubasa_delivered_total " + strconv.FormatUint(s.Delivered, 10) + "\n")
	b.WriteString("# TYPE tsubasa_recovered_total counter\ntsubasa_recovered_total " + strconv.FormatUint(s.Recovered, 10) + "\n")
	b.WriteString("# HELP tsubasa_app_bytes_total the application's bytes through the tunnel\n# TYPE tsubasa_app_bytes_total counter\n")
	b.WriteString(`tsubasa_app_bytes_total{direction="up"} ` + strconv.FormatUint(s.BytesUp, 10) + "\n")
	b.WriteString(`tsubasa_app_bytes_total{direction="down"} ` + strconv.FormatUint(s.BytesDown, 10) + "\n")
	for _, h := range hs {
		lbl := `{hop="` + strconv.Itoa(h.Hop) + `"}`
		b.WriteString("tsubasa_hop_min_rtt_ms" + lbl + " " + strconv.FormatFloat(ms(h.MinRTT), 'f', -1, 64) + "\n")
		b.WriteString("tsubasa_hop_loss_ratio" + lbl + " " + strconv.FormatFloat(h.Loss, 'f', -1, 64) + "\n")
		b.WriteString("tsubasa_hop_btlbw_mbps" + lbl + " " + strconv.FormatFloat(mbps(h.BtlBw), 'f', -1, 64) + "\n")
	}
	return b.String()
}
