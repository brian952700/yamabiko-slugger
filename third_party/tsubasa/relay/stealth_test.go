// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
)

func TestObfsQUICAndDTLS(t *testing.T) {
	psk := bytes.Repeat([]byte{0x5a}, crypto.PSKSize)
	q := obfs.New(psk, obfs.ModeQUIC)
	d := obfs.New(psk, obfs.ModeDTLS)

	pkt1 := append([]byte{0x12, 0x34, 0x56, 0x78}, bytes.Repeat([]byte{0xaa}, 40)...)
	pkt2 := append([]byte{0x12, 0x34, 0x56, 0x78}, bytes.Repeat([]byte{0xbb}, 40)...)
	w1 := q.Wrap(pkt1)
	w2 := q.Wrap(pkt2)

	if w1[0]&0xC0 != 0x40 || w2[0]&0xC0 != 0x40 {
		t.Fatalf("QUIC short header bits invalid: %02x %02x", w1[0], w2[0])
	}
	if !bytes.Equal(w1[1:5], w2[1:5]) {
		t.Fatalf("QUIC DCID not stable within session: %x vs %x", w1[1:5], w2[1:5])
	}
	if bytes.Equal(w1[1:5], pkt1[0:4]) {
		t.Fatal("QUIC DCID leaked raw session ID")
	}
	out, err := d.Unwrap(w1)
	if err != nil || !bytes.Equal(out, pkt1) {
		t.Fatalf("unwrap QUIC failed: %v", err)
	}
	sid, ok := d.PeekSID(w1)
	if !ok || sid != 0x12345678 {
		t.Fatalf("PeekSID got %x (%v), want 12345678", sid, ok)
	}

	wd := d.Wrap(pkt1)
	if wd[0] != 0x17 || wd[1] != 0xfe || wd[2] != 0xfd {
		t.Fatalf("DTLS prefix got %x, want 17fefd", wd[:3])
	}
	out2, err := q.Unwrap(wd)
	if err != nil || !bytes.Equal(out2, pkt1) {
		t.Fatalf("unwrap DTLS failed: %v", err)
	}
}

func TestStreamServerHTTPMasquerade(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Masq", "ok")
		_, _ = io.WriteString(w, "hello-real-site")
	}))
	defer upstream.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cfg := probeCfg()
	cfg.TCPMasquerade = upstream.URL
	srv := NewStreamServer(ln, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Run(ctx) }()

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + ln.Addr().String() + "/test")
	if err != nil {
		t.Fatalf("HTTP probe failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "hello-real-site" || resp.Header.Get("X-Masq") != "ok" {
		t.Fatalf("unexpected masquerade response: status=%d hdr=%q body=%q", resp.StatusCode, resp.Header.Get("X-Masq"), string(body))
	}
}
