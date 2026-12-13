package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestDefaultConfigIsEmptyAndShareURIRoundTrip(t *testing.T) {
	cfg := defaultAppConfig()
	if len(cfg.Nodes) != 0 || cfg.ActiveID != "" {
		t.Fatalf("expected zero preloaded nodes for clean distribution, got %+v", cfg)
	}
	if cfg.DeviceTunAddr == "" {
		t.Fatalf("expected auto-allocated DeviceTunAddr, got empty")
	}

	tpl := defaultNodeTemplate()
	if tpl.Server != "" || tpl.Password != "" || tpl.TCPSNI != "" || tpl.TunAddr != "" {
		t.Fatalf("template must not contain hardcoded server/password/sni/tun_addr: %+v", tpl)
	}
	if tpl.ObfsPrefix != "quic" || tpl.PortHop != "15000-15999" || tpl.TunMTU != 1280 {
		t.Fatalf("unexpected node template defaults: %+v", tpl)
	}

	sample := tpl
	sample.Name = "demo-node"
	sample.Server = "198.51.100.1:15300"
	sample.Password = "test-only-psk-123456"
	sample.TCPSNI = "vpn.example.com"

	uri := buildShareURI(sample)
	parsed, err := parseImportInput(uri, "")
	if err != nil {
		t.Fatalf("parseImportInput(%q) failed: %v", uri, err)
	}
	if parsed.Server != sample.Server || parsed.Password != sample.Password || parsed.ObfsPrefix != "quic" || !parsed.ObfsEnabled || parsed.TCPSNI != "vpn.example.com" || parsed.Name != "demo-node" {
		t.Fatalf("round-trip mismatch: got %+v", parsed)
	}

	plain, err := parseImportInput("tsubasa://test-only-psk@198.51.100.2:15300?obfs=none&hop=off#plain", "")
	if err != nil {
		t.Fatalf("parseImportInput(obfs=none) failed: %v", err)
	}
	if !plain.ObfsEnabled || plain.ObfsPrefix != "none" || plain.PortHop != "" {
		t.Fatalf("unexpected obfs=none/hop=off parse: %+v", plain)
	}
}

func TestBackendCreateSelectDeleteFromEmpty(t *testing.T) {
	b := &Backend{
		cfg:      defaultAppConfig(),
		cfgPath:  filepath.Join(t.TempDir(), "config.json"),
		pskCache: make(map[string]string),
	}
	h := b.handler()

	// Manual save from zero nodes should succeed and fill defaults.
	body, _ := json.Marshal(map[string]any{
		"name":     "edge-1",
		"server":   "198.51.100.10:15300",
		"password": "secret-password",
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/nodes/save", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("save failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(b.cfg.Nodes) != 1 || b.cfg.ActiveID == "" || b.cfg.Nodes[0].TunMTU != 1280 {
		t.Fatalf("unexpected state after save: %+v", b.cfg)
	}

	// Deleting the only node should leave a clean empty list.
	delBody, _ := json.Marshal(map[string]any{"id": b.cfg.ActiveID})
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/nodes/delete", bytes.NewReader(delBody)))
	if rec2.Code != http.StatusOK {
		t.Fatalf("delete failed: status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	if len(b.cfg.Nodes) != 0 || b.cfg.ActiveID != "" {
		t.Fatalf("expected empty config after delete, got %+v", b.cfg)
	}
}
