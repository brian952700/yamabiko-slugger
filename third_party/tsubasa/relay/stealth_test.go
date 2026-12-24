// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
	"github.com/AFK-in-RL/tsubasa/streamconn"
)

func TestStealth(t *testing.T) {
	t.Run("ObfsQUICAndDTLS", TestObfsQUICAndDTLS)
	t.Run("StreamServerHTTPMasquerade", TestStreamServerHTTPMasquerade)
	t.Run("StreamServerMasqueradeConcurrencyCap", TestStreamServerMasqueradeConcurrencyCap)
	t.Run("ConfigAcceptsQUICAndDTLS", func(t *testing.T) {
		for _, pfx := range []string{"none", "tls", "quic", "dtls"} {
			cfg := probeCfg()
			cfg.Obfs = true
			cfg.ObfsPrefix = pfx
			if err := cfg.Validate(); err != nil {
				t.Fatalf("ObfsPrefix=%q rejected: %v", pfx, err)
			}
		}
		cfg := probeCfg()
		cfg.Obfs = true
		cfg.ObfsPrefix = "quic"
		if got := cfg.obfsMode(); got != obfs.ModeQUIC {
			t.Fatalf("obfsMode(quic) = %v, want ModeQUIC", got)
		}
		cfg.ObfsPrefix = "dtls"
		if got := cfg.obfsMode(); got != obfs.ModeDTLS {
			t.Fatalf("obfsMode(dtls) = %v, want ModeDTLS", got)
		}
	})
	t.Run("ServerTLSConfigFilesALPN", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "stealth.local"},
			DNSNames:     []string{"stealth.local"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
			t.Fatal(err)
		}
		tlsConf, err := streamconn.ServerTLSConfigFiles(certPath, keyPath)
		if err != nil {
			t.Fatalf("ServerTLSConfigFiles: %v", err)
		}
		if len(tlsConf.NextProtos) != 1 || tlsConf.NextProtos[0] != "http/1.1" {
			t.Fatalf("NextProtos = %v, want [http/1.1]", tlsConf.NextProtos)
		}
		if tlsConf.GetCertificate == nil {
			t.Fatal("GetCertificate callback is nil")
		}
		if cert, err := tlsConf.GetCertificate(nil); err != nil || cert == nil {
			t.Fatalf("GetCertificate() = (%v, %v), want valid cert", cert, err)
		}
	})
}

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

func TestStreamServerMasqueradeConcurrencyCap(t *testing.T) {
	if getMasqueradeProxy("file:///etc/passwd") != nil {
		t.Fatal("getMasqueradeProxy accepted non-http(s) scheme")
	}

	// Verify prefixConn.clamp never allows clearing or extending past hardDeadline.
	hard := time.Now().Add(5 * time.Second)
	pc := &prefixConn{hardDeadline: hard}
	if got := pc.clamp(time.Time{}); !got.Equal(hard) {
		t.Fatalf("clamp(zero) = %v, want %v", got, hard)
	}
	if got := pc.clamp(hard.Add(time.Minute)); !got.Equal(hard) {
		t.Fatalf("clamp(after) = %v, want %v", got, hard)
	}
	earlier := hard.Add(-time.Second)
	if got := pc.clamp(earlier); !got.Equal(earlier) {
		t.Fatalf("clamp(earlier) = %v, want %v", got, earlier)
	}

	const capLimit = 2
	testSem := make(chan struct{}, capLimit)
	masqSemMu.Lock()
	origSem := masqueradeSem
	masqueradeSem = testSem
	masqSemMu.Unlock()
	t.Cleanup(func() {
		masqSemMu.Lock()
		masqueradeSem = origSem
		masqSemMu.Unlock()
	})

	entered := make(chan struct{}, capLimit+4)
	release := make(chan struct{})
	var upstreamHits atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		entered <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "ok")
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
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Run(ctx)
	}()
	defer func() {
		cancel()
		<-srvDone
	}()

	url := "http://" + ln.Addr().String() + "/probe"
	var wg sync.WaitGroup
	errs := make(chan error, capLimit)
	for i := 0; i < capLimit; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &http.Client{Timeout: 5 * time.Second}
			resp, err := c.Get(url)
			if err != nil {
				errs <- err
				return
			}
			defer resp.Body.Close()
			_, _ = io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK {
				errs <- io.ErrUnexpectedEOF
			}
		}()
	}

	// Wait until all capLimit slots are actively held in upstream.
	for i := 0; i < capLimit; i++ {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			close(release)
			t.Fatalf("timed out waiting for probe %d to enter upstream", i+1)
		}
	}

	// The next probe must be rejected immediately with 503 without hitting upstream.
	overflowClient := &http.Client{Timeout: 3 * time.Second}
	resp, err := overflowClient.Get(url)
	if err != nil {
		close(release)
		t.Fatalf("overflow probe returned transport error instead of 503: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		close(release)
		t.Fatalf("overflow status = %d, want 503", resp.StatusCode)
	}
	if got := upstreamHits.Load(); got != capLimit {
		close(release)
		t.Fatalf("upstreamHits = %d, want %d (overflow must not reach upstream)", got, capLimit)
	}

	// Release in-flight probes and verify slots are returned so a subsequent probe succeeds.
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("in-flight probe failed: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for len(testSem) != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(testSem) != 0 {
		t.Fatalf("masquerade semaphore not released: len=%d", len(testSem))
	}

	afterClient := &http.Client{Timeout: 3 * time.Second}
	afterResp, err := afterClient.Get(url)
	if err != nil {
		t.Fatalf("post-release probe failed: %v", err)
	}
	body, _ := io.ReadAll(afterResp.Body)
	afterResp.Body.Close()
	if afterResp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("post-release probe got status=%d body=%q, want 200 ok", afterResp.StatusCode, string(body))
	}
}
