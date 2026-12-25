// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/interop"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/AFK-in-RL/tsubasa/streamconn"
)

func TestV1RejectServerReturnsVersionError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk := bytes.Repeat([]byte{0x42}, crypto.PSKSize)
	port, err := interop.StartV1RejectServer(ctx, psk)
	if err != nil {
		t.Fatal(err)
	}

	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))

	init, err := crypto.NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	obf := obfs.New(psk, obfs.ModeQUIC)
	if _, err := c.Write(obf.Wrap(hello)); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := obf.Unwrap(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	_, err = init.Finish(inner)
	var verr *crypto.VersionError
	if !errors.As(err, &verr) {
		t.Fatalf("Finish err = %v, want *crypto.VersionError", err)
	}
	if verr.PeerMin != 1 || verr.PeerMax != 1 || verr.Min != crypto.MinVersion || verr.Max != crypto.Version {
		t.Fatalf("VersionError = %+v, want peer 1..1 local %d..%d", verr, crypto.MinVersion, crypto.Version)
	}
}

func TestTCPSinkChecksum(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr, err := interop.StartTCPSink(ctx, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))

	payload := bytes.Repeat([]byte("yamabiko-v312-wire-v2!"), 1024)
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	var out [12]byte
	if _, err := io.ReadFull(c, out[:]); err != nil {
		t.Fatal(err)
	}
	gotCount := binary.BigEndian.Uint64(out[0:8])
	gotHash := binary.BigEndian.Uint32(out[8:12])
	h := fnv.New32a()
	_, _ = h.Write(payload)
	if gotCount != uint64(len(payload)) || gotHash != h.Sum32() {
		t.Fatalf("sink got count=%d hash=%#x, want count=%d hash=%#x", gotCount, gotHash, len(payload), h.Sum32())
	}
}

func TestLookQUICV1RejectServerReturnsVersionError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk := bytes.Repeat([]byte{0x42}, crypto.PSKSize)
	port, err := interop.StartLookQUICV1RejectServer(ctx, psk)
	if err != nil {
		t.Fatal(err)
	}

	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))

	tmpl, err := mimic.ChromeQUIC()
	if err != nil {
		t.Fatal(err)
	}
	rng := mrand.New(mrand.NewPCG(1, 2))
	hs, flight, err := mimic.StartHandshake(tmpl, psk, "interop.test.local", mimic.ChromeTransportParams(rng), mimic.DefaultShape, rng)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range flight {
		if _, err := c.Write(d); err != nil {
			t.Fatal(err)
		}
	}

	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("read before VersionError: %v", err)
		}
		sess, err := hs.Receive(buf[:n])
		if sess != nil {
			t.Fatal("unexpected session from v1-only look_quic server")
		}
		if err != nil {
			var verr *crypto.VersionError
			if !errors.As(err, &verr) {
				t.Fatalf("Receive err = %v, want *crypto.VersionError", err)
			}
			if verr.PeerMin != 1 || verr.PeerMax != 1 || verr.Min != crypto.MinVersion || verr.Max != crypto.Version {
				t.Fatalf("VersionError = %+v, want peer 1..1 local %d..%d", verr, crypto.MinVersion, crypto.Version)
			}
			return
		}
	}
}

func TestV312InteropEndpointsEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk := crypto.DerivePSK("yamabiko-test-secret")
	echoAddr, err := interop.StartUDPEcho(ctx)
	if err != nil {
		t.Fatal(err)
	}
	baseCfg := relay.Config{
		PSK:        psk,
		MaxWire:    1360,
		Policy:     sizing.Auto,
		Obfs:       true,
		ObfsPrefix: "quic",
		FEC: relay.FECConfig{
			Enabled:        true,
			MaxGen:         8,
			MinRedundancy:  2,
			MaxRedundancy:  4,
			ResidualTarget: 0.001,
			HARQ:           true,
		},
		Reorder: true,
		Streams: true,
	}

	echoCheck := func(t *testing.T, srvAddr *net.UDPAddr, ccfg relay.Config, msg string) {
		t.Helper()
		local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer local.Close()
		cli := relay.NewClient(local, srvAddr, ccfg, 0)
		if err := cli.Start(ctx); err != nil {
			t.Fatalf("client start (%s): %v", msg, err)
		}
		app, err := net.DialUDP("udp4", nil, local.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		want := []byte(msg)
		if _, err := app.Write(want); err != nil {
			t.Fatal(err)
		}
		_ = app.SetReadDeadline(time.Now().Add(4 * time.Second))
		buf := make([]byte, 2048)
		n, err := app.Read(buf)
		if err != nil {
			t.Fatalf("echo read (%s): %v", msg, err)
		}
		if !bytes.Equal(buf[:n], want) {
			t.Fatalf("got %q, want %q", buf[:n], want)
		}
	}

	t.Run("auto_disguise_same_port", func(t *testing.T) {
		srvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer srvSock.Close()
		go func() { _ = relay.NewServer(srvSock, echoAddr, baseCfg).Run(ctx) }()
		srvAddr := srvSock.LocalAddr().(*net.UDPAddr)

		// 1. v312.25 Cap312 client with obfs=tls
		cTLS := baseCfg
		cTLS.ObfsPrefix = "tls"
		echoCheck(t, srvAddr, cTLS, "cap312-obfs-tls")

		// 2. Legacy v310.34 non-Cap312 client with obfs=quic on the SAME port
		cLegacy := baseCfg
		cLegacy.Without = crypto.Cap312 | crypto.CapBack
		echoCheck(t, srvAddr, cLegacy, "legacy-v310-obfs-quic")

		// 3. v312.25 Cap312+CapBack client with look=quic on the SAME port
		cLook := baseCfg
		cLook.Obfs = false
		cLook.ObfsPrefix = ""
		cLook.Look = "quic"
		cLook.LookName = "interop.test.local"
		cLook.Rests = true
		echoCheck(t, srvAddr, cLook, "cap312-look-quic")

		// 4. Plain (no obfs) Cap312 client on the SAME port
		cBare := baseCfg
		cBare.Obfs = false
		cBare.ObfsPrefix = ""
		echoCheck(t, srvAddr, cBare, "cap312-bare")
	})

	t.Run("no_cap312_port", func(t *testing.T) {
		srvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer srvSock.Close()
		scfg := baseCfg
		scfg.Without = crypto.Cap312
		go func() { _ = relay.NewServer(srvSock, echoAddr, scfg).Run(ctx) }()

		c := baseCfg
		c.ObfsPrefix = "tls"
		echoCheck(t, srvSock.LocalAddr().(*net.UDPAddr), c, "no-cap312-fallback")
	})

	t.Run("no_pq_port", func(t *testing.T) {
		srvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer srvSock.Close()
		scfg := baseCfg
		scfg.DisablePQ = true
		scfg.Without = crypto.CapPQ
		go func() { _ = relay.NewServer(srvSock, echoAddr, scfg).Run(ctx) }()

		c := baseCfg
		c.ObfsPrefix = "tls"
		echoCheck(t, srvSock.LocalAddr().(*net.UDPAddr), c, "hello-no-pq-fallback")
	})

	t.Run("look_quic_and_lossy_port", func(t *testing.T) {
		srvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer srvSock.Close()
		scfg := baseCfg
		scfg.Obfs = false
		scfg.ObfsPrefix = ""
		scfg.Look = "quic"
		go func() { _ = relay.NewServer(srvSock, echoAddr, scfg).Run(ctx) }()

		lossyPort, err := interop.StartLossyProxyOpts(ctx, srvSock.LocalAddr().(*net.UDPAddr), 1, 4, 1, 4, 0, 3, 2)
		if err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name string
			addr *net.UDPAddr
		}{
			{"clean", srvSock.LocalAddr().(*net.UDPAddr)},
			{"lossy_initial_and_data", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: lossyPort}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ccfg := scfg
				ccfg.LookName = "interop.test.local"
				echoCheck(t, tc.addr, ccfg, "look-quic-echo-"+tc.name)
			})
		}
	})

	t.Run("tcp_tls_and_masquerade_port", func(t *testing.T) {
		masq := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, interop.MasqueradeBody)
		}))
		defer masq.Close()

		tlsConf, err := interop.SelfSignedTLS("interop.test.local")
		if err != nil {
			t.Fatal(err)
		}
		rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tlsLn := tls.NewListener(rawLn, tlsConf)
		defer tlsLn.Close()

		scfg := baseCfg
		scfg.TCPMasquerade = masq.URL
		go func() { _ = relay.NewStreamServer(tlsLn, echoAddr, scfg).Run(ctx) }()

		// Real tsubasa TCP/TLS client works.
		appIn := make(chan []byte, 4)
		appOut := make(chan []byte, 4)
		cli := relay.NewStreamClient(&testPacketIO{in: appIn, out: appOut},
			relay.StreamDialer(rawLn.Addr().String(), streamconn.ClientTLSConfig("interop.test.local", true)), baseCfg)
		if err := cli.Start(ctx); err != nil {
			t.Fatalf("tcp_tls client start: %v", err)
		}
		want := []byte("hello-v312-tcp-tls-fallback")
		appIn <- want
		select {
		case got := <-appOut:
			if !bytes.Equal(got, want) {
				t.Fatalf("tcp_tls got %q, want %q", got, want)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("tcp_tls echo timed out")
		}

		// Active HTTPS probe receives masquerade body.
		hc := &http.Client{
			Timeout: 4 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		}
		resp, err := hc.Get("https://" + rawLn.Addr().String() + "/probe")
		if err != nil {
			t.Fatalf("masquerade HTTPS probe failed: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != interop.MasqueradeBody {
			t.Fatalf("masquerade got status=%d body=%q, want 200 %q", resp.StatusCode, string(body), interop.MasqueradeBody)
		}
	})

	t.Run("look_tls_port", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		scfg := baseCfg
		scfg.Obfs = false
		scfg.ObfsPrefix = ""
		scfg.Look = "quic"
		go func() { _ = relay.NewStreamServer(ln, echoAddr, scfg).Run(ctx) }()

		ccfg := scfg
		ccfg.LookName = "interop.test.local"
		appIn := make(chan []byte, 4)
		appOut := make(chan []byte, 4)
		cli := relay.NewStreamClient(&testPacketIO{in: appIn, out: appOut}, relay.StreamDialer(ln.Addr().String(), nil), ccfg)
		if err := cli.Start(ctx); err != nil {
			t.Fatalf("look_tls start: %v", err)
		}
		want := []byte("hello-look-tls-chrome158")
		appIn <- want
		select {
		case got := <-appOut:
			if !bytes.Equal(got, want) {
				t.Fatalf("look_tls got %q, want %q", got, want)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("look_tls echo timed out")
		}
	})
}

type testPacketIO struct {
	in  chan []byte
	out chan []byte
}

func (p *testPacketIO) ReadPacket() ([]byte, error) {
	select {
	case b, ok := <-p.in:
		if !ok {
			return nil, io.EOF
		}
		return b, nil
	case <-time.After(50 * time.Millisecond):
		return nil, relay.ErrNoPacket
	}
}
func (p *testPacketIO) WritePacket(b []byte) error {
	p.out <- append([]byte(nil), b...)
	return nil
}
func (p *testPacketIO) Close() error { return nil }
