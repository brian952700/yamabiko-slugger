// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"io"
	mrand "math/rand/v2"
	"net"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func TestV1RejectServerReturnsVersionError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk := bytes.Repeat([]byte{0x42}, crypto.PSKSize)
	port, err := startV1RejectServer(ctx, psk)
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

	addr, err := startTCPSink(ctx, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))

	payload := bytes.Repeat([]byte("yamabiko-v310-wire-v2!"), 1024)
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
	port, err := startLookQUICV1RejectServer(ctx, psk)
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

func TestNewInteropEndpointsEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk := crypto.DerivePSK("yamabiko-test-secret")
	echoAddr, err := startUDPEcho(ctx)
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

	t.Run("no_pq_port", func(t *testing.T) {
		srvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer srvSock.Close()
		scfg := baseCfg
		scfg.DisablePQ = true
		go func() { _ = relay.NewServer(srvSock, echoAddr, scfg).Run(ctx) }()

		local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer local.Close()
		// PQ-enabled client talking to DisablePQ server must fall back gracefully.
		cli := relay.NewClient(local, srvSock.LocalAddr().(*net.UDPAddr), baseCfg, 0)
		if err := cli.Start(ctx); err != nil {
			t.Fatalf("no_pq_port client start: %v", err)
		}
		app, err := net.DialUDP("udp4", nil, local.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		want := []byte("hello-no-pq-fallback")
		if _, err := app.Write(want); err != nil {
			t.Fatal(err)
		}
		_ = app.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 2048)
		n, err := app.Read(buf)
		if err != nil {
			t.Fatalf("no_pq_port echo read: %v", err)
		}
		if !bytes.Equal(buf[:n], want) {
			t.Fatalf("got %q, want %q", buf[:n], want)
		}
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

		lossyPort, err := startLossyProxyOpts(ctx, srvSock.LocalAddr().(*net.UDPAddr), 1, 4, 1, 4, 0, 3, 2)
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
				local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
				if err != nil {
					t.Fatal(err)
				}
				defer local.Close()
				ccfg := scfg
				ccfg.LookName = "interop.test.local"
				cli := relay.NewClient(local, tc.addr, ccfg, 0)
				if err := cli.Start(ctx); err != nil {
					t.Fatalf("look_quic (%s) start: %v", tc.name, err)
				}
				app, err := net.DialUDP("udp4", nil, local.LocalAddr().(*net.UDPAddr))
				if err != nil {
					t.Fatal(err)
				}
				defer app.Close()
				for i := 0; i < 8; i++ {
					want := []byte("look-quic-echo-" + tc.name)
					if _, err := app.Write(want); err != nil {
						t.Fatal(err)
					}
					_ = app.SetReadDeadline(time.Now().Add(4 * time.Second))
					buf := make([]byte, 2048)
					n, err := app.Read(buf)
					if err != nil {
						t.Fatalf("look_quic (%s) echo %d read: %v", tc.name, i, err)
					}
					if !bytes.Equal(buf[:n], want) {
						t.Fatalf("got %q, want %q", buf[:n], want)
					}
				}
			})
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
		app := &testPacketIO{in: appIn, out: appOut}
		cli := relay.NewStreamClient(app, relay.StreamDialer(ln.Addr().String(), nil), ccfg)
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
