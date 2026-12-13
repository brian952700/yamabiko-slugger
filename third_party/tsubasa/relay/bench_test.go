// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"testing"
	"time"
)

func benchUDP(b *testing.B) *net.UDPConn {
	b.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { c.Close() })
	return c
}

// BenchmarkTunnelEcho is the cost of a datagram through a client and a server
// and back, on loopback, with what yamabiko runs by default: FEC and the
// obfuscation with its TLS-like prefix. The path loses nothing, so this is the
// processing alone. 16 datagrams of 1200 bytes are in flight at a time.
func BenchmarkTunnelEcho(b *testing.B) {
	for _, tc := range []struct {
		name string
		fec  bool
		obfs bool
	}{{"plain", false, false}, {"fec+obfs", true, true}} {
		b.Run(tc.name, func(b *testing.B) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cfg := probeCfg()
			cfg.FEC = FECConfig{Enabled: tc.fec, MaxGen: 16, MinRedundancy: 1, HARQ: true}
			cfg.Obfs = tc.obfs
			if tc.obfs {
				cfg.ObfsPrefix = "tls"
			}
			echo := benchUDP(b)
			go func() {
				buf := make([]byte, 65535)
				for {
					n, from, err := echo.ReadFromUDP(buf)
					if err != nil {
						return
					}
					_, _ = echo.WriteToUDP(buf[:n], from)
				}
			}()
			srv := benchUDP(b)
			go NewServer(srv, echo.LocalAddr().(*net.UDPAddr), cfg).Run(ctx)
			local := benchUDP(b)
			cli := NewClient(local, srv.LocalAddr().(*net.UDPAddr), cfg, 0)
			if err := cli.Start(ctx); err != nil {
				b.Fatal(err)
			}
			app, err := net.DialUDP("udp", nil, local.LocalAddr().(*net.UDPAddr))
			if err != nil {
				b.Fatal(err)
			}
			defer app.Close()
			_ = app.SetReadBuffer(4 << 20)
			payload := make([]byte, 1200)
			buf := make([]byte, 65535)
			const window = 16
			got, sent, lost := 0, 0, 0
			b.SetBytes(int64(len(payload)))
			b.ResetTimer()
			for got < b.N {
				for sent < b.N && sent-got < window {
					if _, err := app.Write(payload); err != nil {
						b.Fatal(err)
					}
					sent++
				}
				_ = app.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				if _, err := app.Read(buf); err != nil {
					// Lost on loopback under load: count it and go on.
					lost++
				}
				got++
			}
			b.ReportMetric(float64(lost), "lost")
		})
	}
}
