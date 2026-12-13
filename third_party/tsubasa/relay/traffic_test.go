// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"testing"
	"time"
)

// The client counts the application's bytes into the tunnel and out of it, and
// says whether the session they crossed under has its post-quantum keys.
func TestClientCountsTheApplicationsBytes(t *testing.T) {
	for _, tc := range []struct {
		name string
		noPQ bool
	}{{"with the exchange", false}, {"without it", true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cfg := probeCfg()
			cfg.noPQ = tc.noPQ
			srvConn := udpListen(t)
			defer srvConn.Close()
			go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)
			localConn := udpListen(t)
			defer localConn.Close()
			cli := NewClient(localConn, srvConn.LocalAddr().(*net.UDPAddr), cfg, 0)
			if err := cli.Start(ctx); err != nil {
				t.Fatal(err)
			}
			if st := cli.Stats(); st.BytesUp != 0 || st.BytesDown != 0 {
				t.Fatalf("before any traffic: %d up, %d down", st.BytesUp, st.BytesDown)
			}
			if got := cli.Stats().Secured; got == tc.noPQ {
				t.Fatalf("Secured = %v on a session %s", got, tc.name)
			}

			app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer app.Close()
			sent, echoed := 0, 0
			buf := make([]byte, maxDatagram)
			for _, size := range []int{1, 100, 400, 1200, 3000} { // 3000 is split on the wire and counted once, whole
				if _, err := app.Write(make([]byte, size)); err != nil {
					t.Fatal(err)
				}
				sent += size
				_ = app.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, err := app.Read(buf)
				if err != nil {
					t.Fatalf("no echo of %d bytes: %v", size, err)
				}
				echoed += n
			}
			st := cli.Stats()
			if st.BytesUp != uint64(sent) || st.BytesDown != uint64(echoed) {
				t.Fatalf("counted %d up and %d down; the application sent %d and received %d", st.BytesUp, st.BytesDown, sent, echoed)
			}
		})
	}
}
