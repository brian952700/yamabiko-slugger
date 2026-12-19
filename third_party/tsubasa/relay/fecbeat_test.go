// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// With error correction on, each end tells the other from time to time how much
// redundancy to send, by what has arrived from it. Those reports used to come
// every two seconds to the millisecond, each way, for as long as the session
// lived, and on an idle session they were all there was on the wire: a beat to
// know it by. Now an end with nothing arrived since its last report sends
// none, and when it has, the intervals are drawn, within the same spread as
// the keepalives'.
func TestFECReportsOnlyOfWhatArrivedAndOnNoFixedBeat(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const every = 200 * time.Millisecond
	cfg := Config{
		PSK: crypto.DerivePSK("fec beat test pre-shared key, long enough"), Win: sizing.Window{}, MaxWire: 1452, Policy: sizing.Auto,
		Idle: 30 * time.Second, FEC: FECConfig{Enabled: true, AdaptInterval: every},
	}
	echo := startEcho(ctx, t)
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, echo, cfg).Run(ctx)

	// A tap between the client and the server that notes when each of the
	// server's datagrams passes, and how long it is.
	tap := udpListen(t)
	defer tap.Close()
	up, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	type seen struct {
		at   time.Time
		size int
	}
	var mu sync.Mutex
	var fromServer, fromClient []seen
	var client *net.UDPAddr
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := tap.ReadFromUDP(buf)
			if err != nil {
				return
			}
			mu.Lock()
			client = from
			fromClient = append(fromClient, seen{time.Now(), n})
			mu.Unlock()
			_, _ = up.Write(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := up.Read(buf)
			if err != nil {
				return
			}
			mu.Lock()
			fromServer = append(fromServer, seen{time.Now(), n})
			to := client
			mu.Unlock()
			if to != nil {
				_, _ = tap.WriteToUDP(buf[:n], to)
			}
		}
	}()

	app := &chanApp{in: make(chan []byte, 1), out: make(chan []byte, 64)}
	go func() { // what comes back to the application is read and dropped
		for {
			select {
			case <-app.out:
			case <-ctx.Done():
				return
			}
		}
	}()
	cli := NewPacketClient(app, []*net.UDPAddr{tap.LocalAddr().(*net.UDPAddr)}, cfg, time.Hour)
	if err := cli.Start(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // the session's opening: the handshake, the key exchange, the first announcement and report

	// Idle: nothing arrives at either end, and neither has anything to report.
	mu.Lock()
	fromServer, fromClient = nil, nil
	mu.Unlock()
	time.Sleep(16 * every)
	mu.Lock()
	idleServer, idleClient := len(fromServer), len(fromClient)
	mu.Unlock()
	if idleServer > 1 || idleClient > 1 {
		t.Fatalf("on an idle session in %v: %d datagrams from the server, %d from the client; want none (it was one a report, about 16 each way)", 16*every, idleServer, idleClient)
	}

	// The application sends: its datagrams arrive at the server, which now has
	// something to report, and reports. A report is a few dozen bytes; the
	// application's datagrams, and the repairs made of them, are 600 and more.
	mu.Lock()
	fromServer = nil
	mu.Unlock()
	stop := time.After(16 * every)
sending:
	for {
		select {
		case <-stop:
			break sending
		case app.in <- make([]byte, 600):
			time.Sleep(40 * time.Millisecond)
		}
	}
	mu.Lock()
	var times []time.Time
	for _, d := range fromServer {
		if d.size < 200 {
			times = append(times, d.at)
		}
	}
	mu.Unlock()
	if len(times) < 10 || len(times) > 24 {
		t.Fatalf("%d reports from the server in %v while datagrams arrived at it; want about 16", len(times), 16*every)
	}
	lo, hi := time.Hour, time.Duration(0)
	for i := 1; i < len(times); i++ {
		gap := times[i].Sub(times[i-1])
		lo, hi = min(lo, gap), max(hi, gap)
	}
	// On a fixed beat the gaps differ by what a timer is late, some tens of
	// milliseconds at the worst; drawn within thirty per cent either way they
	// run from 140 to 260 ms.
	if hi-lo < every/3 {
		t.Fatalf("the server's reports came %v to %v apart: a beat", lo, hi)
	}
	if lo < every/2 || hi > 2*every {
		t.Fatalf("the server's reports came %v to %v apart; want within about a third of %v", lo, hi, every)
	}

	// And when the application stops, so do the reports.
	time.Sleep(3 * every) // what was under way arrives and is reported
	mu.Lock()
	fromServer = nil
	mu.Unlock()
	time.Sleep(8 * every)
	mu.Lock()
	after := len(fromServer)
	mu.Unlock()
	if after > 1 {
		t.Fatalf("%d datagrams from the server in %v after the application stopped; want none", after, 8*every)
	}
}
