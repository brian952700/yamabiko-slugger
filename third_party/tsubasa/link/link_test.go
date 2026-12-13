// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"bytes"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func TestNewRejectsNilSession(t *testing.T) {
	if _, err := New(nil, sizing.Window{}, 1452, sizing.Auto); err == nil {
		t.Fatal("New accepted a nil session")
	}
}

func pair(t *testing.T) (cli, srv *Link) {
	t.Helper()
	psk := crypto.DerivePSK("a sufficiently long link-test pre-shared key")
	i, err := crypto.NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	r := crypto.NewResponder(psk)
	// These tests are about the link once it carries data; the exchange that
	// comes before that on a session announcing it has tests of its own (pq_test).
	i.Announce(0)
	r.Announce(0)
	hello, _ := i.Hello()
	resp, ssrv, err := r.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	scli, err := i.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}
	win := sizing.Window{Lo: 312, Hi: 532}
	if cli, err = New(scli, win, 1452, sizing.Auto); err != nil {
		t.Fatal(err)
	}
	if srv, err = New(ssrv, win, 1452, sizing.Auto); err != nil {
		t.Fatal(err)
	}
	return cli, srv
}

func assertLegal(t *testing.T, wires [][]byte) {
	t.Helper()
	for i, w := range wires {
		if len(w) > 1452 || (len(w) >= 312 && len(w) <= 532) {
			t.Fatalf("datagram %d illegal wire size %d", i, len(w))
		}
	}
}

func deliver(t *testing.T, dst *Link, wires [][]byte) []byte {
	t.Helper()
	var got []byte
	done := false
	for _, w := range wires {
		evs, err := dst.Decode(w)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		for _, ev := range evs {
			if ev.Type == EventData {
				got = ev.Data
				done = true
			}
		}
	}
	if !done {
		t.Fatal("never completed a datagram")
	}
	return got
}

func TestLinkRoundTrip(t *testing.T) {
	cli, srv := pair(t)
	rng := rand.New(rand.NewSource(7))
	sizes := []int{0, 1, 300, 500, 531, 532, 533, 1000, 1424, 1425, 5000, 60000}
	for _, n := range sizes {
		app := make([]byte, n)
		rng.Read(app)

		wires, err := cli.Encode(app)
		if err != nil {
			t.Fatalf("encode %d: %v", n, err)
		}
		assertLegal(t, wires)
		// Shuffle to exercise reassembly ordering.
		rng.Shuffle(len(wires), func(a, b int) { wires[a], wires[b] = wires[b], wires[a] })
		if got := deliver(t, srv, wires); !bytes.Equal(got, app) {
			t.Fatalf("c2s mismatch at n=%d (%d datagrams)", n, len(wires))
		}
	}
	// Reverse direction once.
	app := bytes.Repeat([]byte("R"), 700) // in-window natural size
	wires, err := srv.Encode(app)
	if err != nil {
		t.Fatal(err)
	}
	assertLegal(t, wires)
	if got := deliver(t, cli, wires); !bytes.Equal(got, app) {
		t.Fatal("s2c mismatch")
	}
}

func TestSplitDatagramKeepsOrderedSequence(t *testing.T) {
	cli, srv := pair(t)
	app := bytes.Repeat([]byte("S"), 5000)
	wires, err := cli.Encode(app)
	if err != nil {
		t.Fatal(err)
	}
	if len(wires) < 2 {
		t.Fatalf("large payload produced %d wire datagrams, want split", len(wires))
	}
	var ev Event
	done := false
	for i := len(wires) - 1; i >= 0; i-- {
		evs, err := srv.Decode(wires[i])
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range evs {
			if e.Type == EventData {
				ev, done = e, true
			}
		}
	}
	if !done {
		t.Fatal("split payload never completed")
	}
	if !ev.Ordered || ev.Seq != 0 || !bytes.Equal(ev.Data, app) {
		t.Fatalf("split event ordered=%v seq=%d len=%d", ev.Ordered, ev.Seq, len(ev.Data))
	}

	next, err := cli.Encode([]byte("next"))
	if err != nil {
		t.Fatal(err)
	}
	evs, err := srv.Decode(next[0])
	ev = one(t, evs, err)
	if !ev.Ordered || ev.Seq != 1 || string(ev.Data) != "next" {
		t.Fatalf("next event ordered=%v seq=%d data=%q", ev.Ordered, ev.Seq, ev.Data)
	}
}

func one(t *testing.T, evs []Event, err error) Event {
	t.Helper()
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(evs) != 1 {
		t.Fatalf("expected 1 event, got %d", len(evs))
	}
	return evs[0]
}

func TestStatusRoundTrip(t *testing.T) {
	cli, srv := pair(t)
	in := HopStatus{Hop: 1, MinRTT: 137 * time.Millisecond, Loss: 0.0625,
		BtlBw: 12500000, Win: sizing.Window{Lo: 312, Hi: 532}} // 100 Mbit/s
	wire := srv.EncodeStatus(in)
	if len(wire) >= 312 && len(wire) <= 532 {
		t.Fatalf("status wire %d landed in window", len(wire))
	}
	evs, err := cli.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].Type != EventStatus {
		t.Fatalf("want one EventStatus, got %+v", evs)
	}
	got := evs[0].Status
	if got.Hop != 1 || got.MinRTT != 137*time.Millisecond || got.Win != in.Win {
		t.Fatalf("status mismatch: %+v", got)
	}
	if d := got.Loss - in.Loss; d < -0.001 || d > 0.001 {
		t.Fatalf("loss %.4f, want ~%.4f", got.Loss, in.Loss)
	}
	if d := got.BtlBw - in.BtlBw; d < -2000 || d > 2000 { // kbit/s quantization
		t.Fatalf("btlbw %.0f, want ~%.0f", got.BtlBw, in.BtlBw)
	}
}

// TestEmbeddedRepairRecovers drives adaptive repair-in-padding: with embed mode
// on, gen-0's repairs ride later (gen-1) data frames as FECDATAR. Dropping a
// gen-0 source — whose only protection is those embedded repairs — must still be
// reconstructed at the receiver.
func TestEmbeddedRepairRecovers(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(4, 4) // 4 sources/gen, 4 repairs/gen
	srv.EnableFEC(4, 4)
	cli.SetEgressLoss(10000) // 1% > threshold -> embed mode on

	// 8 small sources: the first 4 fill gen 0 (its repairs queue), the next 4
	// become FECDATAR carrying those gen-0 repairs.
	wires := make([][]byte, 0, 8)
	payloads := make([][]byte, 8)
	sawEmbedded := false
	for i := 0; i < 8; i++ {
		p := bytes.Repeat([]byte{byte('A' + i)}, 50)
		payloads[i] = p
		ws, err := cli.Encode(p)
		if err != nil {
			t.Fatal(err)
		}
		if len(ws) != 1 {
			t.Fatalf("source %d produced %d wires, want 1", i, len(ws))
		}
		if i >= 4 && len(ws[0]) > 312 { // FECDATAR (inflated) vs a small plain FECDATA
			sawEmbedded = true
		}
		wires = append(wires, ws[0])
	}
	_ = sawEmbedded // recovery below only succeeds if repairs were actually embedded

	// Deliver everything EXCEPT gen-0 source #1 (wire index 1). Its repairs only
	// exist inside the FECDATAR frames (indices 4..7), so recovery proves embedding.
	got := make(map[byte]bool)
	reconstructed := 0
	for i, w := range wires {
		if i == 1 {
			continue // drop gen-0 source #1
		}
		evs, err := srv.Decode(w)
		if err != nil {
			t.Fatalf("decode wire %d: %v", i, err)
		}
		for _, ev := range evs {
			if ev.Type == EventData && len(ev.Data) > 0 {
				got[ev.Data[0]] = true
			}
		}
	}
	_, rec := srv.Delivery()
	reconstructed = int(rec)

	for i := 0; i < 8; i++ {
		if !got[byte('A'+i)] {
			t.Fatalf("payload %d ('%c') not delivered (embedded-repair recovery failed)", i, 'A'+i)
		}
	}
	if reconstructed == 0 {
		t.Fatal("nothing was reconstructed — the embedded repair did not recover the dropped source")
	}
	t.Logf("delivered all 8 sources with #1 dropped; %d reconstructed via embedded repairs", reconstructed)
}

// A keepalive delivers nothing, but says the peer is there: the stream transport
// tells a live session from a dead one by it.
func TestKeepaliveDecodesToItsOwnEvent(t *testing.T) {
	cli, srv := pair(t)
	evs, err := srv.Decode(cli.Keepalive())
	if err != nil || len(evs) != 1 || evs[0].Type != EventKeepalive || evs[0].Data != nil {
		t.Fatalf("keepalive: events=%+v err=%v", evs, err)
	}
}

func TestProbeAndCfgDecode(t *testing.T) {
	cli, srv := pair(t)

	wire, err := cli.EncodeProbe(99, 533)
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) != 533 {
		t.Fatalf("probe wire %d, want 533", len(wire))
	}
	evs, err := srv.Decode(wire)
	ev := one(t, evs, err)
	if ev.Type != EventProbe || ev.Gen != 99 || ev.ProbeSize != 533 {
		t.Fatalf("probe decode: %+v", ev)
	}

	reqWire, err := cli.EncodeProbeReq(7, []frame.ProbeSpec{{Size: 600, Count: 3}})
	if err != nil {
		t.Fatal(err)
	}
	evs, err = srv.Decode(reqWire)
	ev = one(t, evs, err)
	if ev.Type != EventProbeReq || ev.Gen != 7 || len(ev.Specs) != 1 || ev.Specs[0].Size != 600 {
		t.Fatalf("probereq decode: %+v", ev)
	}

	evs, err = srv.Decode(cli.EncodeShapeCfg(sizing.Window{Lo: 312, Hi: 532}, 1452))
	ev = one(t, evs, err)
	if ev.Type != EventShapeCfg || ev.Win.Lo != 312 || ev.Win.Hi != 532 || ev.MaxWire != 1452 {
		t.Fatalf("shapecfg decode: %+v", ev)
	}

	evs, err = srv.Decode(cli.EncodeShapeCfg(sizing.Window{Lo: -1, Hi: 70000}, 70000))
	ev = one(t, evs, err)
	if ev.Type != EventShapeCfg || ev.Win.Lo != 0 || ev.Win.Hi != 0xFFFF || ev.MaxWire != 0xFFFF {
		t.Fatalf("shapecfg clamp decode: %+v", ev)
	}

	evs, err = srv.Decode(cli.EncodeFecCfg(70000, 1_000_000))
	ev = one(t, evs, err)
	if ev.Type != EventFecCfg || ev.Redundancy != 0xFFFF || ev.LossPPM != 1_000_000 {
		t.Fatalf("feccfg clamp decode: %+v", ev)
	}

	evs, err = srv.Decode(cli.EncodeStatus(HopStatus{
		Hop:    300,
		MinRTT: 70_000 * time.Millisecond,
		Loss:   2,
		BtlBw:  1e20,
		Win:    sizing.Window{Lo: 70000, Hi: 70001},
	}))
	ev = one(t, evs, err)
	if ev.Type != EventStatus || ev.Status.Hop != 0xFF || ev.Status.MinRTT != 0xFFFF*time.Millisecond ||
		ev.Status.Loss != 1 || ev.Status.Win.Lo != 0xFFFF || ev.Status.Win.Hi != 0xFFFF {
		t.Fatalf("status clamp decode: %+v", ev)
	}
}

func TestSetWindowFailureDoesNotPoisonPreviousSizing(t *testing.T) {
	cli, _ := pair(t)
	cli.EnableFEC(4, 2)
	wantParams := cli.Params()
	wantBase := cli.baseMaxWire

	if err := cli.SetWindow(sizing.Window{Lo: 312, Hi: 532}, 20); err == nil {
		t.Fatal("SetWindow accepted an MTU smaller than protocol overhead")
	}
	if got := cli.Params(); got != wantParams {
		t.Fatalf("failed SetWindow changed params: got %+v, want %+v", got, wantParams)
	}
	if cli.baseMaxWire != wantBase {
		t.Fatalf("failed SetWindow changed baseMaxWire to %d, want %d", cli.baseMaxWire, wantBase)
	}
	if err := cli.SetWindow(sizing.Window{Lo: 400, Hi: 600}, 0); err != nil {
		t.Fatalf("valid follow-up SetWindow inherited failed MTU: %v", err)
	}
}

func TestFECSettingsAreBoundedByGeneration(t *testing.T) {
	cli, _ := pair(t)
	cli.EnableFEC(4, 99)
	if cli.maxGen != 4 || cli.redundancy != 4 {
		t.Fatalf("EnableFEC stored maxGen=%d redundancy=%d, want 4/4", cli.maxGen, cli.redundancy)
	}
	cli.SetRedundancy(65535)
	if cli.redundancy != 4 {
		t.Fatalf("SetRedundancy stored %d, want generation cap 4", cli.redundancy)
	}
}

func TestConcurrentDecode(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(8, 2)
	srv.EnableFEC(8, 2)

	var wires [][]byte
	const messages = 64
	for i := 0; i < messages; i++ {
		ws, err := cli.Encode([]byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		wires = append(wires, ws...)
	}
	wires = append(wires, cli.Flush()...)

	var wg sync.WaitGroup
	var mu sync.Mutex
	got := make(map[byte]bool)
	errCh := make(chan error, len(wires))
	// Concurrent scheduling may reorder every wire in a wave. Keep each wave
	// within the crypto layer's 64-packet replay window; 64 data messages plus
	// FEC repairs exceed that window and legitimately reject older packets.
	for start := 0; start < len(wires); start += 64 {
		for _, wire := range wires[start:min(start+64, len(wires))] {
			wire := wire
			wg.Add(1)
			go func() {
				defer wg.Done()
				evs, err := srv.Decode(wire)
				if err != nil {
					errCh <- err
					return
				}
				mu.Lock()
				for _, ev := range evs {
					if ev.Type == EventData && len(ev.Data) == 1 {
						got[ev.Data[0]] = true
					}
				}
				mu.Unlock()
			}()
		}
		wg.Wait()
	}
	close(errCh)
	for err := range errCh {
		t.Errorf("Decode: %v", err)
	}
	if len(got) != messages {
		t.Fatalf("concurrent Decode delivered %d/%d messages", len(got), messages)
	}
}

// TestFECLinkRecovery: with FEC on, encode several datagrams, drop one source
// on the wire, and confirm the repair lets the peer reconstruct it.
func TestFECLinkRecovery(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(4, 2) // 4 sources/generation, 2 repairs
	srv.EnableFEC(4, 2)

	var wires [][]byte
	msgs := [][]byte{[]byte("alpha"), []byte("bravo"), []byte("charlie"), []byte("delta")}
	for _, m := range msgs {
		w, err := cli.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		wires = append(wires, w...) // the 4th Encode fills the generation -> repairs appended
	}
	if len(wires) < len(msgs)+1 {
		t.Fatalf("expected sources + repairs, got %d datagrams", len(wires))
	}

	// Drop the 2nd source datagram; deliver everything else.
	got := make(map[string]bool)
	for i, w := range wires {
		if i == 1 {
			continue // simulate loss of one source
		}
		evs, err := srv.Decode(w)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		for _, ev := range evs {
			if ev.Type == EventData {
				got[string(ev.Data)] = true
			}
		}
	}
	for _, m := range msgs {
		if !got[string(m)] {
			t.Fatalf("message %q not delivered/recovered", m)
		}
	}
}
