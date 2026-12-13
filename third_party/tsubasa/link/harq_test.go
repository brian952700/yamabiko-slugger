// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/frame"
)

// harqPair is a linked pair with FEC and HARQ on both ends, each having heard the
// other's FECCFG (and so each other's willingness to answer NACKs).
func harqPair(t *testing.T, gen, redundancy int) (cli, srv *Link) {
	t.Helper()
	cli, srv = pair(t)
	cli.EnableFEC(gen, redundancy)
	srv.EnableFEC(gen, redundancy)
	cli.EnableHARQ(HARQConfig{})
	srv.EnableHARQ(HARQConfig{})
	mustDecode(t, srv, cli.EncodeFecCfg(redundancy, 0))
	mustDecode(t, cli, srv.EncodeFecCfg(redundancy, 0))
	return cli, srv
}

func mustDecode(t *testing.T, dst *Link, wire []byte) []Event {
	t.Helper()
	evs, err := dst.Decode(wire)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	return evs
}

// generation encodes one full generation of small datagrams (one wire each, the
// generation's repairs appended to the last) and returns the payloads and wires.
func generation(t *testing.T, l *Link, size int, tag byte) (payloads, wires [][]byte) {
	t.Helper()
	for i := 0; i < size; i++ {
		p := []byte{tag, byte(i), 0xA5, 0x5A}
		ws, err := l.Encode(p)
		if err != nil {
			t.Fatal(err)
		}
		payloads = append(payloads, p)
		wires = append(wires, ws...)
	}
	return payloads, wires
}

// collect decodes wires into dst, skipping the indices in drop, and records the
// application datagrams delivered.
func collect(t *testing.T, dst *Link, wires [][]byte, drop map[int]bool, got map[string]bool) {
	t.Helper()
	for i, w := range wires {
		if drop[i] {
			continue
		}
		for _, ev := range mustDecode(t, dst, w) {
			if ev.Type == EventData {
				got[string(ev.Data)] = true
			}
		}
	}
}

// A generation that loses two sources to a path that sent it one repair cannot be
// decoded; the receiver asks, and the sender's answer completes it.
func TestHARQRecoversWhatTheFirstRepairCouldNot(t *testing.T) {
	cli, srv := harqPair(t, 8, 1)
	got := map[string]bool{}
	gen0, wires0 := generation(t, cli, 8, 'a')
	if len(wires0) != 9 {
		t.Fatalf("generation 0 is %d wires, want 8 sources and 1 repair", len(wires0))
	}
	collect(t, srv, wires0, map[int]bool{2: true, 5: true}, got)

	if w := srv.NackScan(); w != nil {
		t.Fatalf("asked for generation 0 at once (%d NACKs): its repairs could still be in flight", len(w))
	}
	for _, tag := range []byte{'b', 'c'} { // later generations show generation 0 is complete on the wire
		_, wires := generation(t, cli, 8, tag)
		collect(t, srv, wires, nil, got)
	}
	nacks := srv.NackScan()
	if len(nacks) != 1 {
		t.Fatalf("NackScan gave %d datagrams, want 1", len(nacks))
	}
	var answer [][]byte
	for _, ev := range mustDecode(t, cli, nacks[0]) {
		if ev.Type == EventNack {
			if len(ev.Nacks) != 1 || ev.Nacks[0].Gen != 0 || ev.Nacks[0].Have != 7 {
				t.Fatalf("NACK = %+v, want generation 0 holding 7 symbols", ev.Nacks)
			}
			answer = cli.AnswerNack(ev.Nacks)
		}
	}
	if len(answer) != 1 {
		t.Fatalf("answer is %d repairs, want the 1 generation 0 lacks", len(answer))
	}
	collect(t, srv, answer, nil, got)
	for i, p := range gen0 {
		if !got[string(p)] {
			t.Fatalf("generation 0 datagram %d never delivered", i)
		}
	}
	if n, _ := srv.HARQStats(); n != 1 {
		t.Fatalf("receiver sent %d NACK entries, want 1", n)
	}
	if _, a := cli.HARQStats(); a != 1 {
		t.Fatalf("sender answered with %d repairs, want 1", a)
	}
}

// With no later generation to show a generation is complete, the receiver waits
// until it has been quiet for Settle before asking.
func TestHARQAsksForAQuietGenerationAfterSettle(t *testing.T) {
	cli, srv := harqPair(t, 8, 1)
	got := map[string]bool{}
	_, wires := generation(t, cli, 8, 'q')
	collect(t, srv, wires, map[int]bool{0: true, 1: true}, got)
	if w := srv.NackScan(); w != nil {
		t.Fatal("asked before the generation settled")
	}
	time.Sleep(60 * time.Millisecond)
	if w := srv.NackScan(); len(w) != 1 {
		t.Fatalf("a generation quiet past Settle gave %d NACKs, want 1", len(w))
	}
}

// Nothing is asked of a peer that has not said it answers, and a link without HARQ
// answers nothing.
func TestNoNackToAPeerThatDoesNotAnswer(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(8, 1)
	srv.EnableFEC(8, 1)
	srv.EnableHARQ(HARQConfig{})
	mustDecode(t, srv, cli.EncodeFecCfg(1, 0)) // cli has no HARQ: flags 0
	got := map[string]bool{}
	for g, tag := range []byte{'x', 'y', 'z'} {
		_, wires := generation(t, cli, 8, tag)
		drop := map[int]bool{}
		if g == 0 {
			drop = map[int]bool{1: true, 3: true}
		}
		collect(t, srv, wires, drop, got)
	}
	if w := srv.NackScan(); w != nil {
		t.Fatalf("sent %d NACKs to a peer that does not answer them", len(w))
	}
	if a := cli.AnswerNack([]frame.NackEntry{{Gen: 0, Have: 6}}); a != nil {
		t.Fatalf("a link without HARQ answered with %d repairs", len(a))
	}
}

func TestNackCopiesAreAnsweredOncePerTry(t *testing.T) {
	cli, _ := harqPair(t, 8, 1)
	generation(t, cli, 8, 'd')
	req := []frame.NackEntry{{Gen: 0, Have: 6, Try: 0}}
	if a := cli.AnswerNack(req); len(a) != 2 {
		t.Fatalf("first request answered with %d repairs, want 2", len(a))
	}
	if a := cli.AnswerNack(req); a != nil {
		t.Fatalf("a duplicate copy was answered again with %d repairs", len(a))
	}
	req[0].Try = 1
	if a := cli.AnswerNack(req); len(a) != 3 {
		t.Fatalf("a second try got %d repairs, want 3 (what it lacks plus one, since the last answer fell short)", len(a))
	}
}

func TestAnswersStayWithinTheirShare(t *testing.T) {
	cli, _ := harqPair(t, 8, 0)
	var req []frame.NackEntry
	for g := 0; g < 40; g++ {
		generation(t, cli, 8, byte(g))
		req = append(req, frame.NackEntry{Gen: uint32(g)})
	}
	a := cli.AnswerNack(req) // 40 generations of 8 asked for whole: 320 repairs wanted
	if len(a) != harqBurst {
		t.Fatalf("answered %d repairs, want the %d-repair burst", len(a), harqBurst)
	}
	generation(t, cli, 8, 40) // 8 more sources earn half a repair each
	for i := range req {
		req[i].Try = 1
	}
	if more := cli.AnswerNack(req); len(more) != 4 {
		t.Fatalf("after 8 more sources answered %d repairs, want 4", len(more))
	}
}

// Generations lost whole are asked for too, split across NACK frames of at most
// nackPerFrame entries, each padded out of the drop window like any datagram.
func TestUnseenGenerationsAreAskedForInLegalFrames(t *testing.T) {
	cli, srv := harqPair(t, 8, 1)
	got := map[string]bool{}
	var last [][]byte
	for g := 0; g < 46; g++ {
		_, wires := generation(t, cli, 8, byte(g))
		if g == 0 {
			collect(t, srv, wires, nil, got)
		}
		last = wires
	}
	collect(t, srv, last, nil, got) // generation 45 arrives; 1..44 never did
	shapeForNacks(t, srv)           // a window both NACK frames would fall into unpadded
	nacks := srv.NackScan()
	if len(nacks) != 2 {
		t.Fatalf("43 entries went out in %d frames, want 2 (at most %d entries each)", len(nacks), nackPerFrame)
	}
	for i, w := range nacks {
		if len(w) >= nackWinLo && len(w) <= nackWinHi {
			t.Fatalf("NACK frame %d is %d bytes, inside the %d-%d drop window", i, len(w), nackWinLo, nackWinHi)
		}
	}
	asked := 0
	for _, w := range nacks {
		for _, ev := range mustDecode(t, cli, w) {
			if ev.Type == EventNack {
				for _, e := range ev.Nacks {
					if e.Have != 0 || e.Gen < 1 || e.Gen > 43 {
						t.Fatalf("unexpected entry %+v", e)
					}
					asked++
				}
			}
		}
	}
	if asked != 43 {
		t.Fatalf("asked for %d unseen generations, want 43 (1..43; 44 may still be arriving)", asked)
	}
}
