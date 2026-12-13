// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// The budget is a tenth of each second, refilled as time passes and never more
// than one second's worth.
func TestTrialGateBudget(t *testing.T) {
	var g trialGate
	now := time.Unix(1000, 0)
	if !g.open(now) {
		t.Fatal("closed before anything was spent")
	}
	g.spent(trialBudget/2, now)
	if !g.open(now) {
		t.Fatal("closed with half the budget left")
	}
	g.spent(trialBudget/2+time.Millisecond, now)
	if g.open(now) {
		t.Fatal("open with the budget overspent")
	}
	if g.open(now.Add(5 * time.Millisecond)) {
		t.Fatal("open again before the overspend was paid back (1 ms of budget takes 10 ms)")
	}
	now = now.Add(20 * time.Millisecond)
	if !g.open(now) {
		t.Fatal("still closed after the overspend was paid back")
	}
	now = now.Add(time.Hour) // a long quiet spell earns one second's worth, not an hour's
	g.spent(trialBudget, now)
	if g.open(now) {
		t.Fatal("an idle hour let more than one second's budget be spent at once")
	}
}

// manyKeys is a server config holding n keys of its own beside the shared one.
func manyKeys(n int, obfsOn bool) (Config, [][]byte) {
	cfg := Config{MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second, Obfs: obfsOn}
	cfg.PSK = make([]byte, crypto.PSKSize)
	_, _ = rand.Read(cfg.PSK)
	var keys [][]byte
	for i := 0; i < n; i++ {
		k := make([]byte, crypto.PSKSize)
		_, _ = rand.Read(k)
		keys = append(keys, k)
		cfg.Peers = append(cfg.Peers, Peer{Name: fmt.Sprintf("peer%d", i), PSK: k})
	}
	return cfg, keys
}

// Trials that authenticate nothing use the budget up, and once it is spent a
// datagram that would need one is dropped untried -- cheaply, which is the point.
func TestFailedTrialsSpendTheBudget(t *testing.T) {
	cfg, _ := manyKeys(129, false)
	k := newKeyring(cfg)
	junk := make([]byte, crypto.HSPadTo)
	start := time.Now()
	tried := 0
	for {
		_, _ = rand.Read(junk[4:])
		_, _, _, err := k.accept(cfg, junk, -1, &net.UDPAddr{})
		if errors.Is(err, errBusy) {
			break
		}
		if !errors.Is(err, crypto.ErrAuth) {
			t.Fatalf("junk handshake: %v", err)
		}
		if tried++; time.Since(start) > 5*time.Second {
			t.Fatalf("%d trials over 5 s and the budget of %v is not spent", tried, trialBudget)
		}
	}
	if tried == 0 {
		t.Fatal("closed before any trial")
	}
	spentIn := time.Since(start)
	each := trialBudget / time.Duration(tried) // what one trial cost: the budget went into this many
	t.Logf("%d trials of %d keys spent the budget in %v", tried, len(k.keys), spentIn.Round(time.Millisecond))

	// From here the gate lets through a tenth of a second's trials each second and
	// no more, however hard it is pushed; and turning the rest away costs next to
	// nothing. (Not "no trial at all": the budget refills as time passes, and on a
	// slow machine a few milliseconds pass between any two lines of a test.)
	const window = 300 * time.Millisecond
	start = time.Now()
	attempts, trials := 0, 0
	for time.Since(start) < window {
		attempts++
		_, _, _, err := k.accept(cfg, junk, -1, &net.UDPAddr{})
		switch {
		case errors.Is(err, errBusy):
		case errors.Is(err, crypto.ErrAuth):
			trials++
		default:
			t.Fatalf("junk handshake: %v", err)
		}
	}
	elapsed := time.Since(start)
	allowed := time.Duration(float64(elapsed)*float64(trialBudget)/float64(time.Second)) + each
	if took := time.Duration(trials) * each; took > allowed*3/2 {
		t.Fatalf("with the budget spent, %d trials (about %v) in %v: more than the %v the budget allows", trials, took, elapsed, allowed)
	}
	if attempts < 20*(trials+1) {
		t.Fatalf("%d attempts in %v of which %d were tried: turning a handshake away must cost next to nothing", attempts, elapsed, trials)
	}
}

// shake makes a handshake from c under psk and reports whether the server answered
// with a session.
func shake(t *testing.T, c *net.UDPConn, psk []byte, cfg Config) bool {
	t.Helper()
	init, err := crypto.NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	hello, _ := init.Hello()
	var obf *obfs.Obfuscator
	if cfg.Obfs {
		obf = obfs.New(psk, cfg.obfsMode())
		hello = obf.Wrap(hello)
	}
	if _, err := c.Write(hello); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	if err != nil {
		return false
	}
	resp := buf[:n]
	if obf != nil {
		if resp, err = obf.Unwrap(resp); err != nil {
			return false
		}
	}
	_, err = init.Finish(resp)
	return err == nil
}

// With the budget spent, a peer coming back from an address the server has seen
// it at is still served -- its key is known, no trial of every key is needed --
// while the same peer from a new address has to wait.
func TestKnownAddressReconnectsWhileTheBudgetIsSpent(t *testing.T) {
	for _, obfsOn := range []bool{false, true} {
		name := "plain"
		if obfsOn {
			name = "obfs"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cfg, keys := manyKeys(8, obfsOn)
			srvConn := udpListen(t)
			defer srvConn.Close()
			srv := NewServer(srvConn, startEcho(ctx, t), cfg)
			go srv.Run(ctx)
			addr := srvConn.LocalAddr().(*net.UDPAddr)
			dial := func() *net.UDPConn {
				c, err := net.DialUDP("udp", nil, addr)
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			known, stranger := dial(), dial()
			defer known.Close()
			defer stranger.Close()

			if !shake(t, known, keys[5], cfg) {
				t.Fatal("first handshake got no answer")
			}
			srv.keys.gate.spent(time.Hour, time.Now()) // the budget is gone for the length of this test
			if !shake(t, known, keys[5], cfg) {
				t.Fatal("a peer coming back from its known address got no answer while the budget was spent")
			}
			if shake(t, stranger, keys[5], cfg) {
				t.Fatal("a handshake from an unknown address was tried with the budget spent")
			}
			srv.keys.gate.spent(-time.Hour, time.Now()) // given back, through the gate's own lock: the server is running
			if !shake(t, stranger, keys[5], cfg) {
				t.Fatal("a handshake from an unknown address got no answer with the budget restored")
			}
		})
	}
}

// Handshakes that fail are logged as a count, not one line each: they arrive at
// whatever rate a stranger chooses to send them.
func TestFailedHandshakesAreLoggedAsACount(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logs syncBuffer
	cfg, _ := manyKeys(2, false)
	cfg.Logger = log.New(&logs, "", 0)
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)
	c, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	junk := make([]byte, crypto.HSPadTo)
	for i := 0; i < 300; i++ {
		_, _ = rand.Read(junk[4:])
		_, _ = c.Write(junk)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(logs.String(), "did not complete") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // let the rest arrive
	if n := strings.Count(logs.String(), "did not complete"); n != 1 {
		t.Fatalf("%d log lines for 300 failed handshakes in one burst, want 1:\n%.600s", n, logs.String())
	}
}
