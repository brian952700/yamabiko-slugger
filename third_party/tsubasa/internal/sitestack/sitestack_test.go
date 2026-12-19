// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package sitestack

import (
	"bufio"
	"net"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/faketcp"
)

// A stranger's flow -- its packets as they come off the wire -- is answered,
// and what it sends reaches the site, and the site's answer comes back.
func TestAStrangerTalksToTheSite(t *testing.T) {
	site, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()
	go func() {
		for {
			c, err := site.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				_, _ = c.Write([]byte("the site heard " + line))
			}()
		}
	}()
	wire := make(chan []byte, 256)
	s, err := New(site.Addr().String(), func(p []byte) error {
		wire <- append([]byte(nil), p...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// The stranger: a TCP flow from 192.0.2.7 to the server's 198.51.100.1:443.
	cIP, sIP := [4]byte{192, 0, 2, 7}, [4]byte{198, 51, 100, 1}
	st := faketcp.NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	s.Inject(st.Open())
	next := func(what string) []byte {
		t.Helper()
		select {
		case p := <-wire:
			return p
		case <-time.After(3 * time.Second):
			t.Fatalf("no %s in 3 s", what)
			return nil
		}
	}
	answer, _ := st.OnPacket(next("SYN-ACK"))
	if !st.Established() || len(answer) != 1 {
		t.Fatal("the stranger's SYN was not answered with a SYN-ACK")
	}
	s.Inject(answer[0])
	s.Inject(st.Seal([]byte("hello\n")))
	end := time.Now().Add(3 * time.Second)
	for time.Now().Before(end) {
		_, got := st.OnPacket(next("answer"))
		for _, d := range got {
			if string(d) == "the site heard hello\n" {
				return
			}
			t.Fatalf("the stranger was sent %q", d)
		}
	}
	t.Fatal("the site's answer did not come back in 3 s")
}
