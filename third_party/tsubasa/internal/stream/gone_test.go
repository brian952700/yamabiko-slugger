// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"context"
	"io"
	"testing"
	"time"
)

// A connection whose far end is a new one -- the server restarted, or let
// its side go while this one kept it -- reports having heard packets the
// new one never sent, and drops the new one's as heard already: nothing
// gets through. The new one says so, and both close, so that what this end
// opens next goes on a connection of its own.
func TestAConnectionWhoseFarEndIsNewCloses(t *testing.T) {
	cl, sv, up, down := pair(t, pathSpec{delay: 5 * time.Millisecond}, nil)
	go func() {
		s, err := sv.Accept(context.Background())
		if err != nil {
			return
		}
		_, _ = io.Copy(s, s)
		_ = s.CloseWrite()
	}()
	// Enough of the old server's packets that the new one's numbers are
	// all below what the client has heard.
	s, err := cl.Open("echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	data := randomBytes(400 << 10)
	go func() {
		_, _ = s.Write(data)
		_ = s.CloseWrite()
	}()
	if got, err := io.ReadAll(s); err != nil || len(got) != len(data) {
		t.Fatalf("the echo before the restart: %d of %d bytes, %v", len(got), len(data), err)
	}

	// The server goes, and a new one takes its place on the same path.
	sv.Close()
	fresh := New(Config{Client: false, Send: down.send, MaxPacket: func() int { return 1300 }})
	t.Cleanup(fresh.Close)
	up.mu.Lock()
	up.deliver = fresh.Receive
	up.mu.Unlock()
	go func() {
		s, err := fresh.Accept(context.Background())
		if err == nil {
			_, _ = io.Copy(s, s)
		}
	}()

	// The client goes on as it was.
	s2, err := cl.Open("echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s2.Write([]byte("after the restart"))
	for name, c := range map[string]*Conn{"the client's connection": cl, "the new server's": fresh} {
		select {
		case <-c.Done():
		case <-time.After(3 * time.Second):
			dump(t, "client", cl)
			dump(t, "new server", fresh)
			t.Fatalf("%s did not close in 3 s", name)
		}
	}
}
