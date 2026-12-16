// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package relay

import (
	"bytes"
	"net"
	"testing"
	"time"
)

// A batch goes out as segmented messages and arrives as the datagrams it
// was: runs of one full size to one address cut by the kernel, a shorter one
// ending a run, a change of address starting another, small datagrams alone.
func TestBatchWriterSegments(t *testing.T) {
	recvA, recvB := udpListen(t), udpListen(t)
	defer recvA.Close()
	defer recvB.Close()
	send := udpListen(t)
	defer send.Close()
	b := newBatchWriter(send)
	if b == nil {
		t.Fatal("no batch writer for a UDP socket")
	}
	a, bb := recvA.LocalAddr().(*net.UDPAddr), recvB.LocalAddr().(*net.UDPAddr)
	// 0-4: a run cut by a shorter one; 5-6; 7-8 to another address; 9-18 ten
	// of one size, cut at gsoMaxSegments; 19, 20 small, alone; 21.
	sizes := []int{1200, 1200, 1200, 1200, 1100, 1200, 1200, 1200, 1200}
	to := []*net.UDPAddr{a, a, a, a, a, a, a, bb, bb}
	for i := 0; i < 10; i++ {
		sizes, to = append(sizes, 1200), append(to, a)
	}
	sizes, to = append(sizes, 700, 700, 1200), append(to, a, a, a)
	var bufs [][]byte
	for i, n := range sizes {
		bufs = append(bufs, bytes.Repeat([]byte{byte(i + 1)}, n))
	}
	if err := b.write(bufs, to, true); err != nil {
		t.Fatal(err)
	}
	if b.noGSO {
		t.Fatalf("segmentation refused: %v", b.takeRefusal())
	}
	read := func(c *net.UDPConn, want []int) {
		buf := make([]byte, 2048)
		for _, i := range want {
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := c.Read(buf)
			if err != nil {
				t.Fatalf("datagram %d: %v", i, err)
			}
			if !bytes.Equal(buf[:n], bufs[i]) {
				t.Fatalf("datagram %d: %d bytes of %d, first %d", i, n, len(bufs[i]), buf[0])
			}
		}
	}
	read(recvA, []int{0, 1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21})
	read(recvB, []int{7, 8})
	// 0-4, 5-6, 7-8, 9-16, 17-18, 19, 20, 21: eight messages for twenty-two.
	if got := len(b.msgs); got != 8 {
		t.Fatalf("%d messages for the batch, want 8", got)
	}
}
