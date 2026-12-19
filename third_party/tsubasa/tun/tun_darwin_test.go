// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build darwin

package tun

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A packet the system sends to the interface's peer is read from the device,
// and one written to the device for the interface's own address reaches the
// socket it is for.
func TestAUtunCarriesPacketsBothWays(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	d, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if !strings.HasPrefix(d.Name(), "utun") {
		t.Fatalf("the interface is named %q", d.Name())
	}
	if out, err := exec.Command("ifconfig", d.Name(), "inet", "10.123.0.1", "10.123.0.2", "up").CombinedOutput(); err != nil {
		t.Fatalf("%v (%s)", err, strings.TrimSpace(string(out)))
	}
	c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.IPv4(10, 123, 0, 1)}, &net.UDPAddr{IP: net.IPv4(10, 123, 0, 2), Port: 9})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	said := []byte("out by the adapter and back")
	if _, err := c.Write(said); err != nil {
		t.Fatal(err)
	}
	_ = d.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2000)
	var p []byte
	for p == nil {
		n, err := d.Read(buf)
		if err != nil {
			t.Fatalf("the packet did not come out of the device: %v", err)
		}
		if n >= 28 && buf[0]>>4 == 4 && buf[9] == 17 && bytes.HasSuffix(buf[:n], said) {
			p = buf[:n] // the system sends other things of its own on a new interface
		}
	}
	if !net.IP(p[16:20]).Equal(net.IPv4(10, 123, 0, 2)) {
		t.Fatalf("the packet read is for %v", net.IP(p[16:20]))
	}
	// The same packet, turned about: from the peer to the socket.
	h := int(p[0]&0x0f) * 4
	var src [4]byte
	copy(src[:], p[12:16])
	copy(p[12:16], p[16:20])
	copy(p[16:20], src[:])
	p[h], p[h+1], p[h+2], p[h+3] = p[h+2], p[h+3], p[h], p[h+1]
	p[h+6], p[h+7] = 0, 0 // no UDP checksum, as IPv4 allows
	if _, err := d.Write(p); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 200)
	n, err := c.Read(got)
	if err != nil || !bytes.Equal(got[:n], said) {
		t.Fatalf("the socket read %q (%v), want %q", got[:n], err, said)
	}
	// Closed, the interface is gone.
	name := d.Name()
	d.Close()
	if err := exec.Command("ifconfig", name).Run(); err == nil {
		t.Fatalf("%s is still there after Close", name)
	}
}

// An interface asked for by a name of the system's is that one, or an error.
func TestAUtunIsHadByName(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	d, err := Open("utun97")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if d.Name() != "utun97" {
		t.Fatalf("asked for utun97, got %s", d.Name())
	}
	if again, err := Open("utun97"); err == nil {
		again.Close()
		t.Fatal("utun97 was opened twice")
	}
}
