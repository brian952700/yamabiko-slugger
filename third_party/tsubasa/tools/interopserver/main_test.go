// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"io"
	"net"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
)

func TestV1RejectServerReturnsVersionError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk := bytes.Repeat([]byte{0x42}, crypto.PSKSize)
	port, err := startV1RejectServer(ctx, psk)
	if err != nil {
		t.Fatal(err)
	}

	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))

	init, err := crypto.NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	obf := obfs.New(psk, obfs.ModeQUIC)
	if _, err := c.Write(obf.Wrap(hello)); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := obf.Unwrap(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	_, err = init.Finish(inner)
	var verr *crypto.VersionError
	if !errors.As(err, &verr) {
		t.Fatalf("Finish err = %v, want *crypto.VersionError", err)
	}
	if verr.PeerMin != 1 || verr.PeerMax != 1 || verr.Min != crypto.MinVersion || verr.Max != crypto.Version {
		t.Fatalf("VersionError = %+v, want peer 1..1 local %d..%d", verr, crypto.MinVersion, crypto.Version)
	}
}

func TestTCPSinkChecksum(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr, err := startTCPSink(ctx, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))

	payload := bytes.Repeat([]byte("yamabiko-v310-wire-v2!"), 1024)
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	var out [12]byte
	if _, err := io.ReadFull(c, out[:]); err != nil {
		t.Fatal(err)
	}
	gotCount := binary.BigEndian.Uint64(out[0:8])
	gotHash := binary.BigEndian.Uint32(out[8:12])
	h := fnv.New32a()
	_, _ = h.Write(payload)
	if gotCount != uint64(len(payload)) || gotHash != h.Sum32() {
		t.Fatalf("sink got count=%d hash=%#x, want count=%d hash=%#x", gotCount, gotHash, len(payload), h.Sum32())
	}
}
