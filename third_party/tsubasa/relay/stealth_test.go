// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/AFK-in-RL/tsubasa/streamconn"
)

func TestObfsQUICAndDTLS(t *testing.T) {
	psk := bytes.Repeat([]byte{0x5a}, crypto.PSKSize)
	q := obfs.New(psk, obfs.ModeQUIC)
	d := obfs.New(psk, obfs.ModeDTLS)

	// Data packet with non-zero session ID
	pkt1 := append([]byte{0x12, 0x34, 0x56, 0x78}, bytes.Repeat([]byte{0xaa}, 40)...)
	pkt2 := append([]byte{0x12, 0x34, 0x56, 0x78}, bytes.Repeat([]byte{0xbb}, 40)...)
	w1 := q.Wrap(pkt1)
	w2 := q.Wrap(pkt2)

	// RFC 9000 Short Header: top two bits must be 01 (0x40..0x7F)
	if w1[0]&0xC0 != 0x40 || w2[0]&0xC0 != 0x40 {
		t.Fatalf("QUIC short header bits invalid: %02x %02x", w1[0], w2[0])
	}
	// Session-stable DCID, NOT equal to raw sid
	if !bytes.Equal(w1[1:5], w2[1:5]) {
		t.Fatalf("QUIC DCID not stable within session: %x vs %x", w1[1:5], w2[1:5])
	}
	if bytes.Equal(w1[1:5], pkt1[0:4]) {
		t.Fatal("QUIC DCID leaked raw session ID")
	}
	// Mode-agnostic unwrap across modes
	out, err := d.Unwrap(w1)
	if err != nil || !bytes.Equal(out, pkt1) {
		t.Fatalf("unwrap QUIC failed: %v", err)
	}
	sid, ok := d.PeekSID(w1)
	if !ok || sid != 0x12345678 {
		t.Fatalf("PeekSID got %x (%v), want 12345678", sid, ok)
	}

	// DTLS 1.2 header check
	wd := d.Wrap(pkt1)
	if wd[0] != 0x17 || wd[1] != 0xfe || wd[2] != 0xfd {
		t.Fatalf("DTLS prefix got %x, want 17fefd", wd[:3])
	}
	out2, err := q.Unwrap(wd)
	if err != nil || !bytes.Equal(out2, pkt1) {
		t.Fatalf("unwrap DTLS failed: %v", err)
	}
}

func TestParsePortRange(t *testing.T) {
	lo, hi, err := ParsePortRange("15000-15999")
	if err != nil || lo != 15000 || hi != 15999 {
		t.Fatalf("got (%d, %d, %v)", lo, hi, err)
	}
	lo, hi, err = ParsePortRange("")
	if err != nil || lo != 0 || hi != 0 {
		t.Fatalf("empty got (%d, %d, %v)", lo, hi, err)
	}
	if _, _, err := ParsePortRange("16000-15000"); err == nil {
		t.Fatal("expected error for reversed range")
	}
}

func TestStreamServerHTTPMasquerade(t *testing.T) {
	// Fake upstream website
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Masq", "ok")
		_, _ = io.WriteString(w, "hello-real-site")
	}))
	defer upstream.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cfg := probeCfg()
	cfg.TCPMasquerade = upstream.URL
	srv := NewStreamServer(ln, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Run(ctx) }()

	// An HTTP prober hitting the tsubasa TCP listener should get the upstream website!
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + ln.Addr().String() + "/test")
	if err != nil {
		t.Fatalf("HTTP probe failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "hello-real-site" || resp.Header.Get("X-Masq") != "ok" {
		t.Fatalf("unexpected masquerade response: status=%d hdr=%q body=%q", resp.StatusCode, resp.Header.Get("X-Masq"), string(body))
	}
}

func TestPathMemoryCGNATAntiPoisoning(t *testing.T) {
	s := &Server{}
	key := &serverKey{}
	now := time.Unix(1_700_000_000, 0)

	// 1. Samples below pathMemoryMinBw (512 KiB/s) are ignored completely.
	s.rememberPath(key, netip.MustParseAddr("100.64.10.1"), rstream.Stats{
		Filled:    true,
		Bandwidth: 200 << 10,
		MinRTT:    80 * time.Millisecond,
	}, now)
	if r, _ := s.recallPath(key, netip.MustParseAddr("100.64.10.1"), now); r != nil {
		t.Fatalf("tiny sample (<512 KiB/s) poisoned pathmemory: %+v", r)
	}

	// 2. Fast user on 100.64.10.1 records 16 MB/s.
	s.rememberPath(key, netip.MustParseAddr("100.64.10.1"), rstream.Stats{
		Filled:    true,
		Bandwidth: 16e6,
		MinRTT:    80 * time.Millisecond,
	}, now)

	// 3. Slower neighbor on shared CGNAT /24 (100.64.10.2) records 2 MB/s:
	//    its own /32 gets 2 MB/s, while shared /24 and /16 keep 16 MB/s!
	s.rememberPath(key, netip.MustParseAddr("100.64.10.2"), rstream.Stats{
		Filled:    true,
		Bandwidth: 2e6,
		MinRTT:    80 * time.Millisecond,
	}, now.Add(time.Minute))

	if r, lvl := s.recallPath(key, netip.MustParseAddr("100.64.10.2"), now.Add(2*time.Minute)); r == nil || lvl != 0 || r.Bandwidth != 2e6 {
		t.Fatalf("neighbor /32 got lvl=%d r=%+v, want lvl=0 bw=2e6", lvl, r)
	}
	if r, lvl := s.recallPath(key, netip.MustParseAddr("100.64.10.99"), now.Add(2*time.Minute)); r == nil || lvl != 1 || r.Bandwidth != 8e6 {
		t.Fatalf("shared CGNAT /24 was downgraded by slower neighbor: lvl=%d r=%+v, want lvl=1 bw=8e6", lvl, r)
	}
	if r, lvl := s.recallPath(key, netip.MustParseAddr("100.64.99.1"), now.Add(2*time.Minute)); r == nil || lvl != 2 || r.Bandwidth != 4e6 {
		t.Fatalf("shared CGNAT /16 was downgraded by slower neighbor: lvl=%d r=%+v, want lvl=2 bw=4e6", lvl, r)
	}
}

func TestServerSendBufferScaling(t *testing.T) {
	const lowRAM = 180 << 20
	const highRAM = 768 << 20
	for _, tc := range []struct {
		mem    int64
		active int
		want   int
	}{
		{lowRAM, 1, 4 << 20},
		{lowRAM, 2, 4 << 20},
		{lowRAM, 3, 2 << 20},
		{lowRAM, 4, 2 << 20},
		{lowRAM, 5, 1 << 20},
		{highRAM, 1, 8 << 20},
		{highRAM, 4, 8 << 20},
		{highRAM, 5, 4 << 20},
	} {
		if got := serverSendBuffer(tc.mem, tc.active); got != tc.want {
			t.Fatalf("serverSendBuffer(%d, %d) = %d, want %d", tc.mem, tc.active, got, tc.want)
		}
	}
}

func ipv4HeaderChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func TestMarkIPv4ECN(t *testing.T) {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	pkt[1] = 0x02 // ECT(0)
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], []byte{10, 9, 0, 1})
	copy(pkt[16:20], []byte{10, 9, 0, 2})
	binary.BigEndian.PutUint16(pkt[10:12], ipv4HeaderChecksum(pkt[:20]))

	if !markIPv4ECN(pkt) || (pkt[1]&0x03) != 0x03 {
		t.Fatalf("ECT(0) packet was not marked CE: tos=%02x", pkt[1])
	}
	if rem := ipv4HeaderChecksum(pkt[:20]); rem != 0 {
		t.Fatalf("RFC 1624 incremental checksum invalid after ECN mark: residual=%04x", rem)
	}

	// Not-ECT packet must not be marked.
	notECT := append([]byte(nil), pkt...)
	notECT[1] = 0x00
	if markIPv4ECN(notECT) {
		t.Fatal("Not-ECT packet should not be marked")
	}
}

func TestStreamConnWriteMsgs(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	writer := streamconn.New(a, maxDatagram)
	reader := streamconn.New(b, maxDatagram)

	msgs := [][]byte{
		bytes.Repeat([]byte{0x11}, 500),
		bytes.Repeat([]byte{0x22}, 1400),
		bytes.Repeat([]byte{0x33}, 64),
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- writer.WriteMsgs(msgs)
	}()

	buf := make([]byte, 4096)
	for i, want := range msgs {
		n, err := reader.ReadMsg(buf)
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatalf("msg %d mismatch: len=%d err=%v", i, n, err)
		}
	}
	if err := <-errCh; err != nil {
		t.Fatalf("WriteMsgs: %v", err)
	}
}

func TestServerStreamsReturnOnInboundPath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Echo TCP target for 4 concurrent sharded StreamConns.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	psk := crypto.DerivePSK("sharded-4path-return-test")
	cfg := Config{
		PSK:     psk,
		MaxWire: 1360,
		Policy:  sizing.Auto,
		Streams: true,
		noPQ:    true,
	}
	srvConn := udpListen(t)
	defer srvConn.Close()
	srv := NewServer(srvConn, startEcho(ctx, t), cfg)
	// Allow loopback target in unit test.
	srv.streamDial = func(ctx context.Context, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	go srv.Run(ctx)

	var socks [4]*net.UDPConn
	for i := 0; i < 4; i++ {
		c, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		socks[i] = c
	}

	init, err := cfg.newInitiator()
	if err != nil {
		t.Fatal(err)
	}
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := socks[0].Write(hello); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, maxDatagram)
	_ = socks[0].SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := socks[0].Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := init.Finish(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	cl, err := link.New(sess, sizing.Window{}, 1360, sizing.Auto)
	if err != nil {
		t.Fatal(err)
	}
	cl.OpenPaths(4)

	// Open 4 sharded rstream.Conns, each pinned to socket i / path i with distinct token.
	var conns [4]*rstream.Conn
	var rxOnSock [4]atomic.Int32
	for i := 0; i < 4; i++ {
		path := uint8(i)
		token := uint32(0x9000 + i)
		sc := rstream.New(rstream.Config{
			Client:     true,
			MaxPacket:  cl.MaxStreamPayload,
			TailRepair: true,
			Send: func(p []byte) error {
				w, err := cl.EncodeStreamOn(path, token, p)
				if err != nil {
					return err
				}
				_, err = socks[path].Write(w)
				return err
			},
		})
		defer sc.Close()
		conns[i] = sc
	}

	// Reader goroutine per socket: verify server replies for token 0x9000+i arrive on socket i!
	stopReaders := make(chan struct{})
	defer close(stopReaders)
	for i := 0; i < 4; i++ {
		idx := i
		go func() {
			rbuf := make([]byte, maxDatagram)
			for {
				select {
				case <-stopReaders:
					return
				default:
				}
				_ = socks[idx].SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				rn, rerr := socks[idx].Read(rbuf)
				if rerr != nil {
					continue
				}
				evs, _, _, derr := cl.DecodeOn(rbuf[:rn])
				if derr != nil {
					continue
				}
				for _, ev := range evs {
					if ev.Type == link.EventStream {
						shard := int(ev.Token - 0x9000)
						if shard == idx {
							rxOnSock[idx].Add(1)
						}
						if shard >= 0 && shard < 4 {
							conns[shard].Receive(ev.Data)
						}
					}
				}
			}
		}()
	}

	for i := 0; i < 4; i++ {
		st, err := conns[i].Open(echoLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		payload := bytes.Repeat([]byte{byte('A' + i)}, 8192)
		if _, err := st.Write(payload); err != nil {
			t.Fatal(err)
		}
		_ = st.CloseWrite()
		got, err := io.ReadAll(st)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("shard %d echo mismatch: got %d bytes, err=%v", i, len(got), err)
		}
		_ = st.Close()
	}

	for i := 0; i < 4; i++ {
		if rxOnSock[i].Load() == 0 {
			t.Fatalf("shard %d received 0 server stream packets on its pinned path/socket %d", i, i)
		}
	}
}
