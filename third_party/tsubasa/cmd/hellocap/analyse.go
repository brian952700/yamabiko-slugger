// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/AFK-in-RL/tsubasa/internal/mimic"
)

var extNames = map[uint16]string{
	0: "server_name", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats",
	13: "signature_algorithms", 16: "alpn", 18: "signed_certificate_timestamp", 21: "padding",
	23: "extended_master_secret", 27: "compress_certificate", 35: "session_ticket",
	41: "pre_shared_key", 42: "early_data", 43: "supported_versions", 45: "psk_key_exchange_modes",
	51: "key_share", 57: "quic_transport_parameters", 17513: "application_settings(old)",
	17613: "application_settings", 0xfe0d: "encrypted_client_hello", 0xff01: "renegotiation_info",
}

func extName(t uint16) string {
	if mimic.IsGREASE(t) {
		return "GREASE"
	}
	if n, ok := extNames[t]; ok {
		return n
	}
	return fmt.Sprintf("ext_%d", t)
}

// hello is one ClientHello seen, and where.
type hello struct {
	where string
	h     *mimic.ClientHello
	raw   []byte
}

func analyse(path string, verbose bool, emit string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if emit != "" {
		if err := os.MkdirAll(emit, 0o755); err != nil {
			return err
		}
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)

	type conn struct {
		first  string
		stream mimic.CryptoStream
		pkts   int
	}
	conns := map[string]*conn{} // by run + DCID
	var order []string
	var hellos []hello
	for line := 0; sc.Scan(); line++ {
		var r record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return fmt.Errorf("line %d: %v", line+1, err)
		}
		b, err := hex.DecodeString(r.Hex)
		if err != nil {
			return fmt.Errorf("line %d: %v", line+1, err)
		}
		switch r.Proto {
		case "tcp":
			fmt.Printf("\n== tcp  %6d ms  from %s  run %q  %d bytes\n", r.MS, r.From, r.Run, len(b))
			raw := describeTLSRecords(b)
			if raw != nil {
				if h, _, err := mimic.ParseClientHello(raw); err == nil {
					hellos = append(hellos, hello{where: fmt.Sprintf("tcp %s", r.From), h: h, raw: raw})
				} else {
					fmt.Printf("   the handshake bytes are not a ClientHello: %v\n", err)
				}
			}
		case "udp":
			fmt.Printf("\n== udp  %6d ms  from %s  run %q  datagram of %d bytes\n", r.MS, r.From, r.Run, len(b))
			for off := 0; off < len(b); {
				h, err := mimic.ParseInitialHeader(b[off:])
				if err != nil {
					fmt.Printf("   at %d: not an Initial (%v): first byte %#02x, %d bytes left\n", off, err, b[off], len(b)-off)
					break
				}
				pkt := b[off : off+h.End]
				keys, err := mimic.DeriveInitialSecrets(h.DCID)
				if err != nil {
					return err
				}
				hdr, pn, payload, err := keys.Client.Open(pkt, h.PNOffset, -1)
				if err != nil {
					fmt.Printf("   at %d: Initial, DCID %x: does not open under the client keys of its DCID\n", off, h.DCID)
					off += h.End
					continue
				}
				pnLen := len(hdr) - h.PNOffset
				lenSize := h.PNOffset - (7 + len(h.DCID) + len(h.SCID) + varintSize(uint64(len(h.Token))) + len(h.Token))
				fmt.Printf("   Initial at %d, %d bytes: first byte %#02x, DCID %d bytes (%x), SCID %d bytes, token %d bytes, length field in %d bytes, packet number %d in %d bytes, payload %d bytes\n",
					off, h.End, hdr[0], len(h.DCID), h.DCID, len(h.SCID), len(h.Token), lenSize, pn, pnLen, len(payload))
				frames, err := mimic.ParseFrames(payload)
				if err != nil {
					fmt.Printf("     frames: %v\n", err)
				}
				key := r.Run + "/" + hex.EncodeToString(h.DCID)
				c := conns[key]
				if c == nil {
					c = &conn{first: fmt.Sprintf("udp %s DCID %x", r.From, h.DCID)}
					conns[key] = c
					order = append(order, key)
				}
				c.pkts++
				for _, fr := range frames {
					switch fr.Type {
					case mimic.FrameCrypto:
						fmt.Printf("     %4d  CRYPTO   %4d bytes of the stream from %d (frame %d bytes: offset in %d, length in %d)\n",
							fr.Start, len(fr.Data), fr.Offset, fr.Len, varintSizeAt(payload, fr.Start+1), varintSizeAt(payload, fr.Start+1+varintSizeAt(payload, fr.Start+1)))
						c.stream.Add(fr.Offset, fr.Data)
					case mimic.FramePadding:
						fmt.Printf("     %4d  PADDING  %4d bytes\n", fr.Start, fr.Len)
					case mimic.FramePing:
						fmt.Printf("     %4d  PING\n", fr.Start)
					default:
						fmt.Printf("     %4d  frame type %#x, %d bytes\n", fr.Start, fr.Type, fr.Len)
					}
				}
				off += h.End
			}
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	for _, key := range order {
		c := conns[key]
		raw := c.stream.Contiguous()
		h, n, err := mimic.ParseClientHello(raw)
		if err != nil {
			fmt.Printf("\n%s: %d packets, %d contiguous bytes of handshake, not a whole ClientHello (%v)\n", c.first, c.pkts, len(raw), err)
			continue
		}
		hellos = append(hellos, hello{where: c.first, h: h, raw: raw[:n]})
	}
	for i, x := range hellos {
		fmt.Printf("\n-- ClientHello %d (%s), %d bytes\n", i, x.where, len(x.raw))
		describeHello(x.h, verbose)
		if emit != "" {
			name := filepath.Join(emit, fmt.Sprintf("hello-%d.bin", i))
			if err := os.WriteFile(name, x.raw, 0o644); err != nil {
				return err
			}
		}
	}
	compare(hellos)
	return nil
}

func varintSize(v uint64) int {
	switch {
	case v < 1<<6:
		return 1
	case v < 1<<14:
		return 2
	case v < 1<<30:
		return 4
	}
	return 8
}

func varintSizeAt(b []byte, i int) int {
	if i >= len(b) {
		return 0
	}
	return 1 << (b[i] >> 6)
}

// describeTLSRecords prints the TLS records the bytes begin with and returns
// the handshake bytes of the leading handshake records, joined.
func describeTLSRecords(b []byte) []byte {
	var hs []byte
	for i := 0; i+5 <= len(b); {
		typ, ver, n := b[i], binary.BigEndian.Uint16(b[i+1:]), int(binary.BigEndian.Uint16(b[i+3:]))
		if i+5+n > len(b) {
			fmt.Printf("   record at %d: type %d version %#04x says %d bytes, %d are here\n", i, typ, ver, n, len(b)-i-5)
			break
		}
		fmt.Printf("   record at %d: type %d, version %#04x, %d bytes\n", i, typ, ver, n)
		if typ == 22 {
			hs = append(hs, b[i+5:i+5+n]...)
		}
		i += 5 + n
	}
	return hs
}

func u16list(b []byte) []uint16 {
	var out []uint16
	for i := 0; i+2 <= len(b); i += 2 {
		out = append(out, binary.BigEndian.Uint16(b[i:]))
	}
	return out
}

func fmtU16s(v []uint16) string {
	var s []string
	for _, x := range v {
		if mimic.IsGREASE(x) {
			s = append(s, "GREASE")
		} else {
			s = append(s, fmt.Sprintf("%04x", x))
		}
	}
	return strings.Join(s, " ")
}

func describeHello(h *mimic.ClientHello, verbose bool) {
	fmt.Printf("   version %#04x, session id %d bytes, compression %x, server name %q\n", h.Version, len(h.SessionID), h.Compression, h.ServerName())
	fmt.Printf("   cipher suites: %s\n", fmtU16s(h.CipherSuites))
	for i, e := range h.Extensions {
		detail := ""
		switch {
		case e.Type == mimic.ExtKeyShare:
			var parts []string
			for _, ks := range h.KeyShares() {
				g := fmt.Sprintf("%04x", ks.Group)
				if mimic.IsGREASE(ks.Group) {
					g = "GREASE"
				}
				parts = append(parts, fmt.Sprintf("%s:%d", g, len(ks.Key)))
			}
			detail = "group:key bytes  " + strings.Join(parts, "  ")
		case e.Type == mimic.ExtSupportedGroups && len(e.Data) >= 2:
			detail = fmtU16s(u16list(e.Data[2:]))
		case e.Type == mimic.ExtSupportedVersions && len(e.Data) >= 1:
			detail = fmtU16s(u16list(e.Data[1:]))
		case e.Type == 13 && len(e.Data) >= 2:
			detail = fmtU16s(u16list(e.Data[2:]))
		case e.Type == mimic.ExtALPN || e.Type == 17513 || e.Type == 17613:
			detail = fmt.Sprintf("%q", alpnList(e.Data))
		case e.Type == mimic.ExtEncryptedClientHello:
			detail = describeECH(e.Data)
		case e.Type == mimic.ExtQUICTransportParams:
			detail = describeTransportParams(e.Data)
		case e.Type == 27 && len(e.Data) >= 1:
			detail = fmtU16s(u16list(e.Data[1:]))
		case e.Type == 45 || e.Type == 11 || e.Type == 5:
			detail = hex.EncodeToString(e.Data)
		}
		fmt.Printf("   %2d  %-28s %5d bytes  %s\n", i, fmt.Sprintf("%s (%d)", extName(e.Type), e.Type), len(e.Data), detail)
		if verbose {
			fmt.Printf("         %x\n", e.Data)
		}
	}
}

func alpnList(b []byte) []string {
	var out []string
	if len(b) < 2 {
		return out
	}
	b = b[2:]
	for len(b) > 0 && int(b[0]) < len(b) {
		out = append(out, string(b[1:1+int(b[0])]))
		b = b[1+int(b[0]):]
	}
	return out
}

// describeECH reads an outer encrypted_client_hello extension: its type byte,
// the cipher suite, the config id, and the lengths of the encapsulated key and
// of the payload.
func describeECH(b []byte) string {
	if len(b) < 10 || b[0] != 0 {
		return fmt.Sprintf("type %d", b[0])
	}
	kdf, aead, id := binary.BigEndian.Uint16(b[1:]), binary.BigEndian.Uint16(b[3:]), b[5]
	encLen := int(binary.BigEndian.Uint16(b[6:]))
	if 8+encLen+2 > len(b) {
		return "outer, cut short"
	}
	payLen := int(binary.BigEndian.Uint16(b[8+encLen:]))
	return fmt.Sprintf("outer: kdf %#04x aead %#04x config id %d, enc %d bytes, payload %d bytes", kdf, aead, id, encLen, payLen)
}

func readVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n
}

func describeTransportParams(b []byte) string {
	var parts []string
	for len(b) > 0 {
		id, n := readVarint(b)
		if n == 0 {
			break
		}
		b = b[n:]
		l, n := readVarint(b)
		if n == 0 || l > uint64(len(b)-n) {
			break
		}
		val := b[n : n+int(l)]
		b = b[n+int(l):]
		s := fmt.Sprintf("%#x=%x", id, val)
		if id >= 27 && (id-27)%31 == 0 {
			s = fmt.Sprintf("GREASE(%d bytes)", len(val))
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}

// compare says, over all the ClientHellos seen, what is the same in every one
// and what is not: which is what a template may fix and what it must draw.
func compare(hellos []hello) {
	if len(hellos) < 2 {
		return
	}
	fmt.Printf("\n==== across %d ClientHellos\n", len(hellos))
	sizes := map[int]int{}
	orders := map[string]int{}
	type stat struct {
		seen    int
		lengths map[int]int
		bodies  map[string]int
		at      map[int]int
	}
	stats := map[string]*stat{}
	for _, x := range hellos {
		sizes[len(x.raw)]++
		var names []string
		for i, e := range x.h.Extensions {
			n := extName(e.Type)
			names = append(names, n)
			st := stats[n]
			if st == nil {
				st = &stat{lengths: map[int]int{}, bodies: map[string]int{}, at: map[int]int{}}
				stats[n] = st
			}
			st.seen++
			st.lengths[len(e.Data)]++
			st.bodies[string(e.Data)]++
			st.at[i]++
		}
		orders[strings.Join(names, ",")]++
	}
	fmt.Printf("sizes: %v\n", sizes)
	fmt.Printf("distinct extension orders: %d\n", len(orders))
	var names []string
	for n := range stats {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		st := stats[n]
		var pos []int
		for p := range st.at {
			pos = append(pos, p)
		}
		sort.Ints(pos)
		var lens []int
		for l := range st.lengths {
			lens = append(lens, l)
		}
		sort.Ints(lens)
		fmt.Printf("  %-28s in %2d, lengths %v, %d distinct bodies, at positions %v\n", n, st.seen, lens, len(st.bodies), pos)
	}
	// The fixed fields.
	first := hellos[0].h
	sameSuites, sameSID, sameComp := true, true, true
	for _, x := range hellos[1:] {
		if fmtU16s(x.h.CipherSuites) != fmtU16s(first.CipherSuites) {
			sameSuites = false
		}
		if len(x.h.SessionID) != len(first.SessionID) {
			sameSID = false
		}
		if !bytes.Equal(x.h.Compression, first.Compression) {
			sameComp = false
		}
	}
	fmt.Printf("cipher suites alike (GREASE aside): %v; session id length alike: %v; compression alike: %v\n", sameSuites, sameSID, sameComp)
}
