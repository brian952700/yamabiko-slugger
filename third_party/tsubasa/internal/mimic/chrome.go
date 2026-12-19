// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	mrand "math/rand/v2"
	"sync"
)

// The browser a handshake of this build takes after: Chrome 158, as recorded
// by cmd/hellocap. The ClientHello is the template; the transport parameters
// are made for each connection the way that browser makes them.

//go:embed chrome/quic_clienthello_158.hex
var chromeQUICHelloHex []byte

var chromeQUIC = sync.OnceValues(func() (*Template, error) {
	raw, err := hex.DecodeString(string(bytes.TrimSpace(chromeQUICHelloHex)))
	if err != nil {
		return nil, err
	}
	return NewTemplate(raw)
})

// ChromeQUIC is the template of Chrome's QUIC ClientHello.
func ChromeQUIC() (*Template, error) { return chromeQUIC() }

//go:embed chrome/tls_clienthello_158.hex
var chromeTLSHelloHex []byte

var chromeTLS = sync.OnceValues(func() (*Template, error) {
	raw, err := hex.DecodeString(string(bytes.TrimSpace(chromeTLSHelloHex)))
	if err != nil {
		return nil, err
	}
	return NewTemplate(raw)
})

// ChromeTLS is the template of the ClientHello Chrome sends over TCP. Unlike the
// QUIC one it carries the browser's reserved values, which Build draws afresh.
func ChromeTLS() (*Template, error) { return chromeTLS() }

// chromeParams are the transport parameters Chrome sends that are the same in
// every connection: each an id and a value, as in all twelve captures.
var chromeParams = []struct {
	id    uint64
	value []byte
}{
	{0x01, []byte{0x80, 0x00, 0x75, 0x30}}, // max_idle_timeout: 30 s
	{0x03, []byte{0x45, 0xc0}},             // max_udp_payload_size: 1472
	{0x04, []byte{0x80, 0xf0, 0x00, 0x00}}, // initial_max_data: 15 MiB
	{0x05, []byte{0x80, 0x60, 0x00, 0x00}}, // initial_max_stream_data_bidi_local: 6 MiB
	{0x06, []byte{0x80, 0x60, 0x00, 0x00}}, // initial_max_stream_data_bidi_remote
	{0x07, []byte{0x80, 0x60, 0x00, 0x00}}, // initial_max_stream_data_uni
	{0x08, []byte{0x40, 0x64}},             // initial_max_streams_bidi: 100
	{0x09, []byte{0x40, 0x67}},             // initial_max_streams_uni: 103
	{0x0f, nil},                            // initial_source_connection_id: empty
	{0x20, []byte{0x80, 0x01, 0x00, 0x00}}, // max_datagram_frame_size: 65536
	{0x3128, []byte("ORIG")},               // google_connection_options
}

const (
	paramVersionInformation = 0x11
	chromeGreaseMaxLen      = 15 // a placeholder parameter's value is 0 to 15 bytes
)

// ChromeTransportParams is the body of a quic_transport_parameters extension as
// Chrome makes one: the parameters above; version_information saying version 1,
// with version 1 and a reserved version, in either order, as the others it
// speaks; and one parameter with a reserved id and a few random bytes -- all in
// an order drawn for the connection.
func ChromeTransportParams(rng *mrand.Rand) []byte {
	type param struct {
		id    uint64
		value []byte
	}
	params := make([]param, 0, len(chromeParams)+2)
	for _, p := range chromeParams {
		params = append(params, param{p.id, p.value})
	}
	// A reserved version is 0x?a?a?a?a (RFC 9000 section 15).
	grease := 0x0a0a0a0a | rng.Uint32()&0xf0f0f0f0
	vi := binary.BigEndian.AppendUint32(nil, 1) // the version in use
	if rng.IntN(2) == 0 {
		vi = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(vi, 1), grease)
	} else {
		vi = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(vi, grease), 1)
	}
	params = append(params, param{paramVersionInformation, vi})
	// A reserved parameter id is 31 N + 27 (RFC 9000 section 18.1), anywhere in
	// the 62 bits an id has.
	const maxN = (1<<62 - 1 - 27) / 31
	val := make([]byte, rng.IntN(chromeGreaseMaxLen+1))
	for i := range val {
		val[i] = byte(rng.Uint32())
	}
	params = append(params, param{31*rng.Uint64N(maxN+1) + 27, val})

	rng.Shuffle(len(params), func(a, b int) { params[a], params[b] = params[b], params[a] })
	var out []byte
	for _, p := range params {
		out = appendVarint(out, p.id, 0)
		out = appendVarint(out, uint64(len(p.value)), 0)
		out = append(out, p.value...)
	}
	return out
}
