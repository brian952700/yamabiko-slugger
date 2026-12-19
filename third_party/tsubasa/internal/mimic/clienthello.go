// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"encoding/binary"
	"errors"
)

// TLS extension numbers this package reads or writes.
const (
	ExtServerName           = 0
	ExtSupportedGroups      = 10
	ExtSignatureAlgorithms  = 13
	ExtALPN                 = 16
	ExtPadding              = 21
	ExtSupportedVersions    = 43
	ExtKeyShare             = 51
	ExtQUICTransportParams  = 57
	ExtEncryptedClientHello = 0xfe0d
)

// Named groups of a key share.
const (
	GroupX25519         = 0x001d
	GroupX25519MLKEM768 = 0x11ec
)

// ErrBadHello is bytes that are not a well-formed TLS 1.3 ClientHello.
var ErrBadHello = errors.New("mimic: malformed ClientHello")

// Extension is one extension of a ClientHello, as it stood: its number and its
// body. The order they come in is kept.
type Extension struct {
	Type uint16
	Data []byte
}

// ClientHello is a TLS ClientHello handshake message, parsed no further than
// its fields and its list of extensions.
type ClientHello struct {
	Version      uint16
	Random       []byte // 32 bytes
	SessionID    []byte
	CipherSuites []uint16
	Compression  []byte
	Extensions   []Extension
}

// ParseClientHello reads a ClientHello handshake message: the four-byte
// handshake header (type 1, length) and the body. It returns how many bytes the
// message took, so that a caller holding more of the stream can go on.
func ParseClientHello(b []byte) (*ClientHello, int, error) {
	if len(b) < 4 || b[0] != 1 {
		return nil, 0, ErrBadHello
	}
	n := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if n > len(b)-4 {
		return nil, 0, ErrBadHello
	}
	r := reader{b: b[4 : 4+n]}
	h := &ClientHello{}
	h.Version = r.u16()
	h.Random = r.bytes(32)
	h.SessionID = r.vec8()
	suites := r.vec16()
	h.Compression = r.vec8()
	exts := r.vec16()
	if r.bad || len(r.b) != 0 || len(suites)%2 != 0 {
		return nil, 0, ErrBadHello
	}
	for i := 0; i < len(suites); i += 2 {
		h.CipherSuites = append(h.CipherSuites, binary.BigEndian.Uint16(suites[i:]))
	}
	er := reader{b: exts}
	for len(er.b) > 0 {
		t := er.u16()
		d := er.vec16()
		if er.bad {
			return nil, 0, ErrBadHello
		}
		h.Extensions = append(h.Extensions, Extension{Type: t, Data: d})
	}
	return h, 4 + n, nil
}

// Extension returns the body of the first extension of the given type.
func (h *ClientHello) Extension(t uint16) ([]byte, bool) {
	for _, e := range h.Extensions {
		if e.Type == t {
			return e.Data, true
		}
	}
	return nil, false
}

// ServerName is the host name of the server_name extension, or "".
func (h *ClientHello) ServerName() string {
	d, ok := h.Extension(ExtServerName)
	if !ok {
		return ""
	}
	r := reader{b: d}
	list := reader{b: r.vec16()}
	for len(list.b) > 0 && !list.bad {
		kind := list.u8()
		name := list.vec16()
		if kind == 0 && !list.bad {
			return string(name)
		}
	}
	return ""
}

// KeyShares lists the key_share extension's entries: the named group and the
// key exchange bytes of each, in order.
func (h *ClientHello) KeyShares() []KeyShare {
	d, ok := h.Extension(ExtKeyShare)
	if !ok {
		return nil
	}
	r := reader{b: d}
	list := reader{b: r.vec16()}
	var out []KeyShare
	for len(list.b) > 0 {
		g := list.u16()
		k := list.vec16()
		if list.bad {
			return nil
		}
		out = append(out, KeyShare{Group: g, Key: k})
	}
	return out
}

// KeyShare is one entry of a key_share extension.
type KeyShare struct {
	Group uint16
	Key   []byte
}

// IsGREASE reports whether v is one of the reserved values of RFC 8701 that a
// browser sprinkles among cipher suites, groups, versions and extension
// numbers: 0x0a0a, 0x1a1a, ... 0xfafa.
func IsGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

// Marshal writes the ClientHello back as a handshake message. A hello that was
// parsed marshals to the bytes it was parsed from.
func (h *ClientHello) Marshal() []byte {
	body := binary.BigEndian.AppendUint16(nil, h.Version)
	body = append(body, h.Random...)
	body = append(body, byte(len(h.SessionID)))
	body = append(body, h.SessionID...)
	body = binary.BigEndian.AppendUint16(body, uint16(2*len(h.CipherSuites)))
	for _, s := range h.CipherSuites {
		body = binary.BigEndian.AppendUint16(body, s)
	}
	body = append(body, byte(len(h.Compression)))
	body = append(body, h.Compression...)
	var exts []byte
	for _, e := range h.Extensions {
		exts = binary.BigEndian.AppendUint16(exts, e.Type)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(e.Data)))
		exts = append(exts, e.Data...)
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	out := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(out, body...)
}

// reader takes fixed and length-prefixed fields off the front of b, and
// remembers in bad that one did not fit rather than making every caller check.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) bytes(n int) []byte {
	if r.bad || n > len(r.b) {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) u8() uint8 {
	if v := r.bytes(1); v != nil {
		return v[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if v := r.bytes(2); v != nil {
		return binary.BigEndian.Uint16(v)
	}
	return 0
}

func (r *reader) vec8() []byte  { return r.bytes(int(r.u8())) }
func (r *reader) vec16() []byte { return r.bytes(int(r.u16())) }
