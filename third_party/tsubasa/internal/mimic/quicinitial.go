// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package mimic shapes tsubasa's wire so that the start of a session looks like
// a browser's. This file is the QUIC Initial packet protection of RFC 9001: the
// keys, header protection and AEAD that every QUIC endpoint applies to its first
// flight. The protection keys come from a salt and the connection ID both ends
// see in the clear, so this hides nothing by itself -- any observer derives the
// same keys and reads the Initial, exactly as for real QUIC. What it buys is
// that tsubasa's first datagrams parse as QUIC Initials: same packet format,
// same CRYPTO frames, a real TLS ClientHello inside. The secrecy is in the TLS
// handshake those frames carry, not here.
//
// Verified against the sample packets in RFC 9001, Appendix A.
package mimic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// initialSaltV1 is the QUIC version 1 salt (RFC 9001 section 5.2). The Initial
// keys of a connection are derived from it and the client's chosen Destination
// Connection ID.
var initialSaltV1 = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

// InitialKeys is one direction's Initial protection: the AEAD key and IV, and
// the header-protection key. A client and a server derive these from the same
// Destination Connection ID but under different labels, so each protects its own
// packets and reads the other's.
type InitialKeys struct {
	aead cipher.AEAD
	iv   [12]byte
	hp   cipher.Block // AES block for header-protection masks
}

// InitialSecrets holds both directions' keys for one connection.
type InitialSecrets struct {
	Client, Server InitialKeys
}

// DeriveInitialSecrets returns the client's and server's Initial keys for a
// connection whose Destination Connection ID (the one the client chose and put
// in its first packet) is dcid.
func DeriveInitialSecrets(dcid []byte) (InitialSecrets, error) {
	initialSecret, err := hkdf.Extract(sha256.New, dcid, initialSaltV1)
	if err != nil {
		return InitialSecrets{}, err
	}
	client, err := initialKeysFor(initialSecret, "client in")
	if err != nil {
		return InitialSecrets{}, err
	}
	server, err := initialKeysFor(initialSecret, "server in")
	if err != nil {
		return InitialSecrets{}, err
	}
	return InitialSecrets{Client: client, Server: server}, nil
}

// initialKeyMaterial is the raw AEAD key, IV and header-protection key of one
// direction, as RFC 9001 Appendix A.1 lists them.
func initialKeyMaterial(initialSecret []byte, label string) (key, iv, hp []byte, err error) {
	secret, err := expandLabel(initialSecret, label, 32)
	if err != nil {
		return nil, nil, nil, err
	}
	if key, err = expandLabel(secret, "quic key", 16); err != nil {
		return nil, nil, nil, err
	}
	if iv, err = expandLabel(secret, "quic iv", 12); err != nil {
		return nil, nil, nil, err
	}
	if hp, err = expandLabel(secret, "quic hp", 16); err != nil {
		return nil, nil, nil, err
	}
	return key, iv, hp, nil
}

func initialKeysFor(initialSecret []byte, label string) (InitialKeys, error) {
	keyB, ivB, hpB, err := initialKeyMaterial(initialSecret, label)
	if err != nil {
		return InitialKeys{}, err
	}
	block, err := aes.NewCipher(keyB)
	if err != nil {
		return InitialKeys{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return InitialKeys{}, err
	}
	hpBlock, err := aes.NewCipher(hpB)
	if err != nil {
		return InitialKeys{}, err
	}
	k := InitialKeys{aead: aead, hp: hpBlock}
	copy(k.iv[:], ivB)
	return k, nil
}

// expandLabel is TLS 1.3's HKDF-Expand-Label (RFC 8446 section 7.1) with the
// "tls13 " prefix QUIC uses, an empty context, and no label longer than fits a
// single byte.
func expandLabel(secret []byte, label string, length int) ([]byte, error) {
	full := "tls13 " + label
	if len(full) > 255 || length > 0xffff {
		return nil, errors.New("mimic: HKDF label or length out of range")
	}
	info := make([]byte, 0, 2+1+len(full)+1)
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0) // empty context
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

// headerMask returns the five-byte header-protection mask for a 16-byte sample
// of the protected payload (RFC 9001 section 5.4.2, AES variant): AES-ECB of the
// sample under the header-protection key, first five bytes.
func (k InitialKeys) headerMask(sample []byte) [5]byte {
	var out [16]byte
	k.hp.Encrypt(out[:], sample[:16])
	var mask [5]byte
	copy(mask[:], out[:5])
	return mask
}

// nonce is the AEAD nonce for a packet number: the IV with the number, big-endian
// in the low 8 bytes, XORed in (RFC 9001 section 5.3).
func (k InitialKeys) nonce(pn uint64) [12]byte {
	n := k.iv
	var pb [8]byte
	binary.BigEndian.PutUint64(pb[:], pn)
	for i := 0; i < 8; i++ {
		n[4+i] ^= pb[i]
	}
	return n
}

// Errors of Open and of the header parser.
var (
	ErrShortPacket = errors.New("mimic: packet too short")
	ErrNotInitial  = errors.New("mimic: not a QUIC version 1 Initial packet")
	ErrProtection  = errors.New("mimic: packet protection does not verify")
)

// Seal protects one packet. hdr is the unprotected header through the packet
// number, whose encoding is the last pnLen bytes of hdr (1 to 4); pn is the full
// packet number; payload is the frames. The result is the packet as sent: the
// payload sealed with hdr as associated data, then the header's low bits and the
// packet number masked from a sample of the ciphertext (RFC 9001 section 5.4).
// hdr's Length field must already count pnLen + len(payload) + 16.
func (k InitialKeys) Seal(hdr []byte, pnLen int, pn uint64, payload []byte) ([]byte, error) {
	if pnLen < 1 || pnLen > 4 || len(hdr) < 1+pnLen {
		return nil, errors.New("mimic: bad packet number length")
	}
	// The sample starts four bytes after the start of the packet number, so the
	// payload and tag must reach 16 bytes past that.
	if pnLen+len(payload)+k.aead.Overhead() < 4+16 {
		return nil, ErrShortPacket
	}
	nonce := k.nonce(pn)
	out := make([]byte, len(hdr), len(hdr)+len(payload)+k.aead.Overhead())
	copy(out, hdr)
	out = k.aead.Seal(out, nonce[:], payload, hdr)
	pnOff := len(hdr) - pnLen
	mask := k.headerMask(out[pnOff+4 : pnOff+4+16])
	if out[0]&0x80 != 0 {
		out[0] ^= mask[0] & 0x0f // long header: the reserved bits and the length
	} else {
		out[0] ^= mask[0] & 0x1f // short header: those and the key phase
	}
	for i := 0; i < pnLen; i++ {
		out[pnOff+i] ^= mask[1+i]
	}
	return out, nil
}

// Open reverses Seal on one packet (not a datagram of several: cut it at the
// header's Length first). pnOff is where the packet number begins; largest is
// the highest packet number opened so far in this space, or -1 for none, from
// which the truncated number on the wire is completed (RFC 9000 Appendix A.3).
// It returns the unprotected header, the full packet number and the frames.
func (k InitialKeys) Open(pkt []byte, pnOff int, largest int64) (hdr []byte, pn uint64, payload []byte, err error) {
	if pnOff < 1 || len(pkt) < pnOff+4+16 {
		return nil, 0, nil, ErrShortPacket
	}
	mask := k.headerMask(pkt[pnOff+4 : pnOff+4+16])
	first := pkt[0]
	if first&0x80 != 0 {
		first ^= mask[0] & 0x0f
	} else {
		first ^= mask[0] & 0x1f
	}
	pnLen := int(first&0x03) + 1
	hdr = make([]byte, pnOff+pnLen)
	copy(hdr, pkt[:pnOff+pnLen])
	hdr[0] = first
	var truncated uint64
	for i := 0; i < pnLen; i++ {
		hdr[pnOff+i] ^= mask[1+i]
		truncated = truncated<<8 | uint64(hdr[pnOff+i])
	}
	pn = decodePacketNumber(largest, truncated, pnLen*8)
	nonce := k.nonce(pn)
	payload, err = k.aead.Open(nil, nonce[:], pkt[pnOff+pnLen:], hdr)
	if err != nil {
		return nil, 0, nil, ErrProtection
	}
	return hdr, pn, payload, nil
}

// decodePacketNumber completes a truncated packet number of bits bits, given the
// largest number opened so far (-1: none), as RFC 9000 Appendix A.3 does: the
// candidate nearest to largest+1.
func decodePacketNumber(largest int64, truncated uint64, bits int) uint64 {
	expected := uint64(largest + 1)
	win := uint64(1) << bits
	hwin := win / 2
	mask := win - 1
	candidate := (expected &^ mask) | truncated
	if candidate+hwin <= expected && candidate < (1<<62)-win {
		return candidate + win
	}
	if candidate > expected+hwin && candidate >= win {
		return candidate - win
	}
	return candidate
}

// InitialHeader is the cleartext part of an Initial packet's long header.
type InitialHeader struct {
	DCID, SCID []byte
	Token      []byte
	PNOffset   int // where the (protected) packet number begins
	End        int // one past this packet's last byte in the datagram
}

// ParseInitialHeader reads the long header of the QUIC version 1 Initial packet
// that begins b, which may be followed in the datagram by other packets: End
// says where this one stops. Nothing here is authenticated until Open succeeds.
func ParseInitialHeader(b []byte) (InitialHeader, error) {
	var h InitialHeader
	// Long header, fixed bit, type Initial (00): 0b1100xxxx. Version 1.
	if len(b) < 7 {
		return h, ErrShortPacket
	}
	if b[0]&0xf0 != 0xc0 || binary.BigEndian.Uint32(b[1:5]) != 1 {
		return h, ErrNotInitial
	}
	p := 5
	take := func(n int) ([]byte, bool) {
		if n < 0 || p+n > len(b) {
			return nil, false
		}
		v := b[p : p+n]
		p += n
		return v, true
	}
	var ok bool
	if int(b[p]) > 20 { // a version 1 connection ID is at most 20 bytes
		return h, ErrNotInitial
	}
	if h.DCID, ok = take(int(b[p]) + 1); !ok {
		return h, ErrShortPacket
	}
	h.DCID = h.DCID[1:]
	if p >= len(b) {
		return h, ErrShortPacket
	}
	if int(b[p]) > 20 {
		return h, ErrNotInitial
	}
	if h.SCID, ok = take(int(b[p]) + 1); !ok {
		return h, ErrShortPacket
	}
	h.SCID = h.SCID[1:]
	tokLen, n := readVarint(b[p:])
	if n == 0 || tokLen > uint64(len(b)) {
		return h, ErrShortPacket
	}
	p += n
	if h.Token, ok = take(int(tokLen)); !ok {
		return h, ErrShortPacket
	}
	length, n := readVarint(b[p:])
	if n == 0 || length > uint64(len(b)) {
		return h, ErrShortPacket
	}
	p += n
	h.PNOffset = p
	h.End = p + int(length)
	if h.End > len(b) || int(length) < 4+16 {
		return h, ErrShortPacket
	}
	return h, nil
}

// readVarint reads a QUIC variable-length integer (RFC 9000 section 16) and
// reports how many bytes it took, 0 if b is too short.
func readVarint(b []byte) (v uint64, n int) {
	if len(b) == 0 {
		return 0, 0
	}
	n = 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v = uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n
}

// appendVarint appends v in the shortest encoding, or in size bytes (1, 2, 4 or
// 8) when size is not 0: real stacks often write a length in a fixed two bytes.
func appendVarint(b []byte, v uint64, size int) []byte {
	if size == 0 {
		switch {
		case v < 1<<6:
			size = 1
		case v < 1<<14:
			size = 2
		case v < 1<<30:
			size = 4
		default:
			size = 8
		}
	}
	switch size {
	case 1:
		return append(b, byte(v))
	case 2:
		return append(b, 0x40|byte(v>>8), byte(v))
	case 4:
		return append(b, 0x80|byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(b, 0xc0|byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}
