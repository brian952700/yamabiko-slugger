// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"errors"
	"sort"
)

// QUIC frame types that may appear in an Initial or Handshake packet (RFC 9000
// section 12.4). Anything else there is a protocol violation.
const (
	FramePadding         = 0x00
	FramePing            = 0x01
	FrameAck             = 0x02
	FrameAckECN          = 0x03
	FrameCrypto          = 0x06
	FrameConnectionClose = 0x1c
)

// ErrBadFrame is a payload that does not parse as the frames an Initial may
// carry.
var ErrBadFrame = errors.New("mimic: malformed or unexpected QUIC frame")

// Frame is one frame of an Initial packet's payload, with where it sat: the
// layout of a browser's first packets (which frames, in what order, how the
// ClientHello is cut between them) is part of what makes them recognisable as
// that browser's, so it is kept, not just the contents.
type Frame struct {
	Type  uint64
	Start int // offset of the frame's first byte in the payload
	Len   int // bytes the frame occupies; for PADDING, the length of the run

	// CRYPTO
	Offset uint64
	Data   []byte

	// ACK
	Largest, Delay, FirstRange uint64
	Ranges                     [][2]uint64 // gap, length

	// CONNECTION_CLOSE
	ErrorCode uint64
	Reason    []byte
}

// ParseFrames reads the frames of an Initial or Handshake packet's payload. A
// run of PADDING bytes is one Frame.
func ParseFrames(p []byte) ([]Frame, error) {
	var out []Frame
	i := 0
	varint := func() (uint64, bool) {
		v, n := readVarint(p[i:])
		if n == 0 {
			return 0, false
		}
		i += n
		return v, true
	}
	for i < len(p) {
		f := Frame{Start: i}
		t, ok := varint()
		if !ok {
			return nil, ErrBadFrame
		}
		f.Type = t
		switch t {
		case FramePadding:
			for i < len(p) && p[i] == 0 {
				i++
			}
		case FramePing:
		case FrameAck, FrameAckECN:
			var count uint64
			if f.Largest, ok = varint(); !ok {
				return nil, ErrBadFrame
			}
			if f.Delay, ok = varint(); !ok {
				return nil, ErrBadFrame
			}
			if count, ok = varint(); !ok || count > uint64(len(p)) {
				return nil, ErrBadFrame
			}
			if f.FirstRange, ok = varint(); !ok {
				return nil, ErrBadFrame
			}
			for ; count > 0; count-- {
				gap, ok1 := varint()
				length, ok2 := varint()
				if !ok1 || !ok2 {
					return nil, ErrBadFrame
				}
				f.Ranges = append(f.Ranges, [2]uint64{gap, length})
			}
			if t == FrameAckECN {
				for n := 0; n < 3; n++ {
					if _, ok = varint(); !ok {
						return nil, ErrBadFrame
					}
				}
			}
		case FrameCrypto:
			var length uint64
			if f.Offset, ok = varint(); !ok {
				return nil, ErrBadFrame
			}
			if length, ok = varint(); !ok || length > uint64(len(p)-i) {
				return nil, ErrBadFrame
			}
			f.Data = p[i : i+int(length)]
			i += int(length)
		case FrameConnectionClose:
			var length uint64
			if f.ErrorCode, ok = varint(); !ok {
				return nil, ErrBadFrame
			}
			if _, ok = varint(); !ok { // the frame type that caused it
				return nil, ErrBadFrame
			}
			if length, ok = varint(); !ok || length > uint64(len(p)-i) {
				return nil, ErrBadFrame
			}
			f.Reason = p[i : i+int(length)]
			i += int(length)
		default:
			return nil, ErrBadFrame
		}
		f.Len = i - f.Start
		out = append(out, f)
	}
	return out, nil
}

// CryptoStream puts the CRYPTO frames of one packet number space back in order.
// A browser cuts its ClientHello into several frames, sends them out of order
// and across two packets; the bytes are the same stream whatever the cutting.
type CryptoStream struct {
	parts []cryptoPart
}

type cryptoPart struct {
	off  uint64
	data []byte
}

// maxCryptoStream bounds what a peer can make this end hold: a ClientHello with
// a post-quantum key share is under 2 KiB, a server's first flight with its
// certificates a few times that.
const maxCryptoStream = 64 << 10

// Add takes one CRYPTO frame. It reports false for a frame that reaches past
// the bound, which is then ignored.
func (s *CryptoStream) Add(off uint64, data []byte) bool {
	if off > maxCryptoStream || uint64(len(data)) > maxCryptoStream-off {
		return false
	}
	s.parts = append(s.parts, cryptoPart{off, append([]byte(nil), data...)})
	return true
}

// Contiguous returns the stream's bytes from offset 0 up to the first gap.
func (s *CryptoStream) Contiguous() []byte {
	sort.SliceStable(s.parts, func(i, j int) bool { return s.parts[i].off < s.parts[j].off })
	var out []byte
	for _, p := range s.parts {
		if p.off > uint64(len(out)) {
			break
		}
		if end := p.off + uint64(len(p.data)); end > uint64(len(out)) {
			out = append(out, p.data[uint64(len(out))-p.off:]...)
		}
	}
	return out
}

// AppendCryptoFrame appends a CRYPTO frame carrying data at offset off. The
// offset and length are written in offSize and lenSize bytes (0: the shortest
// encoding), since a stack's choice of sizes is visible to whoever opens the
// packet.
func AppendCryptoFrame(b []byte, off uint64, data []byte, offSize, lenSize int) []byte {
	b = append(b, FrameCrypto)
	b = appendVarint(b, off, offSize)
	b = appendVarint(b, uint64(len(data)), lenSize)
	return append(b, data...)
}
