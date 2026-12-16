// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"encoding/binary"
	"errors"
)

// A packet of the stream layer is what one STREAM frame of the tunnel carries:
//
//	packet  = pn uv | frame...
//	STREAM  = 0x01 | flags u8 (1 FIN) | id uv | off uv | len uv | data[len]
//	ACK     = 0x02 | largest uv | delay_us uv | n uv | first uv | n×(gap uv, len uv)
//	MAXDATA = 0x03 | id uv (0: the whole connection) | max uv
//	RESET   = 0x04 | id uv | code u8
//	OPEN    = 0x05 | id uv | alen u8 | addr[alen]
//	PING    = 0x06
//	REPAIR  = 0x07 | first uv | covered u64 | seed u32 | len uv | coded[len]
//	REBUILT = 0x08 | n uv  (packets rebuilt from repairs since the last report)
//
// (uv: an unsigned varint.) An ACK lists the packet numbers received as ranges
// from the highest down: first is how many end at largest, then each gap counts
// the numbers missing below the last range and each len the numbers of the next.
const (
	fStream   = 0x01
	fAck      = 0x02
	fMaxData  = 0x03
	fReset    = 0x04
	fOpen     = 0x05
	fPing     = 0x06
	fRepair   = 0x07 // a repair symbol over packets first+i for each bit i of covered, each coded as two halves (tail.go)
	fRebuilt  = 0x08 // packets the sender of it rebuilt, first+i for each bit i: lost on the way, though their acknowledgements cannot say so
	fAckFreq  = 0x09 // how often the sender of it wants its packets acknowledged: sequence, every so many packets, at most so many microseconds late
	fDatagram = 0x0A // a datagram on a stream, sent once (datagram.go): stream, length, data

	flagFIN = 0x01
)

var errShort = errors.New("stream: frame truncated")

func putUv(b []byte, v uint64) []byte { return binary.AppendUvarint(b, v) }

type reader struct {
	b   []byte
	err error
}

func (r *reader) uv() uint64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.err = errShort
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *reader) byte() byte {
	if r.err != nil || len(r.b) < 1 {
		r.err = errShort
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

func (r *reader) bytes(n int) []byte {
	if r.err != nil || n < 0 || len(r.b) < n {
		r.err = errShort
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// ackRange is one run of received packet numbers [lo, hi].
type ackRange struct{ lo, hi uint64 }

// frame is one parsed frame. data and addr alias the packet.
type frame struct {
	typ      byte
	id       uint64
	off      uint64
	fin      bool
	data     []byte
	max      uint64
	code     byte
	addr     string
	ranges   []ackRange // ACK, highest first
	ackDelay uint64     // ACK, microseconds
	seed     uint32     // REPAIR: the coefficients' seed (first in off, covered in max, the symbol in data)
}

// streamFrameOverhead is the most a STREAM frame's header can take besides its data.
const streamFrameOverhead = 1 + 1 + 10 + 10 + 10

func appendStream(b []byte, id, off uint64, data []byte, fin bool) []byte {
	return append(appendStreamHeader(b, id, off, uint64(len(data)), fin), data...)
}

// appendStreamHeader is a STREAM frame up to its data, for n bytes to follow.
func appendStreamHeader(b []byte, id, off, n uint64, fin bool) []byte {
	var flags byte
	if fin {
		flags |= flagFIN
	}
	b = append(b, fStream, flags)
	b = putUv(b, id)
	b = putUv(b, off)
	return putUv(b, n)
}

func appendRepair(b []byte, first, covered uint64, seed uint32, coded []byte) []byte {
	b = append(b, fRepair)
	b = putUv(b, first)
	b = binary.BigEndian.AppendUint64(b, covered)
	b = binary.BigEndian.AppendUint32(b, seed)
	b = putUv(b, uint64(len(coded)))
	return append(b, coded...)
}

func appendRebuilt(b []byte, first, bitmap uint64) []byte {
	return putUv(putUv(append(b, fRebuilt), first), bitmap)
}

func appendDatagram(b []byte, id uint64, p []byte) []byte {
	b = putUv(putUv(append(b, fDatagram), id), uint64(len(p)))
	return append(b, p...)
}

func appendOpen(b []byte, id uint64, addr string) []byte {
	b = append(b, fOpen)
	b = putUv(b, id)
	b = append(b, byte(len(addr)))
	return append(b, addr...)
}

func appendMaxData(b []byte, id, max uint64) []byte {
	b = append(b, fMaxData)
	b = putUv(b, id)
	return putUv(b, max)
}

func appendAckFreq(b []byte, seq, every, delayUs uint64) []byte {
	return putUv(putUv(putUv(append(b, fAckFreq), seq), every), delayUs)
}

func appendReset(b []byte, id uint64, code byte) []byte {
	b = append(b, fReset)
	b = putUv(b, id)
	return append(b, code)
}

// appendAck writes ranges (highest first, disjoint, not adjacent) as an ACK.
func appendAck(b []byte, ranges []ackRange, delayUs uint64) []byte {
	b = append(b, fAck)
	b = putUv(b, ranges[0].hi)
	b = putUv(b, delayUs)
	b = putUv(b, uint64(len(ranges)-1))
	b = putUv(b, ranges[0].hi-ranges[0].lo)
	prevLo := ranges[0].lo
	for _, r := range ranges[1:] {
		b = putUv(b, prevLo-r.hi-2) // numbers missing between the two runs, less one
		b = putUv(b, r.hi-r.lo)
		prevLo = r.lo
	}
	return b
}

// parsePacket splits a packet into its number and frames.
func parsePacket(p []byte) (uint64, []frame, error) {
	r := &reader{b: p}
	pn := r.uv()
	if r.err != nil {
		return 0, nil, r.err
	}
	var out []frame
	for len(r.b) > 0 && r.err == nil {
		f := frame{typ: r.byte()}
		switch f.typ {
		case fStream:
			flags := r.byte()
			f.fin = flags&flagFIN != 0
			f.id = r.uv()
			f.off = r.uv()
			n := r.uv()
			if n > uint64(len(r.b)) {
				return 0, nil, errShort
			}
			f.data = r.bytes(int(n))
		case fAck:
			largest := r.uv()
			f.ackDelay = r.uv()
			n := r.uv()
			first := r.uv()
			if r.err != nil || first > largest || n > 256 {
				return 0, nil, errShort
			}
			lo := largest - first
			f.ranges = append(f.ranges, ackRange{lo, largest})
			for i := uint64(0); i < n; i++ {
				gap, ln := r.uv(), r.uv()
				if r.err != nil || lo < gap+2 || lo-gap-2 < ln {
					return 0, nil, errShort
				}
				hi := lo - gap - 2
				lo = hi - ln
				f.ranges = append(f.ranges, ackRange{lo, hi})
			}
		case fMaxData:
			f.id = r.uv()
			f.max = r.uv()
		case fReset:
			f.id = r.uv()
			f.code = r.byte()
		case fOpen:
			f.id = r.uv()
			n := int(r.byte())
			f.addr = string(r.bytes(n))
		case fPing:
		case fRebuilt:
			f.off = r.uv()
			f.max = r.uv()
		case fAckFreq:
			f.id = r.uv()
			f.max = r.uv()
			f.off = r.uv()
		case fDatagram:
			f.id = r.uv()
			n := r.uv()
			if n > uint64(len(r.b)) {
				r.err = errShort
				break
			}
			f.data = r.bytes(int(n))
		case fRepair:
			f.off = r.uv()
			if cb := r.bytes(8); cb != nil {
				f.max = binary.BigEndian.Uint64(cb)
			}
			if sb := r.bytes(4); sb != nil {
				f.seed = binary.BigEndian.Uint32(sb)
			}
			f.data = r.bytes(int(min(r.uv(), 1<<16)))
		default:
			return 0, nil, errors.New("stream: unknown frame type")
		}
		if r.err != nil {
			return 0, nil, r.err
		}
		out = append(out, f)
	}
	return pn, out, r.err
}
