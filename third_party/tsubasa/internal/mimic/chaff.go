// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	mrand "math/rand/v2"
	"sort"
)

// A browser does not put its handshake on the wire as one CRYPTO frame followed
// by padding. It cuts the stream into many CRYPTO frames of uneven size and
// scatters PING frames and runs of PADDING among them, in an order drawn for
// each packet -- the capture here had three to twelve CRYPTO frames, two to ten
// PINGs and a few PADDING runs in every datagram. chaffPayload builds a payload
// of exactly room bytes that looks like that, carrying the given piece of the
// stream.
//
// Which bytes of the stream a datagram carries is not drawn: the n-th datagram
// of a flight carries the same piece in every transmission (chaffShare bytes of
// it, from n times that). On a path that loses datagrams this is what makes a
// flight sent again worth the most: any copy of each datagram will do, whichever
// transmission it came in. Only the cutting inside a datagram is new each time.
//
// What this does not do is scatter one packet's CRYPTO frames over the whole
// stream, as a browser also does; a receiver reassembles either way, and the
// frame mix is the part a classifier counts.

// chaffReserve is the room a datagram keeps for the headers of its CRYPTO
// frames (ten at most, five bytes each), its PINGs (eight at most) and a last
// run of padding.
const chaffReserve = 64

// chaffShare is how many bytes of the stream each datagram of a flight carries,
// in a payload of room bytes.
func chaffShare(room int) int { return room - chaffReserve }

// chaffPayload is a payload of exactly room bytes carrying piece, the bytes of
// the stream from offset off, as several CRYPTO frames with PING and PADDING
// among them. piece must be no longer than chaffShare(room).
func chaffPayload(rng *mrand.Rand, piece []byte, off int, room int) []byte {
	if len(piece) > chaffShare(room) {
		panic("mimic: more of the stream than a datagram's share")
	}
	nFrames := 3 + rng.IntN(8) // 3..10, as the capture had
	nFrames = min(nFrames, len(piece))
	nPings := 2 + rng.IntN(7) // 2..8

	// Cut the piece at nFrames-1 distinct places.
	cuts := map[int]bool{}
	for len(cuts) < nFrames-1 {
		cuts[1+rng.IntN(len(piece)-1)] = true
	}
	at := make([]int, 0, nFrames+1)
	at = append(at, 0)
	for c := range cuts {
		at = append(at, c)
	}
	sort.Ints(at)
	at = append(at, len(piece))

	var frames [][]byte
	used := 0
	for i := 0; i+1 < len(at); i++ {
		if at[i] == at[i+1] {
			continue // an empty piece: nothing to carry at all
		}
		f := AppendCryptoFrame(nil, uint64(off+at[i]), piece[at[i]:at[i+1]], 0, 2)
		frames = append(frames, f)
		used += len(f)
	}
	for i := 0; i < nPings; i++ {
		frames = append(frames, []byte{FramePing})
		used++
	}
	// A browser's order is drawn.
	rng.Shuffle(len(frames), func(a, b int) { frames[a], frames[b] = frames[b], frames[a] })
	// Lay the frames out with runs of PADDING before some of them, and the rest
	// of the padding at the end, so that the payload is exactly room bytes.
	payload := make([]byte, 0, room)
	padLeft := room - used
	for i, f := range frames {
		if padLeft > 0 && i > 0 && rng.IntN(2) == 0 {
			run := rng.IntN(padLeft + 1)
			payload = append(payload, make([]byte, run)...)
			padLeft -= run
		}
		payload = append(payload, f...)
	}
	return append(payload, make([]byte, padLeft)...)
}
