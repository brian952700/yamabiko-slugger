// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package fec is tsubasa's forward-error-correction core: a generation-based
// random linear code over GF(256). Source datagrams are sent verbatim
// (systematic -- zero decode cost when nothing is lost); a tunable number of
// repair symbols per generation lets the receiver reconstruct losses, including
// bursts, without a retransmit round trip. This is the loss-resilience half of
// "a good experience even on a bad line"; the redundancy ratio is meant to be
// driven by the measured loss rate.
//
// GF(256) uses the primitive polynomial 0x11D (x^8+x^4+x^3+x^2+1), the same
// field as Reed-Solomon. Arithmetic is table-based pure Go: on a sub-Gbps link
// the wire, not the field multiply, is the bottleneck (a SIMD/GFNI backend can
// be slotted in later if profiling ever says otherwise).
package fec

var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gmul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

// ginv returns 1/a in GF(256); a must be non-zero.
func ginv(a byte) byte { return gfExp[255-int(gfLog[a])] }

// addMul does dst[i] ^= src[i]*c over GF(256), element-wise. dst and src must be
// the same length.
func addMul(dst, src []byte, c byte) {
	if c == 0 {
		return
	}
	lc := int(gfLog[c])
	for i := range dst {
		if s := src[i]; s != 0 {
			dst[i] ^= gfExp[lc+int(gfLog[s])]
		}
	}
}

// scale does v[i] *= c over GF(256), in place.
func scale(v []byte, c byte) {
	if c == 1 {
		return
	}
	if c == 0 {
		for i := range v {
			v[i] = 0
		}
		return
	}
	lc := int(gfLog[c])
	for i := range v {
		if s := v[i]; s != 0 {
			v[i] = gfExp[lc+int(gfLog[s])]
		}
	}
}

// genCoeffs deterministically derives n non-zero GF(256) coefficients from a
// seed. Encoder and decoder call this with the same (seed, n), so repair
// coefficients need not be transmitted.
//
// xorshift is linear over GF(2): the coefficients of seeds a^b are those of a
// plus those of b, byte by byte -- which is addition in GF(256). Repairs whose
// seeds are dependent over GF(2) are dependent equations, and no more than 33
// seeds can be independent: a generation that needs more repairs than that
// never decodes, and one that needs a score of them decodes only if its seeds
// happen to be independent. Seeds spread by a hash (repairSeed) make the
// latter likely; genCoeffsMixed, which peers must agree to use, removes the
// limit.
func genCoeffs(seed uint32, n int) []byte {
	s := uint64(seed)<<1 | 1
	out := make([]byte, n)
	for i := range out {
		s ^= s << 13
		s ^= s >> 7
		s ^= s << 17
		c := byte(s)
		if c == 0 {
			c = 1
		}
		out[i] = c
	}
	return out
}

// genCoeffsMixed derives n non-zero coefficients through splitmix64, whose
// multiplications make them no linear function of the seed: repairs behave as
// random equations, as many as a generation needs.
func genCoeffsMixed(seed uint32, n int) []byte {
	x := uint64(seed) * 0x9e3779b97f4a7c15
	out := make([]byte, n)
	for i := 0; i < n; i += 8 {
		x += 0x9e3779b97f4a7c15
		z := x
		z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
		z = (z ^ z>>27) * 0x94d049bb133111eb
		z ^= z >> 31
		for j := 0; j < 8 && i+j < n; j++ {
			c := byte(z >> (8 * j))
			if c == 0 {
				c = 1
			}
			out[i+j] = c
		}
	}
	return out
}

// coeffsFor is the coefficient row of a repair under either scheme.
func coeffsFor(seed uint32, n int, mixed bool) []byte {
	if mixed {
		return genCoeffsMixed(seed, n)
	}
	return genCoeffs(seed, n)
}
