// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import "encoding/binary"

// Block is a fixed set of sources laid out for coding, of which repairs are
// made one at a time, as many as are ever wanted: where an Encoder decides at
// sealing how many repairs a generation gets, the holder of a Block makes
// another whenever its receiver turns out to need one.
//
// A repair of it is what encodeRepair makes of the same sources as generation
// 0: Rebuild, or a Decoder given the sources that arrived at their indices in
// generation 0 and the repairs with RepairMeta{K: K(), E: E(), Mixed: true},
// rebuilds the rest.
type Block struct {
	k, e int
	syms []byte // k symbols of e bytes: each source, its length before it, padded with zeros
}

// Repair is a repair of a Block as it arrived: the seed of its coefficients
// and the symbol.
type Repair struct {
	Seed  uint32
	Coded []byte
}

// Rebuild returns the sources of a Block missing from have (nil where
// missing), by index, from repairs of it of e bytes, or nil while those do
// not determine them. It keeps no reference to have or the repairs.
func Rebuild(have [][]byte, repairs []Repair, e int) map[int][]byte {
	rows := make([]repairRow, len(repairs))
	for i, r := range repairs {
		rows[i] = repairRow{seed: r.Seed, coded: r.Coded, mixed: true}
	}
	return rebuild(have, rows, e)
}

// NewBlock lays the sources out. It keeps no reference to them.
func NewBlock(src [][]byte) *Block {
	b := &Block{k: len(src), e: symbolSize(src)}
	b.syms = make([]byte, b.k*b.e)
	for i, s := range src {
		sym := b.syms[i*b.e : (i+1)*b.e]
		binary.BigEndian.PutUint16(sym, uint16(len(s)))
		copy(sym[symLenHdr:], s)
	}
	return b
}

// K is the number of sources.
func (b *Block) K() int { return b.k }

// E is the size of a repair symbol: the longest source and its length.
func (b *Block) E() int { return b.e }

// Repair makes repair r of the block: the seed of its coefficients, which
// goes with it, and the symbol. Repairs of different r are different
// equations (but for a clash of seeds, one in four thousand million).
func (b *Block) Repair(r int) (seed uint32, coded []byte) {
	seed = repairSeed(0, r)
	coeffs := genCoeffsMixed(seed, b.k)
	coded = make([]byte, b.e)
	for i := 0; i < b.k; i++ {
		addMul(coded, b.syms[i*b.e:(i+1)*b.e], coeffs[i])
	}
	return seed, coded
}
