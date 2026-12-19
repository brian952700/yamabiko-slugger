// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"testing"
)

// product is the field's product by logarithms: what the table and the
// kernels are checked against, and neither of them.
func product(c, x byte) byte {
	if c == 0 || x == 0 {
		return 0
	}
	return gfExp[int(gfLog[c])+int(gfLog[x])]
}

func TestTheTableHoldsTheFieldsProducts(t *testing.T) {
	// The field itself, by the long way: shift and add, reduced by 0x11D.
	slow := func(a, b byte) byte {
		var p byte
		for i := 0; i < 8; i++ {
			if b>>i&1 == 1 {
				p ^= a
			}
			hi := a & 0x80
			a <<= 1
			if hi != 0 {
				a ^= 0x1D
			}
		}
		return p
	}
	for c := 0; c < 256; c++ {
		for x := 0; x < 256; x++ {
			want := slow(byte(c), byte(x))
			if got := product(byte(c), byte(x)); got != want {
				t.Fatalf("by logarithms %d * %d = %d, want %d", c, x, got, want)
			}
			if got := gfMul[c][x]; got != want {
				t.Fatalf("the table has %d * %d = %d, want %d", c, x, got, want)
			}
		}
	}
}

// everyByte is n bytes in which each of the 256 values occurs, in an order of
// no use to anyone.
func everyByte(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	rng.Shuffle(n, func(i, j int) { b[i], b[j] = b[j], b[i] })
	return b
}

// Each kernel, for each of the 256 coefficients, gives what the field does:
// over runs of several lengths, at addresses that are and are not aligned,
// writing nothing outside the run it was given.
//
// A kernel this processor cannot run is not checked here, and the test says
// so. TSUBASA_FEC_KERNELS names the kernels that must have been checked
// (comma-separated, or "all" for every one of this architecture): where it is
// set, a kernel named and not run fails the test.
func TestEveryKernelMultipliesAsTheFieldDoes(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	const guard = 64
	var ran, notRun []string
	for ki := range kernels {
		k := &kernels[ki]
		if !k.usable {
			notRun = append(notRun, fmt.Sprintf("%s (%s)", k.name, k.why))
			continue
		}
		ran = append(ran, k.name)
		lengths := []int{k.block, 2 * k.block, 3 * k.block, 8 * k.block, 41 * k.block}
		if k.block == 1 { // takes any length: around its own steps as well
			lengths = append(lengths, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 191, 1200, 1337)
		}
		for c := 0; c < 256; c++ {
			for _, n := range lengths {
				for _, off := range []int{0, 1, 7} {
					src := everyByte(rng, guard+off+n+guard)
					before := everyByte(rng, len(src))
					lo, hi := guard+off, guard+off+n

					// dst ^= c*src
					dst := bytes.Clone(before)
					k.mulAdd(dst[lo:hi], src[lo:hi], byte(c))
					for i := range dst {
						want := before[i]
						if i >= lo && i < hi {
							want ^= product(byte(c), src[i])
						}
						if dst[i] != want {
							t.Fatalf("%s mulAdd, coefficient %d, %d bytes at offset %d: byte %d is %#02x, want %#02x", k.name, c, n, off, i-lo, dst[i], want)
						}
					}
					// dst = c*src
					dst = bytes.Clone(before)
					k.mul(dst[lo:hi], src[lo:hi], byte(c))
					for i := range dst {
						want := before[i]
						if i >= lo && i < hi {
							want = product(byte(c), src[i])
						}
						if dst[i] != want {
							t.Fatalf("%s mul, coefficient %d, %d bytes at offset %d: byte %d is %#02x, want %#02x", k.name, c, n, off, i-lo, dst[i], want)
						}
					}
					// in place
					dst = bytes.Clone(src)
					k.mul(dst[lo:hi], dst[lo:hi], byte(c))
					for i := range dst {
						want := src[i]
						if i >= lo && i < hi {
							want = product(byte(c), src[i])
						}
						if dst[i] != want {
							t.Fatalf("%s mul in place, coefficient %d, %d bytes at offset %d: byte %d is %#02x, want %#02x", k.name, c, n, off, i-lo, dst[i], want)
						}
					}
				}
			}
		}
	}
	t.Logf("kernels checked on this processor: %v; in use: %s", ran, Kernel())
	if len(notRun) > 0 {
		t.Logf("KERNELS NOT RUN ON THIS PROCESSOR: %v", notRun)
	}
	if want := os.Getenv("TSUBASA_FEC_KERNELS"); want != "" {
		names := strings.Split(want, ",")
		if want == "all" {
			names = names[:0]
			for _, k := range kernels {
				names = append(names, k.name)
			}
		}
		for _, name := range names {
			found := false
			for _, r := range ran {
				found = found || r == strings.TrimSpace(name)
			}
			if !found {
				t.Errorf("kernel %q was to be checked and was not run (checked: %v; not run: %v)", name, ran, notRun)
			}
		}
	}
}

// with runs f with each kernel in use in turn, and with none.
func with(t *testing.T, f func(name string)) {
	t.Helper()
	old := best
	defer func() { best = old }()
	best = nil
	f("table")
	for i := range kernels {
		if kernels[i].usable {
			best = &kernels[i]
			f(kernels[i].name)
		}
	}
}

// The two operations the code uses, with each kernel in use: every
// coefficient, every length from nothing to past four blocks, the tail a
// kernel leaves included.
func TestAddMulAndScaleAtEveryLength(t *testing.T) {
	rng := rand.New(rand.NewSource(12))
	with(t, func(name string) {
		for c := 0; c < 256; c++ {
			for n := 0; n <= 140; n++ {
				src := everyByte(rng, n)
				dst := everyByte(rng, n)
				want := make([]byte, n)
				for i := range want {
					want[i] = dst[i] ^ product(byte(c), src[i])
				}
				addMul(dst, src, byte(c))
				if !bytes.Equal(dst, want) {
					t.Fatalf("%s: addMul by %d over %d bytes differs from the field", name, c, n)
				}
				for i := range want {
					want[i] = product(byte(c), src[i])
				}
				scale(src, byte(c))
				if !bytes.Equal(src, want) {
					t.Fatalf("%s: scale by %d over %d bytes differs from the field", name, c, n)
				}
			}
		}
	})
}

// A generation coded with one kernel is the generation coded with any other,
// byte for byte, and decodes with any other.
func TestCodingIsTheSameWithEveryKernel(t *testing.T) {
	rng := rand.New(rand.NewSource(13))
	srcs := make([][]byte, 24)
	for i := range srcs {
		srcs[i] = make([]byte, 1+rng.Intn(1300))
		rng.Read(srcs[i])
	}
	encode := func() [][]byte {
		enc := NewEncoder()
		for _, s := range srcs {
			enc.AddSource(s)
		}
		_, coded := enc.Seal(12)
		return coded
	}
	var first [][]byte
	var firstName string
	with(t, func(name string) {
		coded := encode()
		if first == nil {
			first, firstName = coded, name
			return
		}
		for i := range coded {
			if !bytes.Equal(coded[i], first[i]) {
				t.Fatalf("repair %d coded with %s differs from the one coded with %s", i, name, firstName)
			}
		}
	})
	// Lose twelve sources; decode with each kernel what the table coded.
	with(t, func(name string) {
		enc := NewEncoder()
		for _, s := range srcs {
			enc.AddSource(s)
		}
		metas, _ := enc.Seal(12)
		dec := NewDecoder(4)
		got := make(map[int][]byte)
		for i := 12; i < len(srcs); i++ {
			dec.AddSource(metas[0].Gen, i, srcs[i])
		}
		for i := range metas {
			for _, r := range dec.AddRepair(metas[i], first[i]) {
				got[r.Idx] = r.Payload
			}
		}
		for i := 0; i < 12; i++ {
			if !bytes.Equal(got[i], srcs[i]) {
				t.Fatalf("decoding with %s: source %d not recovered", name, i)
			}
		}
	})
}

func benchSizes(b *testing.B, f func(b *testing.B, n int)) {
	for _, n := range []int{64, 1200} {
		b.Run(fmt.Sprintf("%dB", n), func(b *testing.B) { f(b, n) })
	}
}

// BenchmarkAddMul is a symbol times a coefficient added to another, with
// each kernel and with the table.
func BenchmarkAddMul(b *testing.B) {
	old := best
	defer func() { best = old }()
	choices := []*kernel{nil}
	for i := range kernels {
		if kernels[i].usable {
			choices = append(choices, &kernels[i])
		}
	}
	for _, k := range choices {
		name := "table"
		if k != nil {
			name = k.name
		}
		b.Run(name, func(b *testing.B) {
			benchSizes(b, func(b *testing.B, n int) {
				best = k
				src, dst := make([]byte, n), make([]byte, n)
				rand.New(rand.NewSource(1)).Read(src)
				b.SetBytes(int64(n))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					addMul(dst, src, byte(i)|1)
				}
			})
		})
	}
}

// BenchmarkSeal is a generation's repairs: k sources of 1200 bytes, r repairs.
func BenchmarkSeal(b *testing.B) {
	old := best
	defer func() { best = old }()
	choices := []*kernel{nil}
	for i := range kernels {
		if kernels[i].usable {
			choices = append(choices, &kernels[i])
		}
	}
	for _, k := range choices {
		name := "table"
		if k != nil {
			name = k.name
		}
		for _, kr := range [][2]int{{16, 1}, {16, 4}, {32, 12}} {
			b.Run(fmt.Sprintf("%s/K%dR%d", name, kr[0], kr[1]), func(b *testing.B) {
				best = k
				srcs := make([][]byte, kr[0])
				rng := rand.New(rand.NewSource(1))
				for i := range srcs {
					srcs[i] = make([]byte, 1200)
					rng.Read(srcs[i])
				}
				b.SetBytes(int64(kr[0] * 1200))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					enc := NewEncoder()
					for _, s := range srcs {
						enc.AddSource(s)
					}
					enc.Seal(kr[1])
				}
			})
		}
	}
}
