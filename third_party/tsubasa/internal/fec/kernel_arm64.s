// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build arm64 && !purego

#include "textflag.h"

// The NEON kernels: a byte's product is the low half's plus the high half's,
// each found by a table lookup (TBL) in its table of sixteen. n is a multiple
// of 16 and not zero.

// func mulAddNEON(tab *[32]byte, dst, src *byte, n int)
TEXT ·mulAddNEON(SB), NOSPLIT, $0-32
	MOVD  tab+0(FP), R0
	MOVD  dst+8(FP), R1
	MOVD  src+16(FP), R2
	MOVD  n+24(FP), R3
	VLD1  (R0), [V0.B16, V1.B16]
	VMOVI $15, V2.B16

addloop:
	VLD1.P 16(R2), [V3.B16]
	VUSHR  $4, V3.B16, V4.B16
	VAND   V2.B16, V3.B16, V3.B16
	VTBL   V3.B16, [V0.B16], V3.B16
	VTBL   V4.B16, [V1.B16], V4.B16
	VEOR   V3.B16, V4.B16, V3.B16
	VLD1   (R1), [V5.B16]
	VEOR   V5.B16, V3.B16, V3.B16
	VST1.P [V3.B16], 16(R1)
	SUBS   $16, R3
	BNE    addloop
	RET

// func mulNEON(tab *[32]byte, dst, src *byte, n int)
TEXT ·mulNEON(SB), NOSPLIT, $0-32
	MOVD  tab+0(FP), R0
	MOVD  dst+8(FP), R1
	MOVD  src+16(FP), R2
	MOVD  n+24(FP), R3
	VLD1  (R0), [V0.B16, V1.B16]
	VMOVI $15, V2.B16

mulloop:
	VLD1.P 16(R2), [V3.B16]
	VUSHR  $4, V3.B16, V4.B16
	VAND   V2.B16, V3.B16, V3.B16
	VTBL   V3.B16, [V0.B16], V3.B16
	VTBL   V4.B16, [V1.B16], V4.B16
	VEOR   V3.B16, V4.B16, V3.B16
	VST1.P [V3.B16], 16(R1)
	SUBS   $16, R3
	BNE    mulloop
	RET

// The adding kernel where the processor adds three values at once (EOR3, of
// the SHA-3 instructions).

// func mulAddEOR3(tab *[32]byte, dst, src *byte, n int)
TEXT ·mulAddEOR3(SB), NOSPLIT, $0-32
	MOVD  tab+0(FP), R0
	MOVD  dst+8(FP), R1
	MOVD  src+16(FP), R2
	MOVD  n+24(FP), R3
	VLD1  (R0), [V0.B16, V1.B16]
	VMOVI $15, V2.B16

eor3loop:
	VLD1.P 16(R2), [V3.B16]
	VLD1   (R1), [V5.B16]
	VUSHR  $4, V3.B16, V4.B16
	VAND   V2.B16, V3.B16, V3.B16
	VTBL   V3.B16, [V0.B16], V3.B16
	VTBL   V4.B16, [V1.B16], V4.B16
	VEOR3  V3.B16, V4.B16, V5.B16, V3.B16
	VST1.P [V3.B16], 16(R1)
	SUBS   $16, R3
	BNE    eor3loop
	RET
