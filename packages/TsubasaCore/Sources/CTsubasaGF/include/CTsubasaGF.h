// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#ifndef CTSUBASA_GF_H
#define CTSUBASA_GF_H

#include <stddef.h>
#include <stdint.h>
#include "CTsubasaPQ.h"

#ifdef __cplusplus
extern "C" {
#endif

void tsubasa_gf256_init(void);
const char *tsubasa_gf256_kernel_name(void);

uint8_t tsubasa_gf256_mul_byte(uint8_t a, uint8_t b);
uint8_t tsubasa_gf256_inv_byte(uint8_t a);

/// dst[i] ^= c * src[i] over GF(256) (polynomial 0x11D).
/// Accelerated with ARM64 NEON `vqtbl1q_u8` 16-byte nibble table lookups on arm64,
/// with 256x256 flat table fallback on other architectures.
void tsubasa_gf256_mul_add(uint8_t *dst, const uint8_t *src, size_t len, uint8_t c);

/// dst[i] = c * src[i] over GF(256) (polynomial 0x11D). `dst` may alias `src`.
void tsubasa_gf256_mul_slice(uint8_t *dst, const uint8_t *src, size_t len, uint8_t c);

/// Pure scalar 256x256 lookup-table reference kernels (used as fallback and for exhaustive verification).
void tsubasa_gf256_mul_add_table(uint8_t *dst, const uint8_t *src, size_t len, uint8_t c);
void tsubasa_gf256_mul_slice_table(uint8_t *dst, const uint8_t *src, size_t len, uint8_t c);

/// Batched 4-row x 64-byte NEON register-resident source subtraction for `FECBlock.rebuild`:
/// Keeps 16 128-bit accumulators (`4 rows x 64 bytes` of `b`) live in ARM64 NEON registers across
/// `batch_count` zero-padded sources (`payload_stride` is a multiple of 64, `b_stride >= 2 + payload_stride`),
/// eliminating repeated read-modify-write memory traffic on `b`.
void tsubasa_gf256_sub_batch(
    uint8_t *b,
    size_t m,
    size_t n,
    size_t b_stride,
    size_t payload_stride,
    const uint8_t *batch_src,
    const uint16_t *batch_lens,
    const int *batch_cols,
    size_t batch_count,
    const uint8_t *row_coeffs
);

/// Fast C rank-selection + row-major coefficient table builder for `FECBlock.rebuild`:
/// Picks `m` linearly independent repairs for `missing_cols[0..<m]` out of `num_repairs`,
/// fills `a_out` (`m x m`), `row_coeffs_out` (`m x n`, row-major), and `picked_out` (`m` indices).
/// Returns 1 if `m` independent repairs were found, 0 otherwise.
int tsubasa_gf256_select_repairs(
    size_t n,
    size_t m,
    const int *missing_cols,
    size_t num_repairs,
    const uint32_t *repair_seeds,
    const uint8_t *repair_mixed,
    const uint8_t *repair_valid,
    uint8_t *a_out,
    uint8_t *row_coeffs_out,
    int *picked_out
);

/// In-place `m x m` Gauss-Jordan elimination over GF(256) on `a` (`m x m`) and strided RHS `b` (`m` rows, each `e` active bytes at stride `b_stride`).
/// Returns 1 on full rank, 0 if singular.
int tsubasa_gf256_gauss_jordan_strided(uint8_t *a, uint8_t *b, size_t m, size_t e, size_t b_stride);

#ifdef __cplusplus
}
#endif

#endif /* CTSUBASA_GF_H */
