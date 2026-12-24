// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#include "CTsubasaGF.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#define TSUBASA_GF_HAS_NEON 1
#if defined(__ARM_FEATURE_SHA3)
#define TSUBASA_EOR3(a, b, c) veor3q_u8((a), (b), (c))
#elif defined(__APPLE__) && defined(__clang__)
__attribute__((always_inline, target("sha3")))
static inline uint8x16_t tsubasa_eor3_u8(uint8x16_t a, uint8x16_t b, uint8x16_t c) {
    return veor3q_u8(a, b, c);
}
#define TSUBASA_EOR3(a, b, c) tsubasa_eor3_u8((a), (b), (c))
#else
#define TSUBASA_EOR3(a, b, c) veorq_u8((a), veorq_u8((b), (c)))
#endif
#else
#define TSUBASA_GF_HAS_NEON 0
#endif

static uint8_t gf_exp[512];
static uint8_t gf_log[256];
static uint8_t gf_mul[256][256];
static uint8_t gf_nibbles[256][32];
static pthread_once_t gf_once = PTHREAD_ONCE_INIT;
static int gf_ready = 0;

static void gf256_build_tables(void) {
    int x = 1;
    memset(gf_log, 0, sizeof(gf_log));
    for (int i = 0; i < 255; i++) {
        gf_exp[i] = (uint8_t)x;
        gf_log[x] = (uint8_t)i;
        x <<= 1;
        if ((x & 0x100) != 0) {
            x ^= 0x11D;
        }
    }
    for (int i = 255; i < 512; i++) {
        gf_exp[i] = gf_exp[i - 255];
    }

    memset(gf_mul, 0, sizeof(gf_mul));
    for (int c = 1; c < 256; c++) {
        int lc = (int)gf_log[c];
        for (int b = 1; b < 256; b++) {
            gf_mul[c][b] = gf_exp[lc + (int)gf_log[b]];
        }
    }

    for (int c = 0; c < 256; c++) {
        for (int k = 0; k < 16; k++) {
            gf_nibbles[c][k] = gf_mul[c][k];
            gf_nibbles[c][16 + k] = gf_mul[c][k << 4];
        }
    }
    gf_ready = 1;
}

__attribute__((constructor))
static void gf256_ctor(void) {
    pthread_once(&gf_once, gf256_build_tables);
}

void tsubasa_gf256_init(void) {
    if (__builtin_expect(!gf_ready, 0)) {
        pthread_once(&gf_once, gf256_build_tables);
    }
}

const char *tsubasa_gf256_kernel_name(void) {
#if TSUBASA_GF_HAS_NEON
    return "neon";
#else
    return "table";
#endif
}

uint8_t tsubasa_gf256_mul_byte(uint8_t a, uint8_t b) {
    tsubasa_gf256_init();
    return gf_mul[a][b];
}

uint8_t tsubasa_gf256_inv_byte(uint8_t a) {
    tsubasa_gf256_init();
    if (a == 0) {
        return 0;
    }
    return gf_exp[255 - (int)gf_log[a]];
}

void tsubasa_gf256_mul_add_table(uint8_t *dst, const uint8_t *src, size_t len, uint8_t c) {
    if (c == 0 || len == 0) {
        return;
    }
    tsubasa_gf256_init();
    const uint8_t *row = gf_mul[c];
    size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        dst[i + 0] ^= row[src[i + 0]];
        dst[i + 1] ^= row[src[i + 1]];
        dst[i + 2] ^= row[src[i + 2]];
        dst[i + 3] ^= row[src[i + 3]];
        dst[i + 4] ^= row[src[i + 4]];
        dst[i + 5] ^= row[src[i + 5]];
        dst[i + 6] ^= row[src[i + 6]];
        dst[i + 7] ^= row[src[i + 7]];
    }
    for (; i < len; i++) {
        dst[i] ^= row[src[i]];
    }
}

void tsubasa_gf256_mul_slice_table(uint8_t *dst, const uint8_t *src, size_t len, uint8_t c) {
    if (len == 0) {
        return;
    }
    if (c == 0) {
        memset(dst, 0, len);
        return;
    }
    if (c == 1) {
        if (dst != src) {
            memmove(dst, src, len);
        }
        return;
    }
    tsubasa_gf256_init();
    const uint8_t *row = gf_mul[c];
    size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        uint8_t b0 = row[src[i + 0]];
        uint8_t b1 = row[src[i + 1]];
        uint8_t b2 = row[src[i + 2]];
        uint8_t b3 = row[src[i + 3]];
        uint8_t b4 = row[src[i + 4]];
        uint8_t b5 = row[src[i + 5]];
        uint8_t b6 = row[src[i + 6]];
        uint8_t b7 = row[src[i + 7]];
        dst[i + 0] = b0;
        dst[i + 1] = b1;
        dst[i + 2] = b2;
        dst[i + 3] = b3;
        dst[i + 4] = b4;
        dst[i + 5] = b5;
        dst[i + 6] = b6;
        dst[i + 7] = b7;
    }
    for (; i < len; i++) {
        dst[i] = row[src[i]];
    }
}

#if TSUBASA_GF_HAS_NEON
// Tail lane masks for rem = 1..15: lanes [16-rem .. 15] are 0xFF, earlier lanes are 0x00.
// Used with an overlapping 16B load at `len - 16` executed BEFORE the aligned loop, so
// `[0 .. len-rem)` is completely untouched even when `dst == src`.
static const uint8_t gf_tail_masks[16][16] = {
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
};

#if defined(__APPLE__) && defined(__clang__) && !defined(__ARM_FEATURE_SHA3)
__attribute__((target("sha3")))
#endif
static void gf256_mul_add_neon(uint8_t *dst, const uint8_t *src, size_t len, uint8_t c) {
    const uint8_t *row = gf_mul[c];
    if (len < 16) {
        for (size_t i = 0; i < len; i++) {
            dst[i] ^= row[src[i]];
        }
        return;
    }
    const uint8_t *tab = gf_nibbles[c];
    uint8x16_t tbl_lo = vld1q_u8(tab);
    uint8x16_t tbl_hi = vld1q_u8(tab + 16);
    uint8x16_t mask = vdupq_n_u8(0x0F);

    // 16B masked overlapping tail-first for any non-multiple-of-16 length (safe for dst == src).
    size_t rem = len & 15;
    if (rem != 0) {
        size_t tail_off = len - 16;
        uint8x16_t s = vld1q_u8(src + tail_off);
        uint8x16_t d = vld1q_u8(dst + tail_off);
        uint8x16_t lo = vandq_u8(s, mask);
        uint8x16_t hi = vshrq_n_u8(s, 4);
        uint8x16_t prod = veorq_u8(vqtbl1q_u8(tbl_lo, lo), vqtbl1q_u8(tbl_hi, hi));
        uint8x16_t tmask = vld1q_u8(gf_tail_masks[rem]);
        vst1q_u8(dst + tail_off, veorq_u8(d, vandq_u8(prod, tmask)));
    }

    size_t aligned = len & ~((size_t)15);
    size_t i = 0;
    for (; i + 32 <= aligned; i += 32) {
        uint8x16_t s0 = vld1q_u8(src + i);
        uint8x16_t s1 = vld1q_u8(src + i + 16);
        uint8x16_t d0 = vld1q_u8(dst + i);
        uint8x16_t d1 = vld1q_u8(dst + i + 16);
        uint8x16_t lo0 = vandq_u8(s0, mask);
        uint8x16_t hi0 = vshrq_n_u8(s0, 4);
        uint8x16_t lo1 = vandq_u8(s1, mask);
        uint8x16_t hi1 = vshrq_n_u8(s1, 4);
        vst1q_u8(dst + i, TSUBASA_EOR3(d0, vqtbl1q_u8(tbl_lo, lo0), vqtbl1q_u8(tbl_hi, hi0)));
        vst1q_u8(dst + i + 16, TSUBASA_EOR3(d1, vqtbl1q_u8(tbl_lo, lo1), vqtbl1q_u8(tbl_hi, hi1)));
    }
    if (i < aligned) {
        uint8x16_t s0 = vld1q_u8(src + i);
        uint8x16_t d0 = vld1q_u8(dst + i);
        uint8x16_t lo0 = vandq_u8(s0, mask);
        uint8x16_t hi0 = vshrq_n_u8(s0, 4);
        vst1q_u8(dst + i, TSUBASA_EOR3(d0, vqtbl1q_u8(tbl_lo, lo0), vqtbl1q_u8(tbl_hi, hi0)));
    }
}
#endif

void tsubasa_gf256_mul_add(uint8_t *dst, const uint8_t *src, size_t len, uint8_t c) {
    if (c == 0 || len == 0) {
        return;
    }
    tsubasa_gf256_init();
#if TSUBASA_GF_HAS_NEON
    gf256_mul_add_neon(dst, src, len, c);
#else
    tsubasa_gf256_mul_add_table(dst, src, len, c);
#endif
}

void tsubasa_gf256_mul_slice(uint8_t *dst, const uint8_t *src, size_t len, uint8_t c) {
    if (len == 0) {
        return;
    }
    if (c == 0) {
        memset(dst, 0, len);
        return;
    }
    if (c == 1) {
        if (dst != src) {
            memmove(dst, src, len);
        }
        return;
    }
    tsubasa_gf256_init();
#if TSUBASA_GF_HAS_NEON
    const uint8_t *row = gf_mul[c];
    if (len < 16) {
        for (size_t i = 0; i < len; i++) {
            dst[i] = row[src[i]];
        }
        return;
    }
    const uint8_t *tab = gf_nibbles[c];
    uint8x16_t tbl_lo = vld1q_u8(tab);
    uint8x16_t tbl_hi = vld1q_u8(tab + 16);
    uint8x16_t mask = vdupq_n_u8(0x0F);

    size_t rem = len & 15;
    if (rem != 0) {
        size_t tail_off = len - 16;
        uint8x16_t s = vld1q_u8(src + tail_off);
        uint8x16_t d = vld1q_u8(dst + tail_off);
        uint8x16_t lo = vandq_u8(s, mask);
        uint8x16_t hi = vshrq_n_u8(s, 4);
        uint8x16_t prod = veorq_u8(vqtbl1q_u8(tbl_lo, lo), vqtbl1q_u8(tbl_hi, hi));
        uint8x16_t tmask = vld1q_u8(gf_tail_masks[rem]);
        vst1q_u8(dst + tail_off, vbslq_u8(tmask, prod, d));
    }

    size_t aligned = len & ~((size_t)15);
    size_t i = 0;
    for (; i + 32 <= aligned; i += 32) {
        uint8x16_t s0 = vld1q_u8(src + i);
        uint8x16_t s1 = vld1q_u8(src + i + 16);
        uint8x16_t lo0 = vandq_u8(s0, mask);
        uint8x16_t hi0 = vshrq_n_u8(s0, 4);
        uint8x16_t lo1 = vandq_u8(s1, mask);
        uint8x16_t hi1 = vshrq_n_u8(s1, 4);
        uint8x16_t p0 = veorq_u8(vqtbl1q_u8(tbl_lo, lo0), vqtbl1q_u8(tbl_hi, hi0));
        uint8x16_t p1 = veorq_u8(vqtbl1q_u8(tbl_lo, lo1), vqtbl1q_u8(tbl_hi, hi1));
        vst1q_u8(dst + i, p0);
        vst1q_u8(dst + i + 16, p1);
    }
    if (i < aligned) {
        uint8x16_t s0 = vld1q_u8(src + i);
        uint8x16_t lo0 = vandq_u8(s0, mask);
        uint8x16_t hi0 = vshrq_n_u8(s0, 4);
        uint8x16_t p0 = veorq_u8(vqtbl1q_u8(tbl_lo, lo0), vqtbl1q_u8(tbl_hi, hi0));
        vst1q_u8(dst + i, p0);
    }
#else
    tsubasa_gf256_mul_slice_table(dst, src, len, c);
#endif
}

#if TSUBASA_GF_HAS_NEON
#if defined(__APPLE__) && defined(__clang__) && !defined(__ARM_FEATURE_SHA3)
__attribute__((target("sha3")))
#endif
static void gf256_sub_batch_neon(
    uint8_t *b,
    size_t m,
    size_t n,
    size_t b_stride,
    size_t payload_stride,
    const uint8_t *batch_src,
    const int *batch_cols,
    size_t batch_count,
    const uint8_t *row_coeffs
) {
    const uint8x16_t mask = vdupq_n_u8(0x0F);
    uint8_t packed_c[64 * 4];
    size_t j = 0;

    for (; j + 4 <= m; j += 4) {
        const uint8_t *rc0 = row_coeffs + (j + 0) * n;
        const uint8_t *rc1 = row_coeffs + (j + 1) * n;
        const uint8_t *rc2 = row_coeffs + (j + 2) * n;
        const uint8_t *rc3 = row_coeffs + (j + 3) * n;
        for (size_t s = 0; s < batch_count; s++) {
            int col = batch_cols[s];
            packed_c[s * 4 + 0] = rc0[col];
            packed_c[s * 4 + 1] = rc1[col];
            packed_c[s * 4 + 2] = rc2[col];
            packed_c[s * 4 + 3] = rc3[col];
        }

        uint8_t * restrict d0 = b + (j + 0) * b_stride + 2;
        uint8_t * restrict d1 = b + (j + 1) * b_stride + 2;
        uint8_t * restrict d2 = b + (j + 2) * b_stride + 2;
        uint8_t * restrict d3 = b + (j + 3) * b_stride + 2;

        for (size_t off = 0; off + 64 <= payload_stride; off += 64) {
            uint8x16_t a00 = vld1q_u8(d0 + off + 0),  a01 = vld1q_u8(d0 + off + 16);
            uint8x16_t a02 = vld1q_u8(d0 + off + 32), a03 = vld1q_u8(d0 + off + 48);
            uint8x16_t a10 = vld1q_u8(d1 + off + 0),  a11 = vld1q_u8(d1 + off + 16);
            uint8x16_t a12 = vld1q_u8(d1 + off + 32), a13 = vld1q_u8(d1 + off + 48);
            uint8x16_t a20 = vld1q_u8(d2 + off + 0),  a21 = vld1q_u8(d2 + off + 16);
            uint8x16_t a22 = vld1q_u8(d2 + off + 32), a23 = vld1q_u8(d2 + off + 48);
            uint8x16_t a30 = vld1q_u8(d3 + off + 0),  a31 = vld1q_u8(d3 + off + 16);
            uint8x16_t a32 = vld1q_u8(d3 + off + 32), a33 = vld1q_u8(d3 + off + 48);

            const uint8_t * restrict sp = batch_src + off;
            for (size_t s = 0; s < batch_count; s++, sp += payload_stride) {
                uint8x16_t s0 = vld1q_u8(sp + 0),  s1 = vld1q_u8(sp + 16);
                uint8x16_t s2 = vld1q_u8(sp + 32), s3 = vld1q_u8(sp + 48);
                uint8x16_t lo0 = vandq_u8(s0, mask), hi0 = vshrq_n_u8(s0, 4);
                uint8x16_t lo1 = vandq_u8(s1, mask), hi1 = vshrq_n_u8(s1, 4);
                uint8x16_t lo2 = vandq_u8(s2, mask), hi2 = vshrq_n_u8(s2, 4);
                uint8x16_t lo3 = vandq_u8(s3, mask), hi3 = vshrq_n_u8(s3, 4);

                const uint8_t *pc = packed_c + s * 4;
                {
                    uint8x16_t tl = vld1q_u8(gf_nibbles[pc[0]]), th = vld1q_u8(gf_nibbles[pc[0]] + 16);
                    a00 = TSUBASA_EOR3(a00, vqtbl1q_u8(tl, lo0), vqtbl1q_u8(th, hi0));
                    a01 = TSUBASA_EOR3(a01, vqtbl1q_u8(tl, lo1), vqtbl1q_u8(th, hi1));
                    a02 = TSUBASA_EOR3(a02, vqtbl1q_u8(tl, lo2), vqtbl1q_u8(th, hi2));
                    a03 = TSUBASA_EOR3(a03, vqtbl1q_u8(tl, lo3), vqtbl1q_u8(th, hi3));
                }
                {
                    uint8x16_t tl = vld1q_u8(gf_nibbles[pc[1]]), th = vld1q_u8(gf_nibbles[pc[1]] + 16);
                    a10 = TSUBASA_EOR3(a10, vqtbl1q_u8(tl, lo0), vqtbl1q_u8(th, hi0));
                    a11 = TSUBASA_EOR3(a11, vqtbl1q_u8(tl, lo1), vqtbl1q_u8(th, hi1));
                    a12 = TSUBASA_EOR3(a12, vqtbl1q_u8(tl, lo2), vqtbl1q_u8(th, hi2));
                    a13 = TSUBASA_EOR3(a13, vqtbl1q_u8(tl, lo3), vqtbl1q_u8(th, hi3));
                }
                {
                    uint8x16_t tl = vld1q_u8(gf_nibbles[pc[2]]), th = vld1q_u8(gf_nibbles[pc[2]] + 16);
                    a20 = TSUBASA_EOR3(a20, vqtbl1q_u8(tl, lo0), vqtbl1q_u8(th, hi0));
                    a21 = TSUBASA_EOR3(a21, vqtbl1q_u8(tl, lo1), vqtbl1q_u8(th, hi1));
                    a22 = TSUBASA_EOR3(a22, vqtbl1q_u8(tl, lo2), vqtbl1q_u8(th, hi2));
                    a23 = TSUBASA_EOR3(a23, vqtbl1q_u8(tl, lo3), vqtbl1q_u8(th, hi3));
                }
                {
                    uint8x16_t tl = vld1q_u8(gf_nibbles[pc[3]]), th = vld1q_u8(gf_nibbles[pc[3]] + 16);
                    a30 = TSUBASA_EOR3(a30, vqtbl1q_u8(tl, lo0), vqtbl1q_u8(th, hi0));
                    a31 = TSUBASA_EOR3(a31, vqtbl1q_u8(tl, lo1), vqtbl1q_u8(th, hi1));
                    a32 = TSUBASA_EOR3(a32, vqtbl1q_u8(tl, lo2), vqtbl1q_u8(th, hi2));
                    a33 = TSUBASA_EOR3(a33, vqtbl1q_u8(tl, lo3), vqtbl1q_u8(th, hi3));
                }
            }

            vst1q_u8(d0 + off + 0, a00);  vst1q_u8(d0 + off + 16, a01);
            vst1q_u8(d0 + off + 32, a02); vst1q_u8(d0 + off + 48, a03);
            vst1q_u8(d1 + off + 0, a10);  vst1q_u8(d1 + off + 16, a11);
            vst1q_u8(d1 + off + 32, a12); vst1q_u8(d1 + off + 48, a13);
            vst1q_u8(d2 + off + 0, a20);  vst1q_u8(d2 + off + 16, a21);
            vst1q_u8(d2 + off + 32, a22); vst1q_u8(d2 + off + 48, a23);
            vst1q_u8(d3 + off + 0, a30);  vst1q_u8(d3 + off + 16, a31);
            vst1q_u8(d3 + off + 32, a32); vst1q_u8(d3 + off + 48, a33);
        }
    }

    for (; j < m; j++) {
        const uint8_t *rc = row_coeffs + j * n;
        for (size_t s = 0; s < batch_count; s++) {
            packed_c[s] = rc[batch_cols[s]];
        }
        uint8_t * restrict d0 = b + j * b_stride + 2;
        for (size_t off = 0; off + 64 <= payload_stride; off += 64) {
            uint8x16_t a0 = vld1q_u8(d0 + off + 0),  a1 = vld1q_u8(d0 + off + 16);
            uint8x16_t a2 = vld1q_u8(d0 + off + 32), a3 = vld1q_u8(d0 + off + 48);
            const uint8_t * restrict sp = batch_src + off;
            for (size_t s = 0; s < batch_count; s++, sp += payload_stride) {
                uint8_t c0 = packed_c[s];
                uint8x16_t tl = vld1q_u8(gf_nibbles[c0]), th = vld1q_u8(gf_nibbles[c0] + 16);
                uint8x16_t s0 = vld1q_u8(sp + 0),  s1 = vld1q_u8(sp + 16);
                uint8x16_t s2 = vld1q_u8(sp + 32), s3 = vld1q_u8(sp + 48);
                a0 = TSUBASA_EOR3(a0, vqtbl1q_u8(tl, vandq_u8(s0, mask)), vqtbl1q_u8(th, vshrq_n_u8(s0, 4)));
                a1 = TSUBASA_EOR3(a1, vqtbl1q_u8(tl, vandq_u8(s1, mask)), vqtbl1q_u8(th, vshrq_n_u8(s1, 4)));
                a2 = TSUBASA_EOR3(a2, vqtbl1q_u8(tl, vandq_u8(s2, mask)), vqtbl1q_u8(th, vshrq_n_u8(s2, 4)));
                a3 = TSUBASA_EOR3(a3, vqtbl1q_u8(tl, vandq_u8(s3, mask)), vqtbl1q_u8(th, vshrq_n_u8(s3, 4)));
            }
            vst1q_u8(d0 + off + 0, a0);  vst1q_u8(d0 + off + 16, a1);
            vst1q_u8(d0 + off + 32, a2); vst1q_u8(d0 + off + 48, a3);
        }
    }
}
#endif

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
) {
    if (m == 0 || batch_count == 0 || b_stride < 2) {
        return;
    }
    tsubasa_gf256_init();

    // 1. Subtract 2-byte big-endian length headers across all `m` rows
    for (size_t j = 0; j < m; j++) {
        uint8_t *rhs = b + j * b_stride;
        const uint8_t *rc = row_coeffs + j * n;
        uint8_t h0 = rhs[0];
        uint8_t h1 = rhs[1];
        for (size_t s = 0; s < batch_count; s++) {
            uint8_t c = rc[batch_cols[s]];
            if (c != 0) {
                uint16_t l = batch_lens[s];
                h0 ^= gf_mul[c][(l >> 8) & 0xFF];
                h1 ^= gf_mul[c][l & 0xFF];
            }
        }
        rhs[0] = h0;
        rhs[1] = h1;
    }

    if (payload_stride == 0 || batch_src == NULL) {
        return;
    }

#if TSUBASA_GF_HAS_NEON
    gf256_sub_batch_neon(b, m, n, b_stride, payload_stride, batch_src, batch_cols, batch_count, row_coeffs);
#else
    for (size_t j = 0; j < m; j++) {
        const uint8_t *rc = row_coeffs + j * n;
        uint8_t *dst = b + j * b_stride + 2;
        for (size_t s = 0; s < batch_count; s++) {
            uint8_t c = rc[batch_cols[s]];
            if (c != 0) {
                tsubasa_gf256_mul_add_table(dst, batch_src + s * payload_stride, payload_stride, c);
            }
        }
    }
#endif
}

static void gf256_fill_coeffs_std(uint8_t *out, uint32_t seed, size_t n) {
    uint64_t s = ((uint64_t)seed << 1) | 1ULL;
    for (size_t i = 0; i < n; i++) {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        uint8_t c = (uint8_t)s;
        out[i] = (c == 0) ? 1 : c;
    }
}

static void gf256_fill_coeffs_mixed(uint8_t *out, uint32_t seed, size_t n) {
    uint64_t x = (uint64_t)seed * 0x9e3779b97f4a7c15ULL;
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        x += 0x9e3779b97f4a7c15ULL;
        uint64_t z = x;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        z ^= z >> 31;
        uint8_t c0 = (uint8_t)(z);
        uint8_t c1 = (uint8_t)(z >> 8);
        uint8_t c2 = (uint8_t)(z >> 16);
        uint8_t c3 = (uint8_t)(z >> 24);
        uint8_t c4 = (uint8_t)(z >> 32);
        uint8_t c5 = (uint8_t)(z >> 40);
        uint8_t c6 = (uint8_t)(z >> 48);
        uint8_t c7 = (uint8_t)(z >> 56);
        out[i + 0] = c0 ? c0 : 1;
        out[i + 1] = c1 ? c1 : 1;
        out[i + 2] = c2 ? c2 : 1;
        out[i + 3] = c3 ? c3 : 1;
        out[i + 4] = c4 ? c4 : 1;
        out[i + 5] = c5 ? c5 : 1;
        out[i + 6] = c6 ? c6 : 1;
        out[i + 7] = c7 ? c7 : 1;
    }
    if (i < n) {
        x += 0x9e3779b97f4a7c15ULL;
        uint64_t z = x;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        z ^= z >> 31;
        for (size_t j = 0; i + j < n; j++) {
            uint8_t c = (uint8_t)(z >> (8 * j));
            out[i + j] = c ? c : 1;
        }
    }
}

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
) {
    if (m == 0) {
        return 1;
    }
    if (num_repairs < m) {
        return 0;
    }
    tsubasa_gf256_init();

    uint8_t stack_basis[64 * 64];
    uint8_t stack_red[64];
    uint8_t stack_coeffs[1024];
    int stack_lead[64];

    uint8_t *basis = (m <= 64) ? stack_basis : (uint8_t *)malloc(m * m);
    uint8_t *red = (m <= 64) ? stack_red : (uint8_t *)malloc(m);
    uint8_t *coeffs = (n <= 1024) ? stack_coeffs : (uint8_t *)malloc(n);
    int *lead = (m <= 64) ? stack_lead : (int *)malloc(m * sizeof(int));
    if (!basis || !red || !coeffs || !lead) {
        if (basis != stack_basis) free(basis);
        if (red != stack_red) free(red);
        if (coeffs != stack_coeffs) free(coeffs);
        if (lead != stack_lead) free(lead);
        return 0;
    }

    size_t picked = 0;
    for (size_t r_idx = 0; r_idx < num_repairs; r_idx++) {
        if (!repair_valid[r_idx]) {
            continue;
        }
        if (repair_mixed[r_idx]) {
            gf256_fill_coeffs_mixed(coeffs, repair_seeds[r_idx], n);
        } else {
            gf256_fill_coeffs_std(coeffs, repair_seeds[r_idx], n);
        }
        uint8_t *a_row = a_out + picked * m;
        for (size_t t = 0; t < m; t++) {
            uint8_t c = coeffs[missing_cols[t]];
            a_row[t] = c;
            red[t] = c;
        }
        for (size_t j = 0; j < picked; j++) {
            uint8_t f = red[lead[j]];
            if (f != 0) {
                tsubasa_gf256_mul_add(red, basis + j * m, m, f);
            }
        }
        int pivot_col = -1;
        for (size_t t = 0; t < m; t++) {
            if (red[t] != 0) {
                pivot_col = (int)t;
                break;
            }
        }
        if (pivot_col < 0) {
            continue;
        }
        uint8_t inv = gf_exp[255 - (int)gf_log[red[pivot_col]]];
        if (inv != 1) {
            tsubasa_gf256_mul_slice(red, red, m, inv);
        }
        memcpy(basis + picked * m, red, m);
        lead[picked] = pivot_col;
        memcpy(row_coeffs_out + picked * n, coeffs, n);
        picked_out[picked] = (int)r_idx;
        picked++;
        if (picked == m) {
            break;
        }
    }

    if (basis != stack_basis) free(basis);
    if (red != stack_red) free(red);
    if (coeffs != stack_coeffs) free(coeffs);
    if (lead != stack_lead) free(lead);
    return (picked == m) ? 1 : 0;
}

int tsubasa_gf256_gauss_jordan_strided(uint8_t *a, uint8_t *b, size_t m, size_t e, size_t b_stride) {
    if (m == 0) {
        return 1;
    }
    tsubasa_gf256_init();
    for (size_t col = 0; col < m; col++) {
        size_t sel = col;
        while (sel < m && a[sel * m + col] == 0) {
            sel++;
        }
        if (sel >= m) {
            return 0;
        }
        if (sel != col) {
            uint8_t *rA = a + col * m;
            uint8_t *sA = a + sel * m;
            for (size_t k = 0; k < m; k++) {
                uint8_t tmp = rA[k];
                rA[k] = sA[k];
                sA[k] = tmp;
            }
            uint8_t *rB = b + col * b_stride;
            uint8_t *sB = b + sel * b_stride;
            for (size_t k = 0; k < e; k++) {
                uint8_t tmp = rB[k];
                rB[k] = sB[k];
                sB[k] = tmp;
            }
        }
        uint8_t piv = a[col * m + col];
        uint8_t inv = gf_exp[255 - (int)gf_log[piv]];
        if (inv != 1) {
            tsubasa_gf256_mul_slice(a + col * m, a + col * m, m, inv);
            tsubasa_gf256_mul_slice(b + col * b_stride, b + col * b_stride, e, inv);
        }
        const uint8_t *pivA = a + col * m;
        const uint8_t *pivB = b + col * b_stride;
        for (size_t i = 0; i < m; i++) {
            if (i == col) {
                continue;
            }
            uint8_t f = a[i * m + col];
            if (f != 0) {
                tsubasa_gf256_mul_add(a + i * m, pivA, m, f);
                tsubasa_gf256_mul_add(b + i * b_stride, pivB, e, f);
            }
        }
    }
    return 1;
}
