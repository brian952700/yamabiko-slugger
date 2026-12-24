// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Clean-room constant-time FIPS 203 (final) ML-KEM-768 implementation in C99.
// Parameters: n=256, q=3329, k=3, eta1=2, eta2=2, du=10, dv=4.
#include "CTsubasaPQ.h"

#include <string.h>

#define MLKEM_N 256
#define MLKEM_K 3
#define MLKEM_Q 3329U
#define MLKEM_POLY_BYTES 384
#define MLKEM_POLYVEC_BYTES (MLKEM_K * MLKEM_POLY_BYTES) /* 1152 */
#define MLKEM_PKE_EK_BYTES (MLKEM_POLYVEC_BYTES + 32)    /* 1184 */
#define MLKEM_PKE_DK_BYTES MLKEM_POLYVEC_BYTES           /* 1152 */
#define MLKEM_DU_BYTES (MLKEM_K * 320)                   /* 960 */
#define MLKEM_DV_BYTES 128                               /* 128 */

typedef struct {
    uint64_t s[25];
    size_t rate;
    size_t pos;
} tsubasa_keccak_ctx;

extern void tsubasa_keccak_init(tsubasa_keccak_ctx *ctx, size_t rate);
extern void tsubasa_keccak_absorb(tsubasa_keccak_ctx *ctx, const uint8_t *in, size_t len);
extern void tsubasa_keccak_finalize(tsubasa_keccak_ctx *ctx, uint8_t domain_sep);
extern void tsubasa_keccak_squeeze(tsubasa_keccak_ctx *ctx, uint8_t *out, size_t len);

/* Standard-domain field element in [0, q-1] stored in uint16_t. */
typedef uint16_t fe;
typedef struct {
    fe c[MLKEM_N];
} poly;

/* Constant-time modular arithmetic mod q = 3329 (zero division instructions). */
static inline fe fe_add(fe a, fe b) {
    uint32_t s = (uint32_t)a + (uint32_t)b;
    uint32_t d = s - MLKEM_Q;
    /* If s >= q, mask = 0xFFFFFFFF else 0 */
    uint32_t mask = (uint32_t)(-(int32_t)(d >> 31));
    return (fe)((s & mask) | (d & ~mask));
}

static inline fe fe_sub(fe a, fe b) {
    uint32_t d = (uint32_t)a - (uint32_t)b;
    /* If a < b, d high bit is 1 -> add q */
    uint32_t mask = (uint32_t)(-(int32_t)(d >> 31));
    return (fe)(d + (MLKEM_Q & mask));
}

/* Barrett reduction for 0 <= x < q*q (11,082,241 < 2^24).
 * floor(2^36 / 3329) = 20642678; error <= x / 2^36 < 2e-4, so x - t*q in [0, 2*q - 1]. */
static inline fe fe_mul(fe a, fe b) {
    uint64_t x = (uint64_t)a * (uint64_t)b;
    uint64_t t = (x * 20642678ULL) >> 36;
    uint32_t r = (uint32_t)(x - t * MLKEM_Q);
    uint32_t d = r - MLKEM_Q;
    uint32_t mask = (uint32_t)(-(int32_t)(d >> 31));
    return (fe)((r & mask) | (d & ~mask));
}

/* FIPS 203 Appendix A: zetas[k] = 17^(BitRev7(k)) mod 3329 for k = 0..127. */
static const fe ZETAS[128] = {
       1, 1729, 2580, 3289, 2642,  630, 1897,  848,
    1062, 1919,  193,  797, 2786, 3260,  569, 1746,
     296, 2447, 1339, 1476, 3046,   56, 2240, 1333,
    1426, 2094,  535, 2882, 2393, 2879, 1974,  821,
     289,  331, 3253, 1756, 1197, 2304, 2277, 2055,
     650, 1977, 2513,  632, 2865,   33, 1320, 1915,
    2319, 1435,  807,  452, 1438, 2868, 1534, 2402,
    2647, 2617, 1481,  648, 2474, 3110, 1227,  910,
      17, 2761,  583, 2649, 1637,  723, 2288, 1100,
    1409, 2662, 3281,  233,  756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847,  952, 1461, 2687,
     939, 2308, 2437, 2388,  733, 2337,  268,  641,
    1584, 2298, 2037, 3220,  375, 2549, 2090, 1645,
    1063,  319, 2773,  757, 2099,  561, 2466, 2594,
    2804, 1092,  403, 1026, 1143, 2150, 2775,  886,
    1722, 1212, 1874, 1029, 2110, 2935,  885, 2154,
};

/* FIPS 203 Appendix A: gammas[i] = 17^(2*BitRev7(i) + 1) mod 3329 for i = 0..127. */
static const fe GAMMAS[128] = {
      17, 3312, 2761,  568,  583, 2746, 2649,  680,
    1637, 1692,  723, 2606, 2288, 1041, 1100, 2229,
    1409, 1920, 2662,  667, 3281,   48,  233, 3096,
     756, 2573, 2156, 1173, 3015,  314, 3050,  279,
    1703, 1626, 1651, 1678, 2789,  540, 1789, 1540,
    1847, 1482,  952, 2377, 1461, 1868, 2687,  642,
     939, 2390, 2308, 1021, 2437,  892, 2388,  941,
     733, 2596, 2337,  992,  268, 3061,  641, 2688,
    1584, 1745, 2298, 1031, 2037, 1292, 3220,  109,
     375, 2954, 2549,  780, 2090, 1239, 1645, 1684,
    1063, 2266,  319, 3010, 2773,  556,  757, 2572,
    2099, 1230,  561, 2768, 2466,  863, 2594,  735,
    2804,  525, 1092, 2237,  403, 2926, 1026, 2303,
    1143, 2186, 2150, 1179, 2775,  554,  886, 2443,
    1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300,
    2110, 1219, 2935,  394,  885, 2444, 2154, 1175,
};

/* FIPS 203 Algorithm 9: NTT */
static void poly_ntt(poly *f) {
    size_t k = 1;
    for (size_t len = 128; len >= 2; len >>= 1) {
        for (size_t start = 0; start < MLKEM_N; start += (len << 1)) {
            fe zeta = ZETAS[k++];
            for (size_t j = start; j < start + len; j++) {
                fe t = fe_mul(zeta, f->c[j + len]);
                f->c[j + len] = fe_sub(f->c[j], t);
                f->c[j] = fe_add(f->c[j], t);
            }
        }
    }
}

/* FIPS 203 Algorithm 10: NTT^-1 */
static void poly_intt(poly *f) {
    size_t k = 127;
    for (size_t len = 2; len <= 128; len <<= 1) {
        for (size_t start = 0; start < MLKEM_N; start += (len << 1)) {
            fe zeta = ZETAS[k--];
            for (size_t j = start; j < start + len; j++) {
                fe t = f->c[j];
                f->c[j] = fe_add(t, f->c[j + len]);
                f->c[j + len] = fe_mul(zeta, fe_sub(f->c[j + len], t));
            }
        }
    }
    /* Multiply by 128^-1 mod 3329 = 3303 */
    for (size_t i = 0; i < MLKEM_N; i++) {
        f->c[i] = fe_mul(f->c[i], 3303U);
    }
}

/* FIPS 203 Algorithms 11 & 12: MultiplyNTTs + accumulate (dst += a * b) */
static void poly_mul_acc_ntt(poly *dst, const poly *a, const poly *b) {
    for (size_t i = 0; i < 128; i++) {
        fe a0 = a->c[2 * i];
        fe a1 = a->c[2 * i + 1];
        fe b0 = b->c[2 * i];
        fe b1 = b->c[2 * i + 1];
        fe g = GAMMAS[i];
        fe c0 = fe_add(fe_mul(a0, b0), fe_mul(fe_mul(a1, b1), g));
        fe c1 = fe_add(fe_mul(a0, b1), fe_mul(a1, b0));
        dst->c[2 * i] = fe_add(dst->c[2 * i], c0);
        dst->c[2 * i + 1] = fe_add(dst->c[2 * i + 1], c1);
    }
}

static void poly_add(poly *dst, const poly *a, const poly *b) {
    for (size_t i = 0; i < MLKEM_N; i++) {
        dst->c[i] = fe_add(a->c[i], b->c[i]);
    }
}

static void poly_sub(poly *dst, const poly *a, const poly *b) {
    for (size_t i = 0; i < MLKEM_N; i++) {
        dst->c[i] = fe_sub(a->c[i], b->c[i]);
    }
}

/* Constant-time Compress_d(x) = round((2^d / q) * x) mod 2^d for d in {1, 4, 10}.
 * Uses Barrett multiplier ceil(2^36 / 3329) = 20642679: exact for all x in [0, 3328]. */
static inline uint16_t compress_d(fe x, unsigned int d) {
    uint64_t num = (((uint64_t)x) << d) + 1664ULL;
    uint64_t q = (num * 20642679ULL) >> 36;
    return (uint16_t)(q & ((1ULL << d) - 1ULL));
}

/* Constant-time Decompress_d(y) = round((q / 2^d) * y). */
static inline fe decompress_d(uint16_t y, unsigned int d) {
    uint32_t num = ((uint32_t)y * MLKEM_Q) + (1U << (d - 1U));
    return (fe)(num >> d);
}

/* FIPS 203 Algorithm 5: ByteEncode_12 */
static void byte_encode_12(uint8_t out[MLKEM_POLY_BYTES], const poly *f) {
    for (size_t i = 0; i < 128; i++) {
        uint16_t a = f->c[2 * i];
        uint16_t b = f->c[2 * i + 1];
        out[3 * i + 0] = (uint8_t)(a & 0xFFU);
        out[3 * i + 1] = (uint8_t)(((a >> 8) & 0x0FU) | ((b & 0x0FU) << 4));
        out[3 * i + 2] = (uint8_t)((b >> 4) & 0xFFU);
    }
}

/* FIPS 203 Algorithm 6: ByteDecode_12 with strict FIPS 203 §7.2 `< 3329` modulus check. */
static int byte_decode_12_checked(poly *f, const uint8_t in[MLKEM_POLY_BYTES]) {
    uint32_t invalid = 0;
    for (size_t i = 0; i < 128; i++) {
        uint16_t a = (uint16_t)in[3 * i + 0] | ((uint16_t)(in[3 * i + 1] & 0x0FU) << 8);
        uint16_t b = (uint16_t)(in[3 * i + 1] >> 4) | ((uint16_t)in[3 * i + 2] << 4);
        /* If a >= 3329 then (a - 3329) has sign bit 0; if a < 3329 sign bit is 1. */
        invalid |= ~(((uint32_t)a - MLKEM_Q) >> 31) & 1U;
        invalid |= ~(((uint32_t)b - MLKEM_Q) >> 31) & 1U;
        f->c[2 * i] = a;
        f->c[2 * i + 1] = b;
    }
    return invalid ? -1 : 0;
}

/* Encode/Decode compressed polynomials */
static void poly_compress_1(uint8_t out[32], const poly *f) {
    for (size_t i = 0; i < 32; i++) {
        uint8_t b = 0;
        for (unsigned int bit = 0; bit < 8; bit++) {
            b |= (uint8_t)(compress_d(f->c[8 * i + bit], 1) << bit);
        }
        out[i] = b;
    }
}

static void poly_decompress_1(poly *f, const uint8_t in[32]) {
    for (size_t i = 0; i < 32; i++) {
        uint8_t b = in[i];
        for (unsigned int bit = 0; bit < 8; bit++) {
            uint16_t v = (uint16_t)((b >> bit) & 1U);
            f->c[8 * i + bit] = (fe)(v * 1665U); /* round(3329/2) = 1665 */
        }
    }
}

static void poly_compress_4(uint8_t out[128], const poly *f) {
    for (size_t i = 0; i < 128; i++) {
        uint16_t a = compress_d(f->c[2 * i], 4);
        uint16_t b = compress_d(f->c[2 * i + 1], 4);
        out[i] = (uint8_t)((a & 0x0FU) | ((b & 0x0FU) << 4));
    }
}

static void poly_decompress_4(poly *f, const uint8_t in[128]) {
    for (size_t i = 0; i < 128; i++) {
        f->c[2 * i] = decompress_d((uint16_t)(in[i] & 0x0FU), 4);
        f->c[2 * i + 1] = decompress_d((uint16_t)(in[i] >> 4), 4);
    }
}

static void poly_compress_10(uint8_t out[320], const poly *f) {
    for (size_t i = 0; i < 64; i++) {
        uint16_t t0 = compress_d(f->c[4 * i + 0], 10);
        uint16_t t1 = compress_d(f->c[4 * i + 1], 10);
        uint16_t t2 = compress_d(f->c[4 * i + 2], 10);
        uint16_t t3 = compress_d(f->c[4 * i + 3], 10);
        out[5 * i + 0] = (uint8_t)(t0 & 0xFFU);
        out[5 * i + 1] = (uint8_t)(((t0 >> 8) & 0x03U) | ((t1 & 0x3FU) << 2));
        out[5 * i + 2] = (uint8_t)(((t1 >> 6) & 0x0FU) | ((t2 & 0x0FU) << 4));
        out[5 * i + 3] = (uint8_t)(((t2 >> 4) & 0x3FU) | ((t3 & 0x03U) << 6));
        out[5 * i + 4] = (uint8_t)((t3 >> 2) & 0xFFU);
    }
}

static void poly_decompress_10(poly *f, const uint8_t in[320]) {
    for (size_t i = 0; i < 64; i++) {
        uint16_t t0 = (uint16_t)in[5 * i + 0] | ((uint16_t)(in[5 * i + 1] & 0x03U) << 8);
        uint16_t t1 = (uint16_t)(in[5 * i + 1] >> 2) | ((uint16_t)(in[5 * i + 2] & 0x0FU) << 6);
        uint16_t t2 = (uint16_t)(in[5 * i + 2] >> 4) | ((uint16_t)(in[5 * i + 3] & 0x3FU) << 4);
        uint16_t t3 = (uint16_t)(in[5 * i + 3] >> 6) | ((uint16_t)in[5 * i + 4] << 2);
        f->c[4 * i + 0] = decompress_d(t0, 10);
        f->c[4 * i + 1] = decompress_d(t1, 10);
        f->c[4 * i + 2] = decompress_d(t2, 10);
        f->c[4 * i + 3] = decompress_d(t3, 10);
    }
}

/* FIPS 203 Algorithm 7: SampleNTT(rho || b1 || b2) */
static void sample_ntt(poly *a_hat, const uint8_t rho[32], uint8_t b1, uint8_t b2) {
    uint8_t seed[34];
    memcpy(seed, rho, 32);
    seed[32] = b1;
    seed[33] = b2;

    tsubasa_keccak_ctx xof;
    tsubasa_keccak_init(&xof, 168);
    tsubasa_keccak_absorb(&xof, seed, sizeof(seed));
    tsubasa_keccak_finalize(&xof, 0x1FU);

    size_t j = 0;
    uint8_t buf[168];
    while (j < MLKEM_N) {
        tsubasa_keccak_squeeze(&xof, buf, sizeof(buf));
        for (size_t pos = 0; pos + 3 <= sizeof(buf) && j < MLKEM_N; pos += 3) {
            uint16_t d1 = (uint16_t)buf[pos] | ((uint16_t)(buf[pos + 1] & 0x0FU) << 8);
            uint16_t d2 = (uint16_t)(buf[pos + 1] >> 4) | ((uint16_t)buf[pos + 2] << 4);
            if (d1 < MLKEM_Q) {
                a_hat->c[j++] = d1;
            }
            if (d2 < MLKEM_Q && j < MLKEM_N) {
                a_hat->c[j++] = d2;
            }
        }
    }
}

/* FIPS 203 Algorithm 8: SamplePolyCBD_2(PRF_2(sigma, N)) */
static void sample_poly_cbd2(poly *f, const uint8_t sigma[32], uint8_t nonce) {
    uint8_t in[33];
    uint8_t prf[128]; /* 64 * eta = 128 bytes for eta = 2 */
    memcpy(in, sigma, 32);
    in[32] = nonce;
    tsubasa_shake256(in, sizeof(in), prf, sizeof(prf));

    for (size_t i = 0; i < 64; i++) {
        uint16_t v = (uint16_t)prf[2 * i] | ((uint16_t)prf[2 * i + 1] << 8);
        uint16_t d = (v & 0x5555U) + ((v >> 1) & 0x5555U);
        for (unsigned int j = 0; j < 4; j++) {
            uint16_t x = (d >> (4U * j)) & 0x03U;
            uint16_t y = (d >> (4U * j + 2U)) & 0x03U;
            f->c[4 * i + j] = fe_sub(x, y);
        }
    }
    tsubasa_secure_zero(in, sizeof(in));
    tsubasa_secure_zero(prf, sizeof(prf));
}

/* FIPS 203 Algorithm 13: K-PKE.KeyGen(d) */
static void kpke_keygen(
    const uint8_t d[32],
    uint8_t ek_pke[MLKEM_PKE_EK_BYTES],
    uint8_t dk_pke[MLKEM_PKE_DK_BYTES]
) {
    /* FIPS 203 final: (rho, sigma) = G(d || 0x03) */
    uint8_t d_k[33];
    uint8_t g_out[64];
    memcpy(d_k, d, 32);
    d_k[32] = (uint8_t)MLKEM_K;
    tsubasa_sha3_512(d_k, sizeof(d_k), g_out);
    const uint8_t *rho = g_out;
    const uint8_t *sigma = g_out + 32;

    poly s_hat[MLKEM_K];
    poly e_hat[MLKEM_K];
    poly t_hat[MLKEM_K];
    poly a_ij;

    uint8_t n = 0;
    for (int i = 0; i < MLKEM_K; i++) {
        sample_poly_cbd2(&s_hat[i], sigma, n++);
        poly_ntt(&s_hat[i]);
    }
    for (int i = 0; i < MLKEM_K; i++) {
        sample_poly_cbd2(&e_hat[i], sigma, n++);
        poly_ntt(&e_hat[i]);
    }

    for (int i = 0; i < MLKEM_K; i++) {
        memset(&t_hat[i], 0, sizeof(poly));
        for (int j = 0; j < MLKEM_K; j++) {
            sample_ntt(&a_ij, rho, (uint8_t)j, (uint8_t)i);
            poly_mul_acc_ntt(&t_hat[i], &a_ij, &s_hat[j]);
        }
        poly_add(&t_hat[i], &t_hat[i], &e_hat[i]);
    }

    for (int i = 0; i < MLKEM_K; i++) {
        byte_encode_12(ek_pke + (size_t)i * MLKEM_POLY_BYTES, &t_hat[i]);
        byte_encode_12(dk_pke + (size_t)i * MLKEM_POLY_BYTES, &s_hat[i]);
    }
    memcpy(ek_pke + MLKEM_POLYVEC_BYTES, rho, 32);

    tsubasa_secure_zero(d_k, sizeof(d_k));
    tsubasa_secure_zero(g_out, sizeof(g_out));
    tsubasa_secure_zero(s_hat, sizeof(s_hat));
    tsubasa_secure_zero(e_hat, sizeof(e_hat));
}

/* FIPS 203 Algorithm 14: K-PKE.Encrypt(ek_pke, m, r) — assumes ek_pke already validated */
static int kpke_encrypt(
    const uint8_t ek_pke[MLKEM_PKE_EK_BYTES],
    const uint8_t m[32],
    const uint8_t r[32],
    uint8_t ct[TSUBASA_MLKEM768_CT_SIZE]
) {
    poly t_hat[MLKEM_K];
    for (int i = 0; i < MLKEM_K; i++) {
        if (byte_decode_12_checked(&t_hat[i], ek_pke + (size_t)i * MLKEM_POLY_BYTES) != 0) {
            return -1;
        }
    }
    const uint8_t *rho = ek_pke + MLKEM_POLYVEC_BYTES;

    poly y_hat[MLKEM_K];
    poly e1[MLKEM_K];
    poly e2;
    poly u[MLKEM_K];
    poly v;
    poly mu;
    poly a_ji;

    uint8_t n = 0;
    for (int i = 0; i < MLKEM_K; i++) {
        sample_poly_cbd2(&y_hat[i], r, n++);
        poly_ntt(&y_hat[i]);
    }
    for (int i = 0; i < MLKEM_K; i++) {
        sample_poly_cbd2(&e1[i], r, n++);
    }
    sample_poly_cbd2(&e2, r, n++);

    /* u = NTT^-1(A_hat^T * y_hat) + e1 */
    for (int i = 0; i < MLKEM_K; i++) {
        memset(&u[i], 0, sizeof(poly));
        for (int j = 0; j < MLKEM_K; j++) {
            /* A_hat^T[i][j] = A_hat[j][i] = SampleNTT(rho || i || j) */
            sample_ntt(&a_ji, rho, (uint8_t)i, (uint8_t)j);
            poly_mul_acc_ntt(&u[i], &a_ji, &y_hat[j]);
        }
        poly_intt(&u[i]);
        poly_add(&u[i], &u[i], &e1[i]);
    }

    /* v = NTT^-1(t_hat^T * y_hat) + e2 + Decompress_1(m) */
    memset(&v, 0, sizeof(poly));
    for (int i = 0; i < MLKEM_K; i++) {
        poly_mul_acc_ntt(&v, &t_hat[i], &y_hat[i]);
    }
    poly_intt(&v);
    poly_decompress_1(&mu, m);
    poly_add(&v, &v, &e2);
    poly_add(&v, &v, &mu);

    for (int i = 0; i < MLKEM_K; i++) {
        poly_compress_10(ct + (size_t)i * 320, &u[i]);
    }
    poly_compress_4(ct + MLKEM_DU_BYTES, &v);

    tsubasa_secure_zero(y_hat, sizeof(y_hat));
    tsubasa_secure_zero(e1, sizeof(e1));
    tsubasa_secure_zero(&e2, sizeof(e2));
    tsubasa_secure_zero(&mu, sizeof(mu));
    return 0;
}

/* FIPS 203 Algorithm 15: K-PKE.Decrypt(dk_pke, ct) */
static void kpke_decrypt(
    const uint8_t dk_pke[MLKEM_PKE_DK_BYTES],
    const uint8_t ct[TSUBASA_MLKEM768_CT_SIZE],
    uint8_t m_out[32]
) {
    poly u_hat[MLKEM_K];
    poly s_hat[MLKEM_K];
    poly v;
    poly w;

    for (int i = 0; i < MLKEM_K; i++) {
        poly_decompress_10(&u_hat[i], ct + (size_t)i * 320);
        poly_ntt(&u_hat[i]);
        (void)byte_decode_12_checked(&s_hat[i], dk_pke + (size_t)i * MLKEM_POLY_BYTES);
    }
    poly_decompress_4(&v, ct + MLKEM_DU_BYTES);

    memset(&w, 0, sizeof(poly));
    for (int i = 0; i < MLKEM_K; i++) {
        poly_mul_acc_ntt(&w, &s_hat[i], &u_hat[i]);
    }
    poly_intt(&w);
    poly_sub(&w, &v, &w);
    poly_compress_1(m_out, &w);

    tsubasa_secure_zero(s_hat, sizeof(s_hat));
    tsubasa_secure_zero(&w, sizeof(w));
}

/* Constant-time equality: returns 0 if equal, non-zero if different. */
static uint8_t ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff;
}

/* Constant-time select: if diff == 0 pick a, else pick b. */
static void ct_select_32(uint8_t out[32], const uint8_t a[32], const uint8_t b[32], uint8_t diff) {
    /* mask = 0xFF if diff != 0, else 0x00 */
    uint8_t mask = (uint8_t)(-((uint32_t)(diff | (uint8_t)(-diff)) >> 7));
    for (size_t i = 0; i < 32; i++) {
        out[i] = (uint8_t)((a[i] & (uint8_t)(~mask)) | (b[i] & mask));
    }
}

void tsubasa_mlkem768_keygen_derand(
    const uint8_t seed[TSUBASA_MLKEM768_SEED_SIZE],
    uint8_t ek_out[TSUBASA_MLKEM768_EK_SIZE],
    uint8_t dk_out[TSUBASA_MLKEM768_DK_SIZE]
) {
    const uint8_t *d = seed;
    const uint8_t *z = seed + 32;

    uint8_t dk_pke[MLKEM_PKE_DK_BYTES];
    kpke_keygen(d, ek_out, dk_pke);

    /* dk = dk_pke(1152) || ek_pke(1184) || H(ek_pke)(32) || z(32) */
    memcpy(dk_out, dk_pke, MLKEM_PKE_DK_BYTES);
    memcpy(dk_out + MLKEM_PKE_DK_BYTES, ek_out, MLKEM_PKE_EK_BYTES);
    tsubasa_sha3_256(ek_out, MLKEM_PKE_EK_BYTES, dk_out + MLKEM_PKE_DK_BYTES + MLKEM_PKE_EK_BYTES);
    memcpy(dk_out + MLKEM_PKE_DK_BYTES + MLKEM_PKE_EK_BYTES + 32, z, 32);

    tsubasa_secure_zero(dk_pke, sizeof(dk_pke));
}

int tsubasa_mlkem768_validate_ek(const uint8_t ek[TSUBASA_MLKEM768_EK_SIZE]) {
    poly t;
    for (int i = 0; i < MLKEM_K; i++) {
        if (byte_decode_12_checked(&t, ek + (size_t)i * MLKEM_POLY_BYTES) != 0) {
            return -1;
        }
    }
    return 0;
}

int tsubasa_mlkem768_encaps_derand(
    const uint8_t ek[TSUBASA_MLKEM768_EK_SIZE],
    const uint8_t m[32],
    uint8_t ct_out[TSUBASA_MLKEM768_CT_SIZE],
    uint8_t ss_out[TSUBASA_MLKEM768_SS_SIZE]
) {
    if (tsubasa_mlkem768_validate_ek(ek) != 0) {
        return -1;
    }

    uint8_t mh[64];
    uint8_t kr[64];
    memcpy(mh, m, 32);
    tsubasa_sha3_256(ek, TSUBASA_MLKEM768_EK_SIZE, mh + 32);
    tsubasa_sha3_512(mh, sizeof(mh), kr);

    if (kpke_encrypt(ek, m, kr + 32, ct_out) != 0) {
        tsubasa_secure_zero(mh, sizeof(mh));
        tsubasa_secure_zero(kr, sizeof(kr));
        return -1;
    }
    memcpy(ss_out, kr, 32);

    tsubasa_secure_zero(mh, sizeof(mh));
    tsubasa_secure_zero(kr, sizeof(kr));
    return 0;
}

int tsubasa_mlkem768_decaps(
    const uint8_t dk[TSUBASA_MLKEM768_DK_SIZE],
    const uint8_t ct[TSUBASA_MLKEM768_CT_SIZE],
    uint8_t ss_out[TSUBASA_MLKEM768_SS_SIZE]
) {
    const uint8_t *dk_pke = dk;
    const uint8_t *ek_pke = dk + MLKEM_PKE_DK_BYTES;
    const uint8_t *h_ek = dk + MLKEM_PKE_DK_BYTES + MLKEM_PKE_EK_BYTES;
    const uint8_t *z = h_ek + 32;

    uint8_t m_prime[32];
    uint8_t mh[64];
    uint8_t kr_prime[64];
    uint8_t k_bar[32];
    uint8_t ct_prime[TSUBASA_MLKEM768_CT_SIZE];
    uint8_t z_ct[32 + TSUBASA_MLKEM768_CT_SIZE];

    kpke_decrypt(dk_pke, ct, m_prime);

    memcpy(mh, m_prime, 32);
    memcpy(mh + 32, h_ek, 32);
    tsubasa_sha3_512(mh, sizeof(mh), kr_prime);

    /* Implicit rejection key K_bar = J(z || ct) = SHAKE256(z || ct, 32) */
    memcpy(z_ct, z, 32);
    memcpy(z_ct + 32, ct, TSUBASA_MLKEM768_CT_SIZE);
    tsubasa_shake256(z_ct, sizeof(z_ct), k_bar, 32);

    (void)kpke_encrypt(ek_pke, m_prime, kr_prime + 32, ct_prime);

    uint8_t diff = ct_memcmp(ct, ct_prime, TSUBASA_MLKEM768_CT_SIZE);
    ct_select_32(ss_out, kr_prime, k_bar, diff);

    tsubasa_secure_zero(m_prime, sizeof(m_prime));
    tsubasa_secure_zero(mh, sizeof(mh));
    tsubasa_secure_zero(kr_prime, sizeof(kr_prime));
    tsubasa_secure_zero(k_bar, sizeof(k_bar));
    tsubasa_secure_zero(ct_prime, sizeof(ct_prime));
    tsubasa_secure_zero(z_ct, sizeof(z_ct));
    return 0;
}
