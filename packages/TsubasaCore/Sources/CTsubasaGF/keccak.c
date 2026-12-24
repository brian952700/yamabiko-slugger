// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#define __STDC_WANT_LIB_EXT1__ 1
#include "CTsubasaPQ.h"

#include <string.h>

void tsubasa_secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
#if defined(__APPLE__) || defined(__STDC_LIB_EXT1__)
    (void)memset_s(ptr, len, 0, len);
#else
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
#endif
}

typedef struct {
    uint64_t s[25];
    size_t rate;
    size_t pos;
} tsubasa_keccak_ctx;

static inline uint64_t rotl64(uint64_t x, unsigned int n) {
    return (x << n) | (x >> (64U - n));
}

static const uint64_t KECCAKF_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL,
};

static const unsigned int KECCAKF_RHO[24] = {
    1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
    27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44,
};

static const unsigned int KECCAKF_PI[24] = {
    10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1,
};

static void keccak_f1600(uint64_t st[25]) {
    uint64_t bc[5];
    for (int round = 0; round < 24; round++) {
        /* Theta */
        for (int i = 0; i < 5; i++) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (int i = 0; i < 5; i++) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) {
                st[j + i] ^= t;
            }
        }

        /* Rho + Pi */
        uint64_t t = st[1];
        for (int i = 0; i < 24; i++) {
            unsigned int j = KECCAKF_PI[i];
            bc[0] = st[j];
            st[j] = rotl64(t, KECCAKF_RHO[i]);
            t = bc[0];
        }

        /* Chi */
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) {
                bc[i] = st[j + i];
            }
            for (int i = 0; i < 5; i++) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }

        /* Iota */
        st[0] ^= KECCAKF_RC[round];
    }
}

static inline void xor_byte(uint64_t st[25], size_t byte_pos, uint8_t val) {
    st[byte_pos >> 3] ^= ((uint64_t)val) << ((byte_pos & 7U) << 3);
}

static inline uint8_t get_byte(const uint64_t st[25], size_t byte_pos) {
    return (uint8_t)((st[byte_pos >> 3] >> ((byte_pos & 7U) << 3)) & 0xFFU);
}

/* Internal streaming API shared with mlkem768.c */
void tsubasa_keccak_init(tsubasa_keccak_ctx *ctx, size_t rate);
void tsubasa_keccak_absorb(tsubasa_keccak_ctx *ctx, const uint8_t *in, size_t len);
void tsubasa_keccak_finalize(tsubasa_keccak_ctx *ctx, uint8_t domain_sep);
void tsubasa_keccak_squeeze(tsubasa_keccak_ctx *ctx, uint8_t *out, size_t len);

void tsubasa_keccak_init(tsubasa_keccak_ctx *ctx, size_t rate) {
    memset(ctx->s, 0, sizeof(ctx->s));
    ctx->rate = rate;
    ctx->pos = 0;
}

void tsubasa_keccak_absorb(tsubasa_keccak_ctx *ctx, const uint8_t *in, size_t len) {
    size_t i = 0;
    while (i < len) {
        if (ctx->pos == 0 && (len - i) >= ctx->rate) {
            size_t words = ctx->rate >> 3;
            for (size_t w = 0; w < words; w++) {
                const uint8_t *p = in + i + (w << 3);
                uint64_t lane = ((uint64_t)p[0])
                              | ((uint64_t)p[1] << 8)
                              | ((uint64_t)p[2] << 16)
                              | ((uint64_t)p[3] << 24)
                              | ((uint64_t)p[4] << 32)
                              | ((uint64_t)p[5] << 40)
                              | ((uint64_t)p[6] << 48)
                              | ((uint64_t)p[7] << 56);
                ctx->s[w] ^= lane;
            }
            keccak_f1600(ctx->s);
            i += ctx->rate;
        } else {
            xor_byte(ctx->s, ctx->pos, in[i]);
            ctx->pos++;
            i++;
            if (ctx->pos == ctx->rate) {
                keccak_f1600(ctx->s);
                ctx->pos = 0;
            }
        }
    }
}

void tsubasa_keccak_finalize(tsubasa_keccak_ctx *ctx, uint8_t domain_sep) {
    xor_byte(ctx->s, ctx->pos, domain_sep);
    xor_byte(ctx->s, ctx->rate - 1, 0x80U);
    keccak_f1600(ctx->s);
    ctx->pos = 0;
}

void tsubasa_keccak_squeeze(tsubasa_keccak_ctx *ctx, uint8_t *out, size_t len) {
    size_t i = 0;
    while (i < len) {
        if (ctx->pos == ctx->rate) {
            keccak_f1600(ctx->s);
            ctx->pos = 0;
        }
        out[i++] = get_byte(ctx->s, ctx->pos++);
    }
}

void tsubasa_sha3_256(const uint8_t *in, size_t in_len, uint8_t out[32]) {
    tsubasa_keccak_ctx ctx;
    tsubasa_keccak_init(&ctx, 136);
    if (in_len > 0) {
        tsubasa_keccak_absorb(&ctx, in, in_len);
    }
    tsubasa_keccak_finalize(&ctx, 0x06U);
    tsubasa_keccak_squeeze(&ctx, out, 32);
    tsubasa_secure_zero(&ctx, sizeof(ctx));
}

void tsubasa_sha3_512(const uint8_t *in, size_t in_len, uint8_t out[64]) {
    tsubasa_keccak_ctx ctx;
    tsubasa_keccak_init(&ctx, 72);
    if (in_len > 0) {
        tsubasa_keccak_absorb(&ctx, in, in_len);
    }
    tsubasa_keccak_finalize(&ctx, 0x06U);
    tsubasa_keccak_squeeze(&ctx, out, 64);
    tsubasa_secure_zero(&ctx, sizeof(ctx));
}

void tsubasa_shake128(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
    tsubasa_keccak_ctx ctx;
    tsubasa_keccak_init(&ctx, 168);
    if (in_len > 0) {
        tsubasa_keccak_absorb(&ctx, in, in_len);
    }
    tsubasa_keccak_finalize(&ctx, 0x1FU);
    if (out_len > 0) {
        tsubasa_keccak_squeeze(&ctx, out, out_len);
    }
    tsubasa_secure_zero(&ctx, sizeof(ctx));
}

void tsubasa_shake256(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
    tsubasa_keccak_ctx ctx;
    tsubasa_keccak_init(&ctx, 136);
    if (in_len > 0) {
        tsubasa_keccak_absorb(&ctx, in, in_len);
    }
    tsubasa_keccak_finalize(&ctx, 0x1FU);
    if (out_len > 0) {
        tsubasa_keccak_squeeze(&ctx, out, out_len);
    }
    tsubasa_secure_zero(&ctx, sizeof(ctx));
}
