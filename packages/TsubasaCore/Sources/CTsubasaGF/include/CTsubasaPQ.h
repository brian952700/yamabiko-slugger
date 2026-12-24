// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#ifndef CTSUBASA_PQ_H
#define CTSUBASA_PQ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TSUBASA_MLKEM768_SEED_SIZE 64
#define TSUBASA_MLKEM768_EK_SIZE   1184
#define TSUBASA_MLKEM768_DK_SIZE   2400
#define TSUBASA_MLKEM768_CT_SIZE   1088
#define TSUBASA_MLKEM768_SS_SIZE   32

/// Constant-time memory zeroization (uses `memset_s` on Apple platforms).
void tsubasa_secure_zero(void *ptr, size_t len);

/// One-shot FIPS 202 SHA3-256 (32-byte digest).
void tsubasa_sha3_256(const uint8_t *in, size_t in_len, uint8_t out[32]);

/// One-shot FIPS 202 SHA3-512 (64-byte digest).
void tsubasa_sha3_512(const uint8_t *in, size_t in_len, uint8_t out[64]);

/// One-shot FIPS 202 SHAKE128 XOF.
void tsubasa_shake128(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len);

/// One-shot FIPS 202 SHAKE256 XOF.
void tsubasa_shake256(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len);

/// FIPS 203 ML-KEM-768 deterministic KeyGen from 64-byte seed `d[32] || z[32]`.
/// Outputs 1184-byte encapsulation key `ek` and 2400-byte FIPS 203 expanded decapsulation key `dk`.
void tsubasa_mlkem768_keygen_derand(
    const uint8_t seed[TSUBASA_MLKEM768_SEED_SIZE],
    uint8_t ek_out[TSUBASA_MLKEM768_EK_SIZE],
    uint8_t dk_out[TSUBASA_MLKEM768_DK_SIZE]
);

/// Validates an encapsulation key per FIPS 203 §7.2 (`ByteDecode_12` modulus check `< 3329`).
/// Returns 0 if valid, -1 if invalid.
int tsubasa_mlkem768_validate_ek(const uint8_t ek[TSUBASA_MLKEM768_EK_SIZE]);

/// FIPS 203 ML-KEM-768 deterministic Encaps from `ek` and 32-byte randomness `m`.
/// Returns 0 on success, -1 if `ek` fails FIPS 203 §7.2 modulus validation.
int tsubasa_mlkem768_encaps_derand(
    const uint8_t ek[TSUBASA_MLKEM768_EK_SIZE],
    const uint8_t m[32],
    uint8_t ct_out[TSUBASA_MLKEM768_CT_SIZE],
    uint8_t ss_out[TSUBASA_MLKEM768_SS_SIZE]
);

/// FIPS 203 ML-KEM-768 constant-time Decaps with implicit rejection.
/// Returns 0 on success.
int tsubasa_mlkem768_decaps(
    const uint8_t dk[TSUBASA_MLKEM768_DK_SIZE],
    const uint8_t ct[TSUBASA_MLKEM768_CT_SIZE],
    uint8_t ss_out[TSUBASA_MLKEM768_SS_SIZE]
);

#ifdef __cplusplus
}
#endif

#endif /* CTSUBASA_PQ_H */
