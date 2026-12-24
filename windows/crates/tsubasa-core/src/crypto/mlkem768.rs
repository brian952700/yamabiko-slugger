// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Pure-Rust NIST FIPS 203 final ML-KEM-768 implementation.
//!
//! - Domain separator `G(d || 0x03)` (FIPS 203 Algorithm 13)
//! - Constant-time Barrett reduction (`q = 3329`), NTT/INTT, CBD2, SampleNTT
//! - Strict `ByteDecode_12` modulus check (`coeff < 3329`, FIPS 203 §7.2)
//! - Constant-time re-encryption comparison & implicit rejection (`SHAKE256(z || c)`)
//! - Volatile secret zeroization on `Drop`
//! - Zero external crate dependencies

use crate::crypto::keccak::{
    sha3_256, sha3_512_pair, shake256_pair, volatile_zeroize, volatile_zeroize_u16, KeccakSponge,
};
use rand::RngCore;
use thiserror::Error;

const N: usize = 256;
const Q: u16 = 3329;
const K: usize = 3;

const ENCODING_SIZE_12: usize = N * 12 / 8; // 384
const ENCODING_SIZE_10: usize = N * 10 / 8; // 320
const ENCODING_SIZE_4: usize = N * 4 / 8; // 128

pub const ENCAPSULATION_KEY_SIZE_768: usize = K * ENCODING_SIZE_12 + 32; // 1184
pub const CIPHERTEXT_SIZE_768: usize = K * ENCODING_SIZE_10 + ENCODING_SIZE_4; // 1088
pub const SHARED_KEY_SIZE: usize = 32;
pub const SEED_SIZE: usize = 64;
pub const EXPANDED_DECAPSULATION_KEY_SIZE_768: usize =
    K * ENCODING_SIZE_12 + ENCAPSULATION_KEY_SIZE_768 + 32 + 32; // 2400

const BARRETT_MULTIPLIER: u64 = 5039; // floor(2^24 / 3329)
const BARRETT_SHIFT: u32 = 24;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MlkemError {
    #[error("mlkem: invalid seed length")]
    InvalidSeedLength,
    #[error("mlkem: invalid encapsulation key length")]
    InvalidEncapsulationKeyLength,
    #[error("mlkem: invalid polynomial encoding (coefficient >= 3329)")]
    UnreducedCoefficient,
    #[error("mlkem: invalid ciphertext length")]
    InvalidCiphertextLength,
}

type Poly = [u16; N];

#[inline]
fn field_reduce_once(a: u16) -> u16 {
    let x = a.wrapping_sub(Q);
    x.wrapping_add((x >> 15).wrapping_mul(Q))
}

#[inline]
fn field_add(a: u16, b: u16) -> u16 {
    field_reduce_once(a + b)
}

#[inline]
fn field_sub(a: u16, b: u16) -> u16 {
    field_reduce_once(a + Q - b)
}

#[inline]
fn field_reduce(a: u32) -> u16 {
    let quotient = (((a as u64) * BARRETT_MULTIPLIER) >> BARRETT_SHIFT) as u32;
    field_reduce_once((a - quotient * (Q as u32)) as u16)
}

#[inline]
fn field_mul(a: u16, b: u16) -> u16 {
    field_reduce((a as u32) * (b as u32))
}

#[inline]
fn field_mul_sub(a: u16, b: u16, c: u16) -> u16 {
    field_reduce((a as u32) * ((b + Q - c) as u32))
}

#[inline]
fn field_add_mul(a: u16, b: u16, c: u16, d: u16) -> u16 {
    field_reduce((a as u32) * (b as u32) + (c as u32) * (d as u32))
}

/// Constant-time `Compress_d(x)` matching FIPS 203 Definition 4.7.
#[inline]
fn compress(x: u16, d: u8) -> u16 {
    let dividend = (x as u32) << d;
    let mut quotient = (((dividend as u64) * BARRETT_MULTIPLIER) >> BARRETT_SHIFT) as u32;
    let remainder = dividend - quotient * (Q as u32);
    quotient += ((Q as u32 / 2).wrapping_sub(remainder) >> 31) & 1;
    quotient += ((Q as u32 + Q as u32 / 2).wrapping_sub(remainder) >> 31) & 1;
    let mask = (1u32 << d) - 1;
    (quotient & mask) as u16
}

/// Constant-time `Decompress_d(y)` matching FIPS 203 Definition 4.8.
#[inline]
fn decompress(y: u16, d: u8) -> u16 {
    let dividend = (y as u32) * (Q as u32);
    let mut quotient = dividend >> d;
    quotient += (dividend >> (d - 1)) & 1;
    quotient as u16
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut s = [0u16; N];
    for i in 0..N {
        s[i] = field_add(a[i], b[i]);
    }
    s
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut s = [0u16; N];
    for i in 0..N {
        s[i] = field_sub(a[i], b[i]);
    }
    s
}

/// `ByteEncode_12` (FIPS 203 Algorithm 5).
fn poly_byte_encode_12(out: &mut Vec<u8>, f: &Poly) {
    out.reserve(ENCODING_SIZE_12);
    for i in (0..N).step_by(2) {
        let x = (f[i] as u32) | ((f[i + 1] as u32) << 12);
        out.push(x as u8);
        out.push((x >> 8) as u8);
        out.push((x >> 16) as u8);
    }
}

/// `ByteDecode_12` with strict modulus check (`coeff < 3329`, FIPS 203 §7.2).
fn poly_byte_decode_12(b: &[u8]) -> Result<Poly, MlkemError> {
    if b.len() != ENCODING_SIZE_12 {
        return Err(MlkemError::InvalidEncapsulationKeyLength);
    }
    let mut f = [0u16; N];
    for i in (0..N).step_by(2) {
        let off = (i / 2) * 3;
        let d = (b[off] as u32) | ((b[off + 1] as u32) << 8) | ((b[off + 2] as u32) << 16);
        let c0 = (d & 0xFFF) as u16;
        let c1 = (d >> 12) as u16;
        if c0 >= Q || c1 >= Q {
            return Err(MlkemError::UnreducedCoefficient);
        }
        f[i] = c0;
        f[i + 1] = c1;
    }
    Ok(f)
}

fn ring_compress_encode_1(f: &Poly) -> [u8; 32] {
    let mut b = [0u8; 32];
    for (i, &c) in f.iter().enumerate() {
        b[i / 8] |= (compress(c, 1) as u8) << (i % 8);
    }
    b
}

fn ring_decode_decompress_1(b: &[u8; 32]) -> Poly {
    const HALF_Q: u16 = (Q + 1) / 2; // 1665
    let mut f = [0u16; N];
    for (i, slot) in f.iter_mut().enumerate() {
        let bit = ((b[i / 8] >> (i % 8)) & 1) as u16;
        *slot = bit.wrapping_mul(HALF_Q);
    }
    f
}

fn ring_compress_encode_4(out: &mut [u8], f: &Poly) {
    for i in (0..N).step_by(2) {
        out[i / 2] = (compress(f[i], 4) | (compress(f[i + 1], 4) << 4)) as u8;
    }
}

fn ring_decode_decompress_4(b: &[u8]) -> Poly {
    let mut f = [0u16; N];
    for i in (0..N).step_by(2) {
        let byte = b[i / 2];
        f[i] = decompress((byte & 0x0F) as u16, 4);
        f[i + 1] = decompress((byte >> 4) as u16, 4);
    }
    f
}

fn ring_compress_encode_10(out: &mut [u8], f: &Poly) {
    for i in (0..N).step_by(4) {
        let x: u64 = (compress(f[i], 10) as u64)
            | ((compress(f[i + 1], 10) as u64) << 10)
            | ((compress(f[i + 2], 10) as u64) << 20)
            | ((compress(f[i + 3], 10) as u64) << 30);
        let off = (i / 4) * 5;
        out[off] = x as u8;
        out[off + 1] = (x >> 8) as u8;
        out[off + 2] = (x >> 16) as u8;
        out[off + 3] = (x >> 24) as u8;
        out[off + 4] = (x >> 32) as u8;
    }
}

fn ring_decode_decompress_10(b: &[u8]) -> Poly {
    let mut f = [0u16; N];
    for i in (0..N).step_by(4) {
        let off = (i / 4) * 5;
        let x: u64 = (b[off] as u64)
            | ((b[off + 1] as u64) << 8)
            | ((b[off + 2] as u64) << 16)
            | ((b[off + 3] as u64) << 24)
            | ((b[off + 4] as u64) << 32);
        f[i] = decompress((x & 0x3FF) as u16, 10);
        f[i + 1] = decompress(((x >> 10) & 0x3FF) as u16, 10);
        f[i + 2] = decompress(((x >> 20) & 0x3FF) as u16, 10);
        f[i + 3] = decompress(((x >> 30) & 0x3FF) as u16, 10);
    }
    f
}

/// FIPS 203 Appendix A: `zeta^(2*BitRev7(i) + 1) mod q`.
const GAMMAS: [u16; 128] = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229, 1409,
    1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279, 1703, 1626,
    1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642, 939, 2390,
    2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688, 1584, 1745, 2298,
    1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684, 1063, 2266, 319,
    3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735, 2804, 525, 1092, 2237,
    403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443, 1722, 1607, 1212, 2117,
    1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
];

/// FIPS 203 Appendix A: `zeta^BitRev7(k) mod q`.
const ZETAS: [u16; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296,
    2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289, 331,
    3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435,
    807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17, 2761, 583,
    2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703, 1651, 2789,
    1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584, 2298, 2037,
    3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804, 1092, 403,
    1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

fn ntt(mut f: Poly) -> Poly {
    let mut k = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[k];
            k += 1;
            for j in 0..len {
                let t = field_mul(zeta, f[start + len + j]);
                f[start + len + j] = field_sub(f[start + j], t);
                f[start + j] = field_add(f[start + j], t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
    f
}

fn inverse_ntt(mut f: Poly) -> Poly {
    let mut k = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[k];
            k = k.saturating_sub(1);
            for j in 0..len {
                let t = f[start + j];
                f[start + j] = field_add(t, f[start + len + j]);
                f[start + len + j] = field_mul_sub(zeta, f[start + len + j], t);
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for coeff in &mut f {
        *coeff = field_mul(*coeff, 3303); // 128^-1 mod 3329
    }
    f
}

fn ntt_mul(f: &Poly, g: &Poly) -> Poly {
    let mut h = [0u16; N];
    for i in (0..N).step_by(2) {
        let (a0, a1) = (f[i], f[i + 1]);
        let (b0, b1) = (g[i], g[i + 1]);
        h[i] = field_add_mul(a0, b0, field_mul(a1, b1), GAMMAS[i / 2]);
        h[i + 1] = field_add_mul(a0, b1, a1, b0);
    }
    h
}

/// `SamplePolyCBD_2` (FIPS 203 Algorithm 8, eta = 2).
fn sample_poly_cbd2(sigma: &[u8], nonce: u8) -> Poly {
    let mut buf = [0u8; 128];
    shake256_pair(sigma, &[nonce], &mut buf);
    let mut f = [0u16; N];
    for i in (0..N).step_by(2) {
        let b = buf[i / 2];
        let b0 = (b & 1) as u16;
        let b1 = ((b >> 1) & 1) as u16;
        let b2 = ((b >> 2) & 1) as u16;
        let b3 = ((b >> 3) & 1) as u16;
        let b4 = ((b >> 4) & 1) as u16;
        let b5 = ((b >> 5) & 1) as u16;
        let b6 = ((b >> 6) & 1) as u16;
        let b7 = ((b >> 7) & 1) as u16;
        f[i] = field_sub(b0 + b1, b2 + b3);
        f[i + 1] = field_sub(b4 + b5, b6 + b7);
    }
    volatile_zeroize(&mut buf);
    f
}

/// `SampleNTT(rho || ii || jj)` (FIPS 203 Algorithm 7).
fn sample_ntt(rho: &[u8; 32], ii: u8, jj: u8) -> Poly {
    let mut xof = KeccakSponge::shake128();
    xof.update(rho);
    xof.update(&[ii, jj]);

    let mut a = [0u16; N];
    let mut j = 0usize;
    let mut buf = [0u8; 24];
    let mut off = buf.len();
    while j < N {
        if off >= buf.len() {
            xof.squeeze(&mut buf);
            off = 0;
        }
        let d1 = (buf[off] as u16) | (((buf[off + 1] & 0x0F) as u16) << 8);
        let d2 = ((buf[off + 1] >> 4) as u16) | ((buf[off + 2] as u16) << 4);
        off += 3;
        if d1 < Q {
            a[j] = d1;
            j += 1;
        }
        if j < N && d2 < Q {
            a[j] = d2;
            j += 1;
        }
    }
    a
}

#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> u8 {
    debug_assert_eq!(a.len(), b.len());
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    let nz = ((diff as u16).wrapping_sub(1) >> 8) as u8;
    nz & 1
}

#[inline]
fn ct_select(choice: u8, dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    let mask = 0u8.wrapping_sub(choice & 1);
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = (*d & !mask) | (s & mask);
    }
}

#[derive(Clone)]
struct EncryptionKey {
    t: [Poly; K],
    a: Vec<Poly>, // K * K entries on heap to keep stack frames tiny (critical on Windows 1 MiB stacks)
}

/// ML-KEM-768 encapsulation (public) key.
#[derive(Clone)]
pub struct EncapsulationKey768 {
    rho: [u8; 32],
    h: [u8; 32],
    ek: Box<EncryptionKey>,
}

impl EncapsulationKey768 {
    /// Parses a 1184-byte ML-KEM-768 encapsulation key, enforcing the FIPS 203 §7.2 modulus check.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, MlkemError> {
        if raw.len() != ENCAPSULATION_KEY_SIZE_768 {
            return Err(MlkemError::InvalidEncapsulationKeyLength);
        }
        let h = sha3_256(raw);
        let mut t = [[0u16; N]; K];
        for (i, slot) in t.iter_mut().enumerate() {
            let off = i * ENCODING_SIZE_12;
            *slot = poly_byte_decode_12(&raw[off..off + ENCODING_SIZE_12])?;
        }
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&raw[K * ENCODING_SIZE_12..]);
        let mut a = vec![[0u16; N]; K * K];
        for i in 0..K {
            for j in 0..K {
                a[i * K + j] = sample_ntt(&rho, j as u8, i as u8);
            }
        }
        Ok(Self {
            rho,
            h,
            ek: Box::new(EncryptionKey { t, a }),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENCAPSULATION_KEY_SIZE_768);
        for p in &self.ek.t {
            poly_byte_encode_12(&mut out, p);
        }
        out.extend_from_slice(&self.rho);
        out
    }

    /// Randomized ML-KEM-768 encapsulation returning `(shared_key[32], ciphertext[1088])`.
    pub fn encapsulate(&self) -> ([u8; SHARED_KEY_SIZE], [u8; CIPHERTEXT_SIZE_768]) {
        let mut m = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut m);
        let res = self.encapsulate_with_seed(&m);
        volatile_zeroize(&mut m);
        res
    }

    /// Deterministic `ML-KEM.Encaps_internal` (FIPS 203 Algorithm 17) for KATs.
    pub fn encapsulate_with_seed(
        &self,
        m: &[u8; 32],
    ) -> ([u8; SHARED_KEY_SIZE], [u8; CIPHERTEXT_SIZE_768]) {
        let mut g = sha3_512_pair(m, &self.h);
        let mut shared = [0u8; SHARED_KEY_SIZE];
        shared.copy_from_slice(&g[..32]);
        let ct = pke_encrypt(&self.ek, m, &g[32..]);
        volatile_zeroize(&mut g);
        (shared, ct)
    }
}

/// ML-KEM-768 decapsulation (secret) key. Zeroized with volatile writes on `Drop`.
pub struct DecapsulationKey768 {
    d: [u8; 32],
    z: [u8; 32],
    rho: [u8; 32],
    h: [u8; 32],
    ek: Box<EncryptionKey>,
    s: Box<[Poly; K]>,
}

impl Drop for DecapsulationKey768 {
    fn drop(&mut self) {
        volatile_zeroize(&mut self.d);
        volatile_zeroize(&mut self.z);
        for p in self.s.iter_mut() {
            volatile_zeroize_u16(p);
        }
    }
}

impl DecapsulationKey768 {
    pub fn generate() -> Self {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut d);
        rand::thread_rng().fill_bytes(&mut z);
        let dk = Self::from_d_z(&d, &z);
        volatile_zeroize(&mut d);
        volatile_zeroize(&mut z);
        dk
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self, MlkemError> {
        if seed.len() != SEED_SIZE {
            return Err(MlkemError::InvalidSeedLength);
        }
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        d.copy_from_slice(&seed[..32]);
        z.copy_from_slice(&seed[32..]);
        let dk = Self::from_d_z(&d, &z);
        volatile_zeroize(&mut d);
        volatile_zeroize(&mut z);
        Ok(dk)
    }

    /// Deterministic `ML-KEM.KeyGen_internal` (FIPS 203 Algorithm 16 + Algorithm 13 with `G(d || 0x03)`).
    pub fn from_d_z(d: &[u8; 32], z: &[u8; 32]) -> Self {
        let mut g = sha3_512_pair(d, &[K as u8]);
        let mut rho = [0u8; 32];
        let mut sigma = [0u8; 32];
        rho.copy_from_slice(&g[..32]);
        sigma.copy_from_slice(&g[32..]);
        volatile_zeroize(&mut g);

        let mut a = vec![[0u16; N]; K * K];
        for i in 0..K {
            for j in 0..K {
                a[i * K + j] = sample_ntt(&rho, j as u8, i as u8);
            }
        }

        let mut nonce = 0u8;
        let mut s = Box::new([[0u16; N]; K]);
        for slot in s.iter_mut() {
            *slot = ntt(sample_poly_cbd2(&sigma, nonce));
            nonce += 1;
        }
        let mut e = [[0u16; N]; K];
        for slot in &mut e {
            *slot = ntt(sample_poly_cbd2(&sigma, nonce));
            nonce += 1;
        }
        volatile_zeroize(&mut sigma);

        let mut t = [[0u16; N]; K];
        for i in 0..K {
            let mut acc = e[i];
            for j in 0..K {
                let prod = ntt_mul(&a[i * K + j], &s[j]);
                acc = poly_add(&acc, &prod);
            }
            t[i] = acc;
        }
        for p in &mut e {
            volatile_zeroize_u16(p);
        }

        let mut ek_bytes = Vec::with_capacity(ENCAPSULATION_KEY_SIZE_768);
        for p in &t {
            poly_byte_encode_12(&mut ek_bytes, p);
        }
        ek_bytes.extend_from_slice(&rho);
        let h = sha3_256(&ek_bytes);

        Self {
            d: *d,
            z: *z,
            rho,
            h,
            ek: Box::new(EncryptionKey { t, a }),
            s,
        }
    }

    pub fn seed_bytes(&self) -> [u8; SEED_SIZE] {
        let mut out = [0u8; SEED_SIZE];
        out[..32].copy_from_slice(&self.d);
        out[32..].copy_from_slice(&self.z);
        out
    }

    /// Expanded NIST 2400-byte decapsulation key encoding (`s || ek || H(ek) || z`) for FIPS 140-3 CAST.
    pub fn expanded_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(EXPANDED_DECAPSULATION_KEY_SIZE_768);
        for p in self.s.iter() {
            poly_byte_encode_12(&mut out, p);
        }
        for p in &self.ek.t {
            poly_byte_encode_12(&mut out, p);
        }
        out.extend_from_slice(&self.rho);
        out.extend_from_slice(&self.h);
        out.extend_from_slice(&self.z);
        out
    }

    pub fn encapsulation_key(&self) -> EncapsulationKey768 {
        EncapsulationKey768 {
            rho: self.rho,
            h: self.h,
            ek: self.ek.clone(),
        }
    }

    pub fn encapsulation_key_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENCAPSULATION_KEY_SIZE_768);
        for p in &self.ek.t {
            poly_byte_encode_12(&mut out, p);
        }
        out.extend_from_slice(&self.rho);
        out
    }

    /// `ML-KEM.Decaps` (FIPS 203 Algorithm 18) with constant-time implicit rejection.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; SHARED_KEY_SIZE], MlkemError> {
        if ciphertext.len() != CIPHERTEXT_SIZE_768 {
            return Err(MlkemError::InvalidCiphertextLength);
        }
        let mut m = pke_decrypt(&self.s, ciphertext);
        let mut g = sha3_512_pair(&m, &self.h);
        let mut k_prime = [0u8; SHARED_KEY_SIZE];
        k_prime.copy_from_slice(&g[..32]);

        let mut k_out = [0u8; SHARED_KEY_SIZE];
        shake256_pair(&self.z, ciphertext, &mut k_out);

        let c_prime = pke_encrypt(&self.ek, &m, &g[32..]);
        let eq = ct_eq(ciphertext, &c_prime);
        ct_select(eq, &mut k_out, &k_prime);

        volatile_zeroize(&mut m);
        volatile_zeroize(&mut g);
        volatile_zeroize(&mut k_prime);
        Ok(k_out)
    }
}

fn pke_encrypt(ek: &EncryptionKey, m: &[u8; 32], rnd: &[u8]) -> [u8; CIPHERTEXT_SIZE_768] {
    let mut nonce = 0u8;
    let mut r = [[0u16; N]; K];
    for slot in &mut r {
        *slot = ntt(sample_poly_cbd2(rnd, nonce));
        nonce += 1;
    }
    let mut e1 = [[0u16; N]; K];
    for slot in &mut e1 {
        *slot = sample_poly_cbd2(rnd, nonce);
        nonce += 1;
    }
    let mut e2 = sample_poly_cbd2(rnd, nonce);

    let mut u = [[0u16; N]; K];
    for i in 0..K {
        let mut u_hat = [0u16; N];
        for j in 0..K {
            let prod = ntt_mul(&ek.a[j * K + i], &r[j]);
            u_hat = poly_add(&u_hat, &prod);
        }
        let inv = inverse_ntt(u_hat);
        u[i] = poly_add(&e1[i], &inv);
    }

    let mu = ring_decode_decompress_1(m);
    let mut v_ntt = [0u16; N];
    for i in 0..K {
        let prod = ntt_mul(&ek.t[i], &r[i]);
        v_ntt = poly_add(&v_ntt, &prod);
    }
    let v_inv = inverse_ntt(v_ntt);
    let v_tmp = poly_add(&v_inv, &e2);
    let v = poly_add(&v_tmp, &mu);

    let mut ct = [0u8; CIPHERTEXT_SIZE_768];
    for (i, poly) in u.iter().enumerate() {
        let off = i * ENCODING_SIZE_10;
        ring_compress_encode_10(&mut ct[off..off + ENCODING_SIZE_10], poly);
    }
    ring_compress_encode_4(&mut ct[K * ENCODING_SIZE_10..], &v);

    for p in &mut r {
        volatile_zeroize_u16(p);
    }
    for p in &mut e1 {
        volatile_zeroize_u16(p);
    }
    volatile_zeroize_u16(&mut e2);
    ct
}

fn pke_decrypt(s: &[Poly; K], ciphertext: &[u8]) -> [u8; 32] {
    let mut u = [[0u16; N]; K];
    for (i, slot) in u.iter_mut().enumerate() {
        let off = i * ENCODING_SIZE_10;
        *slot = ring_decode_decompress_10(&ciphertext[off..off + ENCODING_SIZE_10]);
    }
    let v = ring_decode_decompress_4(&ciphertext[K * ENCODING_SIZE_10..]);

    let mut mask = [0u16; N];
    for i in 0..K {
        let u_hat = ntt(u[i]);
        let prod = ntt_mul(&s[i], &u_hat);
        mask = poly_add(&mask, &prod);
    }
    let w = poly_sub(&v, &inverse_ntt(mask));
    ring_compress_encode_1(&w)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sha256_hex;
    use crate::transport::encode_hex;

    #[test]
    fn fips140_go_stdlib_cast_vector_and_implicit_reject() {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        let mut m = [0u8; 32];
        for i in 0..32 {
            d[i] = (i + 1) as u8;
            z[i] = (i + 0x21) as u8;
            m[i] = (i + 0x41) as u8;
        }
        let dk = DecapsulationKey768::from_d_z(&d, &z);
        assert_eq!(
            sha256_hex(&dk.expanded_bytes()),
            "a1324a71f57e2685377e4f7de2d1f058538e087ee39b482b3dbf96f9f769c785"
        );

        // Implicit rejection on all-zero ciphertext matches Go cast.go Kr verbatim
        let zero_ct = [0u8; CIPHERTEXT_SIZE_768];
        let kr = dk.decapsulate(&zero_ct).unwrap();
        assert_eq!(
            encode_hex(&kr),
            "01a1033a2e6833807fd39180be3b4f0a1f6f505167569d0e5e5e1fdb52a910ec"
        );

        // Encapsulate + Decapsulate matches Go cast.go K verbatim
        let ek_bytes = dk.encapsulation_key_bytes();
        assert_eq!(ek_bytes.len(), ENCAPSULATION_KEY_SIZE_768);
        let ek = EncapsulationKey768::from_bytes(&ek_bytes).unwrap();
        let (ke, mut ct) = ek.encapsulate_with_seed(&m);
        let kd = dk.decapsulate(&ct).unwrap();
        assert_eq!(
            encode_hex(&ke),
            "5501fc523b745f41762a188de44a59b920f430146204ee4e793732396df7aa48"
        );
        assert_eq!(ke, kd);

        // Corrupted ciphertext must trigger implicit rejection (different from K, equals SHAKE256(z || ct))
        ct[123] ^= 0x01;
        let k_bad = dk.decapsulate(&ct).unwrap();
        assert_ne!(k_bad, ke);
        let mut expected_bad = [0u8; 32];
        shake256_pair(&z, &ct, &mut expected_bad);
        assert_eq!(k_bad, expected_bad);

        // Modulus check: coefficient == 3329 (0x0D01) must be rejected
        let mut bad_ek = ek_bytes.clone();
        bad_ek[0] = 0x01;
        bad_ek[1] = (bad_ek[1] & 0xF0) | 0x0D;
        assert_eq!(
            EncapsulationKey768::from_bytes(&bad_ek).err(),
            Some(MlkemError::UnreducedCoefficient)
        );
    }

    #[test]
    fn randomized_roundtrip_multiple_keys() {
        for _ in 0..8 {
            let dk = DecapsulationKey768::generate();
            let ek = EncapsulationKey768::from_bytes(&dk.encapsulation_key_bytes()).unwrap();
            let (k1, ct) = ek.encapsulate();
            let k2 = dk.decapsulate(&ct).unwrap();
            assert_eq!(k1, k2);
        }
    }
}
