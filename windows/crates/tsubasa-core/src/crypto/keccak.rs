// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Pure-Rust FIPS 202 Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, and SHAKE256.
//!
//! Zero external crate dependencies; secret sponge state is volatile-zeroized on `Drop`.

use core::ptr::write_volatile;
use std::sync::atomic::{compiler_fence, Ordering};

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

#[inline]
pub(crate) fn volatile_zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an initialized `u8`.
        unsafe { write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
pub(crate) fn volatile_zeroize_u16(buf: &mut [u16]) {
    for v in buf.iter_mut() {
        // SAFETY: `v` is a valid mutable reference to an initialized `u16`.
        unsafe { write_volatile(v, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
fn volatile_zeroize_u64(buf: &mut [u64]) {
    for v in buf.iter_mut() {
        // SAFETY: `v` is a valid mutable reference to an initialized `u64`.
        unsafe { write_volatile(v, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Keccak-f[1600] permutation on 25 little-endian 64-bit lanes.
pub fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &RC {
        // Theta
        let mut bc = [0u64; 5];
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }

        // Rho and Pi
        let mut t = st[1];
        for i in 0..24 {
            let j = PILN[i];
            bc[0] = st[j];
            st[j] = t.rotate_left(ROTC[i]);
            t = bc[0];
        }

        // Chi
        for j in (0..25).step_by(5) {
            for i in 0..5 {
                bc[i] = st[j + i];
            }
            for i in 0..5 {
                st[j + i] ^= (!bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }

        // Iota
        st[0] ^= rc;
    }
}

/// Generic FIPS 202 Keccak sponge supporting incremental absorb and XOF squeeze.
pub struct KeccakSponge {
    state: [u64; 25],
    rate: usize,
    domain: u8,
    pos: usize,
    squeezing: bool,
}

impl Drop for KeccakSponge {
    fn drop(&mut self) {
        volatile_zeroize_u64(&mut self.state);
    }
}

impl KeccakSponge {
    pub fn sha3_256() -> Self {
        Self::new(136, 0x06)
    }

    pub fn sha3_512() -> Self {
        Self::new(72, 0x06)
    }

    pub fn shake128() -> Self {
        Self::new(168, 0x1F)
    }

    pub fn shake256() -> Self {
        Self::new(136, 0x1F)
    }

    fn new(rate: usize, domain: u8) -> Self {
        debug_assert!(rate <= 200 && rate % 8 == 0);
        Self {
            state: [0u64; 25],
            rate,
            domain,
            pos: 0,
            squeezing: false,
        }
    }

    #[inline]
    fn xor_byte(&mut self, idx: usize, byte: u8) {
        self.state[idx / 8] ^= (byte as u64) << ((idx % 8) * 8);
    }

    #[inline]
    fn get_byte(&self, idx: usize) -> u8 {
        ((self.state[idx / 8] >> ((idx % 8) * 8)) & 0xFF) as u8
    }

    pub fn update(&mut self, mut input: &[u8]) {
        debug_assert!(!self.squeezing, "cannot absorb after squeezing");
        while !input.is_empty() {
            if self.pos == 0 && input.len() >= self.rate {
                for i in 0..(self.rate / 8) {
                    let off = i * 8;
                    let lane = u64::from_le_bytes([
                        input[off],
                        input[off + 1],
                        input[off + 2],
                        input[off + 3],
                        input[off + 4],
                        input[off + 5],
                        input[off + 6],
                        input[off + 7],
                    ]);
                    self.state[i] ^= lane;
                }
                keccak_f1600(&mut self.state);
                input = &input[self.rate..];
            } else {
                let take = (self.rate - self.pos).min(input.len());
                for &b in &input[..take] {
                    self.xor_byte(self.pos, b);
                    self.pos += 1;
                }
                input = &input[take..];
                if self.pos == self.rate {
                    keccak_f1600(&mut self.state);
                    self.pos = 0;
                }
            }
        }
    }

    fn finish_absorb(&mut self) {
        if !self.squeezing {
            self.xor_byte(self.pos, self.domain);
            self.xor_byte(self.rate - 1, 0x80);
            keccak_f1600(&mut self.state);
            self.pos = 0;
            self.squeezing = true;
        }
    }

    pub fn squeeze(&mut self, mut out: &mut [u8]) {
        self.finish_absorb();
        while !out.is_empty() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            if self.pos == 0 && out.len() >= self.rate {
                for i in 0..(self.rate / 8) {
                    let off = i * 8;
                    out[off..off + 8].copy_from_slice(&self.state[i].to_le_bytes());
                }
                out = &mut out[self.rate..];
                self.pos = self.rate;
            } else {
                let take = (self.rate - self.pos).min(out.len());
                for slot in &mut out[..take] {
                    *slot = self.get_byte(self.pos);
                    self.pos += 1;
                }
                out = &mut out[take..];
            }
        }
    }
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut sp = KeccakSponge::sha3_256();
    sp.update(data);
    let mut out = [0u8; 32];
    sp.squeeze(&mut out);
    out
}

pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut sp = KeccakSponge::sha3_512();
    sp.update(data);
    let mut out = [0u8; 64];
    sp.squeeze(&mut out);
    out
}

pub fn sha3_512_pair(a: &[u8], b: &[u8]) -> [u8; 64] {
    let mut sp = KeccakSponge::sha3_512();
    sp.update(a);
    sp.update(b);
    let mut out = [0u8; 64];
    sp.squeeze(&mut out);
    out
}

pub fn shake128(data: &[u8], out: &mut [u8]) {
    let mut sp = KeccakSponge::shake128();
    sp.update(data);
    sp.squeeze(out);
}

pub fn shake256(data: &[u8], out: &mut [u8]) {
    let mut sp = KeccakSponge::shake256();
    sp.update(data);
    sp.squeeze(out);
}

pub fn shake256_pair(a: &[u8], b: &[u8], out: &mut [u8]) {
    let mut sp = KeccakSponge::shake256();
    sp.update(a);
    sp.update(b);
    sp.squeeze(out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::encode_hex;

    #[test]
    fn fips202_known_answer_vectors() {
        // Empty input NIST FIPS 202 vectors
        assert_eq!(
            encode_hex(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            encode_hex(&sha3_512(b"")),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        // "abc"
        assert_eq!(
            encode_hex(&sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            encode_hex(&sha3_512(b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        // Multi-rate-block input (200 bytes of 0xA3)
        let long = [0xA3u8; 200];
        assert_eq!(
            encode_hex(&sha3_256(&long)),
            "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"
        );
        assert_eq!(
            encode_hex(&sha3_512(&long)),
            "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca81b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00"
        );

        // SHAKE128 / SHAKE256 empty (32 bytes) + streaming multi-block squeeze
        let mut s128 = [0u8; 32];
        shake128(b"", &mut s128);
        assert_eq!(
            encode_hex(&s128),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        let mut s256 = [0u8; 32];
        shake256(b"", &mut s256);
        assert_eq!(
            encode_hex(&s256),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );

        // Streaming chunked absorb/squeeze must equal one-shot across multiple rate boundaries.
        let mut big1 = vec![0u8; 400];
        shake128(&long, &mut big1);
        let mut sp = KeccakSponge::shake128();
        sp.update(&long[..17]);
        sp.update(&long[17..168]);
        sp.update(&long[168..]);
        let mut big2 = vec![0u8; 400];
        sp.squeeze(&mut big2[..24]);
        sp.squeeze(&mut big2[24..199]);
        sp.squeeze(&mut big2[199..]);
        assert_eq!(big1, big2);
    }
}
