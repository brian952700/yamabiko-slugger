// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Post-handshake QUIC short-header data shaper (`shortheader.go`).
//!
//! Asymmetric overhead:
//! - Client -> Server: `9` bytes (`[0x40 | rand6][ConnID: 8][masked(sid||ctr): 12][ct...]`)
//! - Server -> Client: `1` byte (`[0x40 | rand6][masked(sid||ctr): 12][ct...]`)

use crate::mimic::{MimicError, WireShaper};
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Block};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;

pub const CONN_ID_LEN: usize = 8;
pub const DATA_OVERHEAD_CLIENT: usize = 1 + CONN_ID_LEN; // 9
pub const DATA_OVERHEAD_SERVER: usize = 1;
const SHORT_HDR_INNER: usize = 12;
const SHORT_SAMPLE: usize = 16;

fn expand_aes128(psk: &[u8], label: &[u8]) -> Aes128 {
    let hk = Hkdf::<Sha256>::from_prk(psk).expect("valid 32-byte PSK");
    let mut k = [0u8; 16];
    hk.expand(label, &mut k).expect("HKDF expand 16B");
    Aes128::new_from_slice(&k).expect("AES-128 key")
}

/// Computes the 8-byte QUIC connection ID for `(sid, path)` under `psk` (`mimic.ConnID`).
pub fn conn_id(psk: &[u8], sid: u32, path: u8) -> [u8; CONN_ID_LEN] {
    let cid_cipher = expand_aes128(psk, b"tsubasa quic data cid v1");
    let mut block = [0u8; 16];
    block[0..4].copy_from_slice(&sid.to_be_bytes());
    block[4] = path & 0x7f;
    cid_cipher.encrypt_block(Block::from_mut_slice(&mut block));
    let mut out = [0u8; CONN_ID_LEN];
    out.copy_from_slice(&block[..CONN_ID_LEN]);
    out
}

pub struct MimicDataShaper {
    hp: Aes128,
    cid: Aes128,
    is_client: bool,
}

impl MimicDataShaper {
    pub fn new(psk: &[u8], is_client: bool) -> Self {
        Self {
            hp: expand_aes128(psk, b"tsubasa quic data hp v1"),
            cid: expand_aes128(psk, b"tsubasa quic data cid v1"),
            is_client,
        }
    }

    fn conn_id_from_hdr(&self, hdr: &[u8]) -> [u8; CONN_ID_LEN] {
        let mut block = [0u8; 16];
        block[0..4].copy_from_slice(&hdr[0..4]);
        block[4] = hdr[4] & 0x7f; // mask off key-phase bit 63
        self.cid.encrypt_block(Block::from_mut_slice(&mut block));
        let mut out = [0u8; CONN_ID_LEN];
        out.copy_from_slice(&block[..CONN_ID_LEN]);
        out
    }

    fn mask(&self, sample: &[u8]) -> [u8; 16] {
        let mut block = [0u8; 16];
        block.copy_from_slice(&sample[..SHORT_SAMPLE]);
        self.hp.encrypt_block(Block::from_mut_slice(&mut block));
        block
    }

    #[inline]
    fn header_at(&self) -> usize {
        if self.is_client {
            1
        } else {
            1 + CONN_ID_LEN
        }
    }

    #[inline]
    fn ct_eq_8(a: &[u8], b: &[u8]) -> bool {
        let mut diff = 0u8;
        for i in 0..CONN_ID_LEN {
            diff |= a[i] ^ b[i];
        }
        diff == 0
    }
}

impl WireShaper for MimicDataShaper {
    fn overhead(&self) -> usize {
        if self.is_client {
            DATA_OVERHEAD_CLIENT
        } else {
            DATA_OVERHEAD_SERVER
        }
    }

    fn wrap(&self, pkt: &[u8]) -> Vec<u8> {
        assert!(
            pkt.len() >= SHORT_HDR_INNER + SHORT_SAMPLE,
            "mimic: data packet shorter than header + tag"
        );
        let mut first = [0u8; 1];
        rand::thread_rng().fill_bytes(&mut first);
        let mut out = Vec::with_capacity(self.overhead() + pkt.len());
        out.push(0x40 | (first[0] & 0x3f));
        if self.is_client {
            let id = self.conn_id_from_hdr(pkt);
            out.extend_from_slice(&id);
        }
        let at = out.len();
        out.extend_from_slice(pkt);
        let m = self.mask(&out[at + SHORT_HDR_INNER..]);
        for i in 0..SHORT_HDR_INNER {
            out[at + i] ^= m[i];
        }
        out
    }

    fn unwrap(&self, b: &[u8]) -> Result<Vec<u8>, MimicError> {
        let at = self.header_at();
        if b.len() < at + SHORT_HDR_INNER + SHORT_SAMPLE || (b[0] & 0xc0) != 0x40 {
            return Err(MimicError::NotData);
        }
        let mut out = b[at..].to_vec();
        let m = self.mask(&out[SHORT_HDR_INNER..]);
        for i in 0..SHORT_HDR_INNER {
            out[i] ^= m[i];
        }
        if !self.is_client {
            let expected = self.conn_id_from_hdr(&out);
            if !Self::ct_eq_8(&expected, &b[1..1 + CONN_ID_LEN]) {
                return Err(MimicError::NotData);
            }
        }
        Ok(out)
    }

    fn peek_sid(&self, b: &[u8]) -> Option<u32> {
        let at = self.header_at();
        if b.len() < at + SHORT_HDR_INNER + SHORT_SAMPLE || (b[0] & 0xc0) != 0x40 {
            return None;
        }
        let m = self.mask(&b[at + SHORT_HDR_INNER..]);
        let mut hdr = [0u8; 5];
        for i in 0..5 {
            hdr[i] = b[at + i] ^ m[i];
        }
        if !self.is_client {
            let expected = self.conn_id_from_hdr(&hdr);
            if !Self::ct_eq_8(&expected, &b[1..1 + CONN_ID_LEN]) {
                return None;
            }
        }
        Some(u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asymmetric_data_shaper_roundtrip_and_phase_bit_masking() {
        let psk = [0x5Au8; 32];
        let cli = MimicDataShaper::new(&psk, true);
        let srv = MimicDataShaper::new(&psk, false);
        assert_eq!(cli.overhead(), 9);
        assert_eq!(srv.overhead(), 1);

        // Phase bit 63 set (`0x82` -> phase=1, path=2) must yield identical ConnID to path=2.
        let mut pkt = vec![0u8; 64];
        pkt[0..4].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        let ctr: u64 = (1u64 << 63) | (2u64 << 56) | 99;
        pkt[4..12].copy_from_slice(&ctr.to_be_bytes());
        for (i, slot) in pkt[12..].iter_mut().enumerate() {
            *slot = (i as u8).wrapping_mul(7).wrapping_add(3);
        }

        let wire_c2s = cli.wrap(&pkt);
        assert_eq!(wire_c2s.len(), pkt.len() + 9);
        assert_eq!(wire_c2s[0] & 0xc0, 0x40);
        assert_eq!(&wire_c2s[1..9], &conn_id(&psk, 0x1234_5678, 2));
        assert_eq!(srv.peek_sid(&wire_c2s), Some(0x1234_5678));
        assert_eq!(srv.unwrap(&wire_c2s).unwrap(), pkt);

        // Tampered CID must fail server unwrap.
        let mut bad_c2s = wire_c2s.clone();
        bad_c2s[3] ^= 0xFF;
        assert!(matches!(srv.unwrap(&bad_c2s), Err(MimicError::NotData)));

        // Server -> Client 1-byte overhead.
        let wire_s2c = srv.wrap(&pkt);
        assert_eq!(wire_s2c.len(), pkt.len() + 1);
        assert_eq!(cli.peek_sid(&wire_s2c), Some(0x1234_5678));
        assert_eq!(cli.unwrap(&wire_s2c).unwrap(), pkt);
    }
}
