// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Post-handshake QUIC short-header data shaper (`shortheader.go`).
//!
//! Asymmetric overhead:
//! - Client -> Server: `9` bytes (`[0x40 | rand6][ConnID: 8][masked(sid||ctr): 12][ct...]`)
//! - Server -> Client: `1` byte (`[0x40 | rand6][masked(sid||ctr): 12][ct...]`)

use crate::crypto::{HEADER_SIZE, SHORT_HEADER_SIZE};
use crate::mimic::{MimicError, WireShaper};
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Block};
use hkdf::Hkdf;
use sha2::Sha256;

pub const CONN_ID_LEN: usize = 8;
pub const DATA_OVERHEAD_CLIENT: usize = 1 + CONN_ID_LEN; // 9
pub const DATA_OVERHEAD_SERVER: usize = 1;
pub const EARLY_HEADER: usize = 1 + 4 + 1 + CONN_ID_LEN + 1 + 2; // 17
pub const EARLY_OVERHEAD: usize = EARLY_HEADER - DATA_OVERHEAD_CLIENT; // 8
const SHORT_SAMPLE: usize = 16;

fn expand_aes128(psk: &[u8], label: &[u8]) -> Aes128 {
    let hk = Hkdf::<Sha256>::from_prk(psk).expect("valid 32-byte PSK");
    let mut k = [0u8; 16];
    hk.expand(label, &mut k).expect("HKDF expand 16B");
    Aes128::new_from_slice(&k).expect("AES-128 key")
}

/// Derives the 4-byte per-flow discriminator for a returning QUIC flow (`mimic.flowID`).
pub fn flow_id(psk: &[u8], x25519: &[u8]) -> [u8; 4] {
    let hk = Hkdf::<Sha256>::from_prk(psk).expect("valid 32-byte PSK");
    let mut info = Vec::with_capacity(18 + x25519.len());
    info.extend_from_slice(b"tsubasa quic flow|");
    info.extend_from_slice(x25519);
    let mut out = [0u8; 4];
    hk.expand(&info, &mut out).expect("HKDF expand 4B");
    out
}

/// Reports whether `b` is a `0xd0` 0-RTT early-data packet sent behind a returning hello (`mimic.IsEarly`).
pub fn is_early(b: &[u8]) -> bool {
    b.len() > EARLY_HEADER
        && (b[0] & 0xf0) == 0xd0
        && u32::from_be_bytes([b[1], b[2], b[3], b[4]]) == 1
        && b[5] == CONN_ID_LEN as u8
        && b[6 + CONN_ID_LEN] == 0
        && (u16::from_be_bytes([b[EARLY_HEADER - 2], b[EARLY_HEADER - 1]]) as usize)
            == (0x4000 | (b.len() - EARLY_HEADER))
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

/// Computes the per-flow 8-byte QUIC connection ID for a returning path (`mimic.pathConnID`).
pub fn path_conn_id(psk: &[u8], x25519: &[u8], sid: u32, path: u8) -> [u8; CONN_ID_LEN] {
    let shaper = MimicDataShaper::with_flow(psk, x25519, true);
    let mut hdr = [0u8; 5];
    hdr[0..4].copy_from_slice(&sid.to_be_bytes());
    hdr[4] = path & 0x7f;
    shaper.flow_conn_id(&shaper.flow.unwrap(), &hdr)
}

#[derive(Clone)]
pub struct MimicDataShaper {
    hp: Aes128,
    cid: Aes128,
    is_client: bool,
    flow: Option<[u8; 4]>,
    inner: usize,
}

impl MimicDataShaper {
    pub fn new(psk: &[u8], is_client: bool) -> Self {
        Self {
            hp: expand_aes128(psk, b"tsubasa quic data hp v1"),
            cid: expand_aes128(psk, b"tsubasa quic data cid v1"),
            is_client,
            flow: None,
            inner: HEADER_SIZE,
        }
    }

    /// Creates a client/server shaper bound to a returning flow's `x25519` key (`CapBack`).
    pub fn with_flow(psk: &[u8], x25519: &[u8], is_client: bool) -> Self {
        let mut s = Self::new(psk, is_client);
        s.flow = Some(flow_id(psk, x25519));
        s
    }

    /// Returns a `Cap312` short-header variant (`inner = 8`) sharing the same keys and flow ID.
    pub fn short(&self) -> Self {
        let mut s = self.clone();
        s.inner = SHORT_HEADER_SIZE;
        s
    }

    fn id_block(&self, hdr: &[u8], flow: Option<&[u8; 4]>) -> [u8; 16] {
        let mut block = [0u8; 16];
        block[0..4].copy_from_slice(&hdr[0..4]);
        block[4] = hdr[4] & 0x7f; // mask off key-phase bit 63
        if let Some(f) = flow {
            block[5] = 1;
            block[6..10].copy_from_slice(f);
        }
        self.cid.encrypt_block(Block::from_mut_slice(&mut block));
        block
    }

    fn conn_id_from_hdr(&self, hdr: &[u8]) -> [u8; CONN_ID_LEN] {
        let block = self.id_block(hdr, None);
        let mut out = [0u8; CONN_ID_LEN];
        out.copy_from_slice(&block[..CONN_ID_LEN]);
        out
    }

    fn flow_conn_id(&self, flow: &[u8; 4], hdr: &[u8]) -> [u8; CONN_ID_LEN] {
        let block = self.id_block(hdr, Some(flow));
        let mut out = [0u8; CONN_ID_LEN];
        out[0..4].copy_from_slice(flow);
        out[4..8].copy_from_slice(&block[0..4]);
        out
    }

    fn known(&self, id: &[u8], hdr: &[u8]) -> bool {
        if id.len() != CONN_ID_LEN {
            return false;
        }
        let a = self.conn_id_from_hdr(hdr);
        let f: [u8; 4] = [id[0], id[1], id[2], id[3]];
        let b = self.flow_conn_id(&f, hdr);
        Self::ct_eq_8(&a, id) || Self::ct_eq_8(&b, id)
    }

    fn mask(&self, sample: &[u8]) -> [u8; 16] {
        let mut block = [0u8; 16];
        block.copy_from_slice(&sample[..SHORT_SAMPLE]);
        self.hp.encrypt_block(Block::from_mut_slice(&mut block));
        block
    }

    /// Wraps a sealed data packet as a `0xd0` 0-RTT early-data packet sent behind a returning hello.
    pub fn wrap_early(&self, dcid: &[u8], pkt: &[u8]) -> Vec<u8> {
        assert_eq!(dcid.len(), CONN_ID_LEN, "mimic: early dcid must be 8 bytes");
        assert!(
            pkt.len() >= self.inner + SHORT_SAMPLE,
            "mimic: early packet shorter than header + tag"
        );
        let mut out = Vec::with_capacity(EARLY_HEADER + pkt.len());
        out.extend_from_slice(&[0, 0, 0, 0, 1, CONN_ID_LEN as u8]);
        out.extend_from_slice(dcid);
        out.push(0); // scid len 0
        out.extend_from_slice(&(0x4000u16 | (pkt.len() as u16)).to_be_bytes());
        out.extend_from_slice(pkt);
        let m = self.mask(&out[EARLY_HEADER + self.inner..]);
        for i in 0..self.inner {
            out[EARLY_HEADER + i] ^= m[i];
        }
        out[0] = 0xd0 | (m[self.inner] & 0x0f);
        out
    }

    #[inline]
    fn header_at(&self, b: &[u8]) -> Option<usize> {
        let at = if !self.is_client && is_early(b) {
            EARLY_HEADER
        } else if b.is_empty() || (b[0] & 0xc0) != 0x40 {
            return None;
        } else if self.is_client {
            1
        } else {
            1 + CONN_ID_LEN
        };
        if b.len() < at + self.inner + SHORT_SAMPLE {
            return None;
        }
        Some(at)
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
            pkt.len() >= self.inner + SHORT_SAMPLE,
            "mimic: data packet shorter than header + tag"
        );
        let mut out = Vec::with_capacity(self.overhead() + pkt.len());
        out.push(0);
        if self.is_client {
            let id = match self.flow {
                Some(ref f) => self.flow_conn_id(f, pkt),
                None => self.conn_id_from_hdr(pkt),
            };
            out.extend_from_slice(&id);
        }
        let at = out.len();
        out.extend_from_slice(pkt);
        let m = self.mask(&out[at + self.inner..]);
        for i in 0..self.inner {
            out[at + i] ^= m[i];
        }
        out[0] = 0x40 | (m[self.inner] & 0x3f);
        out
    }

    fn unwrap(&self, b: &[u8]) -> Result<Vec<u8>, MimicError> {
        let at = self.header_at(b).ok_or(MimicError::NotData)?;
        let mut out = b[at..].to_vec();
        let m = self.mask(&out[self.inner..]);
        for i in 0..self.inner {
            out[i] ^= m[i];
        }
        if at == DATA_OVERHEAD_CLIENT && !self.known(&b[1..at], &out) {
            return Err(MimicError::NotData);
        }
        Ok(out)
    }

    fn peek_sid(&self, b: &[u8]) -> Option<u32> {
        let at = self.header_at(b)?;
        let m = self.mask(&b[at + self.inner..]);
        let mut hdr = [0u8; 5];
        for i in 0..5 {
            hdr[i] = b[at + i] ^ m[i];
        }
        if at == DATA_OVERHEAD_CLIENT && !self.known(&b[1..at], &hdr) {
            return None;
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

        // Cap312 short-header (8B inner) + CapBack per-flow CID + 0-RTT early packet.
        let x25519 = [0x33u8; 32];
        let cli_back_short = MimicDataShaper::with_flow(&psk, &x25519, true).short();
        let srv_short = srv.short();
        let mut short_pkt = vec![0u8; 40];
        short_pkt[0..4].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        short_pkt[4] = 0x82;
        short_pkt[7] = 5;
        for (i, slot) in short_pkt[8..].iter_mut().enumerate() {
            *slot = (i as u8).wrapping_mul(13);
        }
        let wire_flow = cli_back_short.wrap(&short_pkt);
        assert_eq!(wire_flow.len(), short_pkt.len() + 9);
        assert_eq!(&wire_flow[1..9], &path_conn_id(&psk, &x25519, 0x1234_5678, 2));
        assert_eq!(srv_short.peek_sid(&wire_flow), Some(0x1234_5678));
        assert_eq!(srv_short.unwrap(&wire_flow).unwrap(), short_pkt);

        let dcid = [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18];
        let early = cli_back_short.wrap_early(&dcid, &short_pkt);
        assert!(is_early(&early));
        assert_eq!(early.len(), short_pkt.len() + EARLY_HEADER);
        assert_eq!(srv_short.peek_sid(&early), Some(0x1234_5678));
        assert_eq!(srv_short.unwrap(&early).unwrap(), short_pkt);
    }
}
