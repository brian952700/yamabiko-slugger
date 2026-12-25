// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use crate::mimic::{MimicError, WireShaper};
use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

type Aes256CtrBe = ctr::Ctr32BE<Aes256>;

pub const PREFIX_LEN: usize = 5;
pub const NONCE_LEN: usize = 12;
pub const OVERHEAD: usize = PREFIX_LEN + NONCE_LEN; // 17

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ObfsMode {
    Quic,
    Dtls,
    Tls,
    #[serde(rename = "none")]
    Plain,
}

impl ObfsMode {
    pub const ALL: [ObfsMode; 4] = [ObfsMode::Quic, ObfsMode::Dtls, ObfsMode::Tls, ObfsMode::Plain];

    pub fn from_wire_name(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "quic" => Self::Quic,
            "dtls" => Self::Dtls,
            "tls" => Self::Tls,
            "none" | "plain" | "" => Self::Plain,
            _ => Self::Quic,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quic => "quic",
            Self::Dtls => "dtls",
            Self::Tls => "tls",
            Self::Plain => "none",
        }
    }

    /// `Cap312` `obfs.Short` strips ONLY the 5B TLS record header (`0x17 0x03 0x03 len16`) or
    /// 0B plain header; legacy `quic`/`dtls` prefixes MUST withhold `CAP_312` for wire parity!
    #[inline]
    pub fn supports_cap312(self) -> bool {
        matches!(self, Self::Plain | Self::Tls)
    }
}

#[derive(Debug, Error)]
pub enum ObfsError {
    #[error("obfs: datagram shorter than 17-byte header")]
    ShortDatagram,
}

/// Outer datagram obfuscation matching `tsubasa/internal/obfs` bit-for-bit.
/// Layout: `[prefix: 5][nonce: 12][body XOR AES-256-CTR(key, nonce || 0x00000000)]`.
pub struct Obfuscator {
    key: [u8; 32],
    cid_mask: [u8; 4],
    mode: Mutex<ObfsMode>,
}

impl Obfuscator {
    pub fn new(psk: &[u8], mode: ObfsMode) -> Self {
        let mut h_key = Sha256::new();
        h_key.update(b"tsubasa-obfs-v1\0");
        h_key.update(psk);
        let key: [u8; 32] = h_key.finalize().into();

        let mut h_cid = Sha256::new();
        h_cid.update(b"tsubasa-cid-v1\0");
        h_cid.update(psk);
        let cid_full: [u8; 32] = h_cid.finalize().into();

        Self {
            key,
            cid_mask: [cid_full[0], cid_full[1], cid_full[2], cid_full[3]],
            mode: Mutex::new(mode),
        }
    }

    pub fn mode(&self) -> ObfsMode {
        *self.mode.lock()
    }

    pub fn set_mode(&self, m: ObfsMode) {
        *self.mode.lock() = m;
    }

    /// Returns a `Cap312` short-header obfuscator (`internal/obfs/short.go`) sharing this PSK key
    /// and current mode (`Plain` = 0B overhead, `Tls` = 5B TLS record header; masks ONLY 8B header).
    pub fn short(&self) -> ShortObfuscator {
        ShortObfuscator {
            key: self.key,
            mode: Mutex::new(self.mode()),
        }
    }

    pub fn wrap(&self, pkt: &[u8]) -> Vec<u8> {
        let cur_mode = self.mode();
        let mut out = vec![0u8; OVERHEAD + pkt.len()];
        let mut rng = rand::thread_rng();

        match cur_mode {
            ObfsMode::Tls => {
                let rlen = (NONCE_LEN + pkt.len()) as u16;
                out[0] = 0x17;
                out[1] = 0x03;
                out[2] = 0x03;
                out[3] = (rlen >> 8) as u8;
                out[4] = (rlen & 0xFF) as u8;
                rng.fill_bytes(&mut out[PREFIX_LEN..OVERHEAD]);
            }
            ObfsMode::Quic => {
                rng.fill_bytes(&mut out[0..OVERHEAD]);
                out[0] = 0x40 | (out[0] & 0x3F);
                if pkt.len() >= 4 && (pkt[0] | pkt[1] | pkt[2] | pkt[3]) != 0 {
                    out[1] = pkt[0] ^ self.cid_mask[0];
                    out[2] = pkt[1] ^ self.cid_mask[1];
                    out[3] = pkt[2] ^ self.cid_mask[2];
                    out[4] = pkt[3] ^ self.cid_mask[3];
                }
            }
            ObfsMode::Dtls => {
                out[0] = 0x17;
                out[1] = 0xFE;
                out[2] = 0xFD;
                out[3] = 0x00;
                out[4] = 0x01;
                rng.fill_bytes(&mut out[PREFIX_LEN..OVERHEAD]);
            }
            ObfsMode::Plain => {
                rng.fill_bytes(&mut out[0..OVERHEAD]);
            }
        }

        if !pkt.is_empty() {
            out[OVERHEAD..].copy_from_slice(pkt);
            let mut iv = [0u8; 16];
            iv[..NONCE_LEN].copy_from_slice(&out[PREFIX_LEN..OVERHEAD]);
            let mut cipher = Aes256CtrBe::new((&self.key).into(), (&iv).into());
            cipher.apply_keystream(&mut out[OVERHEAD..]);
        }
        out
    }

    pub fn unwrap(&self, pkt: &[u8]) -> Result<Vec<u8>, ObfsError> {
        if pkt.len() < OVERHEAD {
            return Err(ObfsError::ShortDatagram);
        }
        let mut out = pkt[OVERHEAD..].to_vec();
        if !out.is_empty() {
            let mut iv = [0u8; 16];
            iv[..NONCE_LEN].copy_from_slice(&pkt[PREFIX_LEN..OVERHEAD]);
            let mut cipher = Aes256CtrBe::new((&self.key).into(), (&iv).into());
            cipher.apply_keystream(&mut out);
        }
        Ok(out)
    }
}

impl WireShaper for Obfuscator {
    fn overhead(&self) -> usize {
        OVERHEAD
    }

    fn wrap(&self, pkt: &[u8]) -> Vec<u8> {
        Obfuscator::wrap(self, pkt)
    }

    fn unwrap(&self, pkt: &[u8]) -> Result<Vec<u8>, MimicError> {
        Obfuscator::unwrap(self, pkt).map_err(|_| MimicError::ShortPacket)
    }

    fn peek_sid(&self, pkt: &[u8]) -> Option<u32> {
        let raw = Obfuscator::unwrap(self, pkt).ok()?;
        if raw.len() < 4 {
            return None;
        }
        Some(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }
}

/// `Cap312` short-header datagram obfuscator (`internal/obfs/short.go`).
///
/// Layout: `[optional 5B TLS record header][8B ShortHeader XOR AES-256(key, sealed[0..12] || 0x00000000)][sealed]`.
/// Overhead is 0B in `Plain` mode and 5B in `Tls` mode.
pub struct ShortObfuscator {
    key: [u8; 32],
    mode: Mutex<ObfsMode>,
}

impl ShortObfuscator {
    pub const HEAD: usize = crate::crypto::SHORT_HEADER_SIZE; // 8
    pub const LEAST: usize = Self::HEAD + 16; // 24

    pub fn new(psk: &[u8], mode: ObfsMode) -> Self {
        Obfuscator::new(psk, mode).short()
    }

    pub fn mode(&self) -> ObfsMode {
        *self.mode.lock()
    }

    pub fn set_mode(&self, m: ObfsMode) {
        *self.mode.lock() = m;
    }

    #[inline]
    pub fn overhead_bytes(&self) -> usize {
        if self.mode() == ObfsMode::Tls {
            PREFIX_LEN
        } else {
            0
        }
    }

    #[inline]
    fn header_masked(&self, pkt: &[u8]) -> u64 {
        let mut iv = [0u8; 16];
        iv[..NONCE_LEN].copy_from_slice(&pkt[Self::HEAD..Self::HEAD + NONCE_LEN]);
        let mut hdr = [0u8; 8];
        hdr.copy_from_slice(&pkt[..Self::HEAD]);
        let mut cipher = Aes256CtrBe::new((&self.key).into(), (&iv).into());
        cipher.apply_keystream(&mut hdr);
        u64::from_be_bytes(hdr)
    }

    #[inline]
    fn behind(pkt: &[u8]) -> &[u8] {
        if pkt.len() > PREFIX_LEN
            && pkt[0] == 0x17
            && pkt[1] == 0x03
            && pkt[2] == 0x03
            && (u16::from_be_bytes([pkt[3], pkt[4]]) as usize) == pkt.len() - PREFIX_LEN
        {
            &pkt[PREFIX_LEN..]
        } else {
            pkt
        }
    }

    pub fn wrap(&self, pkt: &[u8]) -> Vec<u8> {
        assert!(
            pkt.len() >= Self::LEAST,
            "obfs::Short: packet shorter than 8B header + 16B tag"
        );
        let masked_hdr = self.header_masked(pkt).to_be_bytes();
        let tls = self.mode() == ObfsMode::Tls;
        let mut out = Vec::with_capacity(if tls { PREFIX_LEN } else { 0 } + pkt.len());
        if tls {
            let rlen = pkt.len() as u16;
            out.extend_from_slice(&[0x17, 0x03, 0x03, (rlen >> 8) as u8, (rlen & 0xFF) as u8]);
        }
        out.extend_from_slice(&masked_hdr);
        out.extend_from_slice(&pkt[Self::HEAD..]);
        out
    }

    pub fn unwrap(&self, pkt: &[u8]) -> Result<Vec<u8>, ObfsError> {
        let body = Self::behind(pkt);
        if body.len() < Self::LEAST {
            return Err(ObfsError::ShortDatagram);
        }
        let unmasked = self.header_masked(body).to_be_bytes();
        let mut out = Vec::with_capacity(body.len());
        out.extend_from_slice(&unmasked);
        out.extend_from_slice(&body[Self::HEAD..]);
        Ok(out)
    }

    pub fn peek_sid(&self, pkt: &[u8]) -> Option<u32> {
        let body = Self::behind(pkt);
        if body.len() < Self::LEAST {
            return None;
        }
        Some((self.header_masked(body) >> 32) as u32)
    }
}

impl WireShaper for ShortObfuscator {
    fn overhead(&self) -> usize {
        self.overhead_bytes()
    }

    fn wrap(&self, pkt: &[u8]) -> Vec<u8> {
        ShortObfuscator::wrap(self, pkt)
    }

    fn unwrap(&self, pkt: &[u8]) -> Result<Vec<u8>, MimicError> {
        ShortObfuscator::unwrap(self, pkt).map_err(|_| MimicError::ShortPacket)
    }

    fn peek_sid(&self, pkt: &[u8]) -> Option<u32> {
        ShortObfuscator::peek_sid(self, pkt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_obfuscator_plain_and_tls_roundtrip_and_mode_support() {
        assert!(ObfsMode::Plain.supports_cap312());
        assert!(ObfsMode::Tls.supports_cap312());
        assert!(!ObfsMode::Quic.supports_cap312());
        assert!(!ObfsMode::Dtls.supports_cap312());

        let psk = [0x5Au8; 32];
        let mut pkt = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x82, 0x00, 0x00, 0x07];
        pkt.extend_from_slice(&[0x33u8; 32]);

        // Plain mode: 0B overhead, only first 8 bytes masked, ciphertext untouched.
        let sp = ShortObfuscator::new(&psk, ObfsMode::Plain);
        assert_eq!(sp.overhead(), 0);
        let wp = sp.wrap(&pkt);
        assert_eq!(wp.len(), pkt.len());
        assert_ne!(&wp[..8], &pkt[..8]);
        assert_eq!(&wp[8..], &pkt[8..]);
        assert_eq!(sp.peek_sid(&wp), Some(0xDEAD_BEEF));
        assert_eq!(sp.unwrap(&wp).unwrap(), pkt);

        // TLS mode: 5B TLS header (0x17 0x03 0x03 len16), unwrap works with Plain or TLS receiver.
        let st = ShortObfuscator::new(&psk, ObfsMode::Tls);
        assert_eq!(st.overhead(), 5);
        let wt = st.wrap(&pkt);
        assert_eq!(wt.len(), pkt.len() + 5);
        assert_eq!(&wt[..3], &[0x17, 0x03, 0x03]);
        assert_eq!(u16::from_be_bytes([wt[3], wt[4]]) as usize, pkt.len());
        assert_eq!(sp.peek_sid(&wt), Some(0xDEAD_BEEF));
        assert_eq!(sp.unwrap(&wt).unwrap(), pkt);
        assert_eq!(st.unwrap(&wp).unwrap(), pkt);
    }
}
