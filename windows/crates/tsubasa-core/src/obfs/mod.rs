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
