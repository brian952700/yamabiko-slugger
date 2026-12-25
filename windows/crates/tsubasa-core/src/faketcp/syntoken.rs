// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Fake-TCP SYN-ISN authentication tokens (`relay/syntoken.go`).
//!
//! `ISN = (nonce16 << 16) | HMAC-SHA256(HKDF-Expand(psk, "tsubasa fake-TCP SYN", 32), minute_u64 || nonce16)[..2]`

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use rand::Rng;
use sha2::Sha256;
use std::collections::HashMap;
use std::net::SocketAddr;

type HmacSha256 = Hmac<Sha256>;

pub const SYN_MINUTE: i64 = 60;
pub const SYN_SKEW: i64 = 2;

pub fn syn_key(psk: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::from_prk(psk).expect("valid 32-byte PSK");
    let mut k = [0u8; 32];
    hk.expand(b"tsubasa fake-TCP SYN", &mut k)
        .expect("HKDF expand 32B");
    k
}

pub fn syn_token(key: &[u8], minute: i64, nonce: u16) -> u32 {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC key");
    let mut msg = [0u8; 10];
    msg[0..8].copy_from_slice(&(minute as u64).to_be_bytes());
    msg[8..10].copy_from_slice(&nonce.to_be_bytes());
    mac.update(&msg);
    let tag = mac.finalize().into_bytes();
    let low = u16::from_be_bytes([tag[0], tag[1]]);
    ((nonce as u32) << 16) | (low as u32)
}

/// Computes the client's Fake-TCP ISN: always authenticated with `SynToken` (`v312.25`,
/// matching `relay/syntoken.go` — the server admits Fake-TCP SYNs by token regardless of `look`).
pub fn syn_isn(psk: &[u8], now_unix: i64, _look_segments: bool) -> u32 {
    let mut rng = rand::thread_rng();
    let key = syn_key(psk);
    syn_token(&key, now_unix / SYN_MINUTE, rng.gen())
}

struct SynUse {
    from: SocketAddr,
    until: i64,
}

/// Server-side SYN token verifier with ±2 minute clock skew tolerance and cross-IP replay block.
pub struct SynGate {
    keys: Mutex<Vec<[u8; 32]>>,
    used: Mutex<HashMap<u32, SynUse>>,
}

impl SynGate {
    pub fn new(psks: &[&[u8]]) -> Self {
        let ks = psks.iter().map(|p| syn_key(p)).collect();
        Self {
            keys: Mutex::new(ks),
            used: Mutex::new(HashMap::new()),
        }
    }

    pub fn admit(&self, isn: u32, from: SocketAddr, now_unix: i64) -> bool {
        let m = now_unix / SYN_MINUTE;
        let nonce = (isn >> 16) as u16;
        let keys = self.keys.lock().clone();
        let mut ok = false;
        'outer: for k in &keys {
            for d in -SYN_SKEW..=SYN_SKEW {
                if syn_token(k, m + d, nonce) == isn {
                    ok = true;
                    break 'outer;
                }
            }
        }
        if !ok {
            return false;
        }
        let mut used = self.used.lock();
        if let Some(u) = used.get(&isn) {
            if u.until >= now_unix && u.from != from {
                return false;
            }
        }
        used.retain(|_, u| u.until >= now_unix);
        used.insert(
            isn,
            SynUse {
                from,
                until: now_unix + (2 * SYN_SKEW + 1) * SYN_MINUTE,
            },
        );
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn syn_token_skew_and_cross_ip_replay_protection() {
        let psk = [0x77u8; 32];
        let gate = SynGate::new(&[&psk]);
        let t = 1_700_000_000i64;
        let tok = syn_isn(&psk, t, true);
        let tok_no_look = syn_isn(&psk, t, false);
        let a1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 40000);
        let a2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 40001);

        assert!(gate.admit(tok, a1, t + 90)); // within +2 min skew
        assert!(gate.admit(tok_no_look, a1, t + 90)); // always signed even without look
        assert!(gate.admit(tok, a1, t + 91)); // same source retransmit allowed
        assert!(!gate.admit(tok, a2, t + 91)); // cross-IP replay rejected
        assert!(!gate.admit(tok ^ 1, a2, t)); // forged tag rejected
        assert!(!gate.admit(tok, a2, t + 600)); // expired outside ±2 min skew
    }
}
