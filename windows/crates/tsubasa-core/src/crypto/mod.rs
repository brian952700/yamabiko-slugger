// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use parking_lot::Mutex;
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

pub const OVERHEAD: usize = 28; // sid(4) + counter(8) + GCM tag(16)
pub const HS_PAD_MIN: usize = 128;
pub const HS_PAD_MAX: usize = 280;
pub const PSK_SIZE: usize = 32;
pub const MAX_PATHS: usize = 16;
pub const PROTOCOL_VERSION: u8 = 2;
pub const MIN_PROTOCOL_VERSION: u8 = 2;
pub const CAP_PQ: u64 = 1 << 0;
pub const CAP_STREAM: u64 = 1 << 3;
pub const CAP_DATAGRAM: u64 = 1 << 4;
pub const CAP_CARRY: u64 = 1 << 5;
pub const CAP_HOPS: u64 = 1 << 6;

const PUB_SIZE: usize = 32;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const MAX_SKEW_SECONDS: i64 = 120;

const HS_INIT_HEAD: usize = 4 + PUB_SIZE + NONCE_SIZE; // 48
const HS_RESP_HEAD: usize = PUB_SIZE + NONCE_SIZE; // 44
pub const HS_INIT_MIN: usize = HS_INIT_HEAD + 8 + TAG_SIZE; // 72
pub const HS_RESP_MIN: usize = HS_RESP_HEAD + 8 + 4 + TAG_SIZE; // 72

const PHASE_BIT: u64 = 1 << 63;
const PATH_SHIFT: u64 = 56;
const NUMBER_MASK: u64 = (1 << 56) - 1;

const FIELD_END: u8 = 0;
const FIELD_VERSIONS: u8 = 1;
const FIELD_CAPS: u8 = 2;

const PSK_SALT: &[u8] = b"tsubasa-psk-v1\0\0";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TsubasaCryptoError {
    #[error("crypto: short packet")]
    ShortPacket,
    #[error("crypto: authentication failed")]
    AuthFailed,
    #[error("crypto: stale handshake timestamp")]
    StaleTimestamp,
    #[error("crypto: replayed packet")]
    ReplayDuplicate,
    #[error("crypto: packet counter older than replay window")]
    ReplayTooOld,
    #[error("crypto: wrong session id")]
    WrongSession,
    #[error("crypto: malformed handshake")]
    MalformedHandshake,
    #[error("crypto: PSK must be 32 bytes")]
    InvalidPskLength,
    #[error("crypto: peer speaks protocol versions {peer_min}..={peer_max}")]
    UnsupportedVersion { peer_min: u8, peer_max: u8 },
    #[error("crypto: invalid X25519 public key")]
    InvalidPublicKey,
}

/// Matches Go `tsubasa/crypto.DerivePSK(password)` bit-for-bit:
/// RFC 9106 Argon2id (t=3, m=64 MiB, p=4, salt="tsubasa-psk-v1\0\0", keyLen=32).
pub fn derive_psk(password: &str) -> [u8; PSK_SIZE] {
    let params = Params::new(64 * 1024, 3, 4, Some(PSK_SIZE)).expect("valid Argon2id params");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; PSK_SIZE];
    argon2
        .hash_password_into(password.as_bytes(), PSK_SALT, &mut out)
        .expect("Argon2id derivation");
    out
}

pub fn derive_psk_hex(password: &str) -> String {
    let raw = derive_psk(password);
    crate::transport::encode_hex(&raw)
}

/// Computes the lowercase hex-encoded SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    crate::transport::encode_hex(&digest)
}

/// Matches Go `hkdf.Expand(sha256.New, psk, "tsubasa-handshake-v1|" + bind, 32)` directly
/// (NO Extract step — `psk` is used verbatim as the PRK!).
pub fn handshake_key(psk: &[u8], bind: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::from_prk(psk).expect("valid 32-byte PRK");
    let mut info = Vec::with_capacity(21 + bind.len());
    info.extend_from_slice(b"tsubasa-handshake-v1|");
    info.extend_from_slice(bind);
    let mut okm = [0u8; 32];
    hk.expand(&info, &mut okm).expect("HKDF expand 32 bytes");
    okm
}

pub fn is_init(pkt: &[u8]) -> bool {
    pkt.len() >= 4 && pkt[0] == 0 && pkt[1] == 0 && pkt[2] == 0 && pkt[3] == 0
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn rand_handshake_len() -> usize {
    rand::thread_rng().gen_range(HS_PAD_MIN..=HS_PAD_MAX)
}

fn put_fields(buf: &mut [u8], offset: usize, versions: &[u8], caps: u64) {
    let mut off = offset;
    buf[off] = FIELD_VERSIONS;
    buf[off + 1] = versions.len() as u8;
    off += 2;
    buf[off..off + versions.len()].copy_from_slice(versions);
    off += versions.len();
    buf[off] = FIELD_CAPS;
    buf[off + 1] = 8;
    off += 2;
    buf[off..off + 8].copy_from_slice(&caps.to_le_bytes());
}

fn parse_fields(slice: &[u8]) -> Option<(Vec<u8>, u64)> {
    let mut versions = Vec::new();
    let mut caps: u64 = 0;
    let mut idx = 0;
    while slice.len().saturating_sub(idx) >= 2 && slice[idx] != FIELD_END {
        let t = slice[idx];
        let l = slice[idx + 1] as usize;
        if idx + 2 + l > slice.len() {
            return None;
        }
        let val = &slice[idx + 2..idx + 2 + l];
        match t {
            FIELD_VERSIONS => versions = val.to_vec(),
            FIELD_CAPS => {
                let mut cb = [0u8; 8];
                let n = l.min(8);
                cb[..n].copy_from_slice(&val[..n]);
                caps = u64::from_le_bytes(cb);
            }
            _ => {}
        }
        idx += 2 + l;
    }
    Some((versions, caps))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TsubasaPacketHeader {
    pub path: u8,
    pub upgraded: bool,
    pub number: u64,
}

impl TsubasaPacketHeader {
    #[inline]
    pub fn parse(ctr: u64) -> Self {
        Self {
            path: ((ctr >> PATH_SHIFT) & 0x7F) as u8,
            upgraded: (ctr & PHASE_BIT) != 0,
            number: ctr & NUMBER_MASK,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayVerdict {
    Accepted,
    Duplicate,
    TooOld,
}

/// RFC 6479 sliding 8128-counter anti-replay ring buffer.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    last: u64,
    ring: [u64; Self::RING_BLOCKS],
    initialized: bool,
    got: u64,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    const BLOCK_BITS: u64 = 64;
    const RING_BLOCKS: usize = 128;
    const WINDOW_SIZE: u64 = (Self::RING_BLOCKS as u64 - 1) * Self::BLOCK_BITS; // 8128

    pub fn new() -> Self {
        Self {
            last: 0,
            ring: [0u64; Self::RING_BLOCKS],
            initialized: false,
            got: 0,
        }
    }

    pub fn admit(&mut self, ctr: u64) -> ReplayVerdict {
        let v = self.verdict(ctr);
        if v == ReplayVerdict::Accepted {
            self.got = self.got.wrapping_add(1);
        }
        v
    }

    fn verdict(&mut self, ctr: u64) -> ReplayVerdict {
        if !self.initialized {
            self.initialized = true;
            self.last = ctr;
            self.mark(ctr);
            return ReplayVerdict::Accepted;
        }
        if ctr > self.last {
            let cur = self.last / Self::BLOCK_BITS;
            let next = ctr / Self::BLOCK_BITS;
            let mut b = cur + 1;
            let mut cleared = 0usize;
            while b <= next && cleared < Self::RING_BLOCKS {
                self.ring[(b % Self::RING_BLOCKS as u64) as usize] = 0;
                b += 1;
                cleared += 1;
            }
            self.last = ctr;
            self.mark(ctr);
            return ReplayVerdict::Accepted;
        }
        if self.last - ctr >= Self::WINDOW_SIZE {
            return ReplayVerdict::TooOld;
        }
        let idx = ((ctr / Self::BLOCK_BITS) % Self::RING_BLOCKS as u64) as usize;
        let bit = 1u64 << (ctr % Self::BLOCK_BITS);
        if (self.ring[idx] & bit) != 0 {
            return ReplayVerdict::Duplicate;
        }
        self.ring[idx] |= bit;
        ReplayVerdict::Accepted
    }

    #[inline]
    fn mark(&mut self, ctr: u64) {
        let idx = ((ctr / Self::BLOCK_BITS) % Self::RING_BLOCKS as u64) as usize;
        self.ring[idx] |= 1u64 << (ctr % Self::BLOCK_BITS);
    }
}

struct SessionState {
    send_num: [u64; MAX_PATHS],
    windows: [Option<ReplayWindow>; MAX_PATHS],
}

pub struct TsubasaSession {
    pub id: u32,
    pub is_initiator: bool,
    pub version: u8,
    pub caps: u64,
    pub peer_caps: u64,
    send_cipher: Aes256Gcm,
    recv_cipher: Aes256Gcm,
    state: Mutex<SessionState>,
}

impl TsubasaSession {
    #[allow(clippy::too_many_arguments)]
    fn new(
        psk: &[u8],
        dh: &[u8],
        eph_c: &[u8],
        eph_s: &[u8],
        sid: u32,
        initiator: bool,
        version: u8,
        mine_caps: u64,
        peer_caps: u64,
    ) -> Self {
        let caps = mine_caps & peer_caps;
        let (_, hk) = Hkdf::<Sha256>::extract(Some(psk), dh);
        let mut transcript = Vec::with_capacity(eph_c.len() + eph_s.len() + 1);
        transcript.extend_from_slice(eph_c);
        transcript.extend_from_slice(eph_s);
        transcript.push(version);

        let mut c2s_info = Vec::with_capacity(19 + transcript.len());
        c2s_info.extend_from_slice(b"tsubasa key c2s v0|");
        c2s_info.extend_from_slice(&transcript);

        let mut s2c_info = Vec::with_capacity(19 + transcript.len());
        s2c_info.extend_from_slice(b"tsubasa key s2c v0|");
        s2c_info.extend_from_slice(&transcript);

        let mut k_c2s = [0u8; 32];
        let mut k_s2c = [0u8; 32];
        hk.expand(&c2s_info, &mut k_c2s).expect("c2s key expand");
        hk.expand(&s2c_info, &mut k_s2c).expect("s2c key expand");

        let (sk, rk) = if initiator {
            (k_c2s, k_s2c)
        } else {
            (k_s2c, k_c2s)
        };

        Self {
            id: sid,
            is_initiator: initiator,
            version,
            caps,
            peer_caps,
            send_cipher: Aes256Gcm::new_from_slice(&sk).expect("AES-256-GCM send key"),
            recv_cipher: Aes256Gcm::new_from_slice(&rk).expect("AES-256-GCM recv key"),
            state: Mutex::new(SessionState {
                send_num: [0u64; MAX_PATHS],
                windows: std::array::from_fn(|_| None),
            }),
        }
    }

    #[inline]
    pub fn has_capability(&self, cap: u64) -> bool {
        (self.caps & cap) == cap
    }

    #[inline]
    pub fn peer_announced(&self, cap: u64) -> bool {
        (self.peer_caps & cap) != 0
    }

    /// Counts peer packets admitted across all active paths, and how many packet numbers
    /// the peer had used up to the highest counter on each path (`crypto.Session.Arrived`).
    pub fn arrived(&self) -> (u64, u64) {
        let st = self.state.lock();
        let mut got = 0u64;
        let mut of = 0u64;
        for w in st.windows.iter().flatten() {
            if w.initialized {
                got = got.wrapping_add(w.got);
                of = of.wrapping_add(w.last.wrapping_add(1));
            }
        }
        (got, of)
    }

    pub fn seal(&self, path: u8, plaintext: &[u8]) -> Vec<u8> {
        assert!((path as usize) < MAX_PATHS, "crypto: path out of range");
        let num = {
            let mut st = self.state.lock();
            let n = st.send_num[path as usize];
            st.send_num[path as usize] = n + 1;
            n
        };
        assert!(num <= NUMBER_MASK, "crypto: packet numbers exhausted");
        let ctr: u64 = ((path as u64) << PATH_SHIFT) | num;

        let mut header = [0u8; 12];
        header[0..4].copy_from_slice(&self.id.to_be_bytes());
        header[4..12].copy_from_slice(&ctr.to_be_bytes());

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&ctr.to_be_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ct_and_tag = self
            .send_cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: &header,
                },
            )
            .expect("AES-GCM seal");

        let mut out = Vec::with_capacity(12 + ct_and_tag.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ct_and_tag);
        out
    }

    pub fn open_packet(&self, wire: &[u8]) -> Result<(Vec<u8>, TsubasaPacketHeader), TsubasaCryptoError> {
        if wire.len() < 12 + TAG_SIZE {
            return Err(TsubasaCryptoError::ShortPacket);
        }
        let pkt_id = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]);
        if pkt_id != self.id {
            return Err(TsubasaCryptoError::WrongSession);
        }
        let ctr = u64::from_be_bytes([
            wire[4], wire[5], wire[6], wire[7], wire[8], wire[9], wire[10], wire[11],
        ]);
        let pk = TsubasaPacketHeader::parse(ctr);
        if pk.upgraded || (pk.path as usize) >= MAX_PATHS {
            return Err(TsubasaCryptoError::AuthFailed);
        }

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&wire[4..12]);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let pt = self
            .recv_cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &wire[12..],
                    aad: &wire[0..12],
                },
            )
            .map_err(|_| TsubasaCryptoError::AuthFailed)?;

        let verdict = {
            let mut st = self.state.lock();
            let w = st.windows[pk.path as usize].get_or_insert_with(ReplayWindow::new);
            w.admit(pk.number)
        };
        match verdict {
            ReplayVerdict::Accepted => Ok((pt, pk)),
            ReplayVerdict::Duplicate => Err(TsubasaCryptoError::ReplayDuplicate),
            ReplayVerdict::TooOld => Err(TsubasaCryptoError::ReplayTooOld),
        }
    }
}

/// 1-RTT X25519 + PSK client handshake initiator.
pub struct TsubasaInitiator {
    psk: [u8; PSK_SIZE],
    secret: StaticSecret,
    min_ver: u8,
    max_ver: u8,
    caps: u64,
}

impl TsubasaInitiator {
    pub fn new(psk: &[u8], caps: u64) -> Result<Self, TsubasaCryptoError> {
        if psk.len() != PSK_SIZE {
            return Err(TsubasaCryptoError::InvalidPskLength);
        }
        let mut psk_arr = [0u8; PSK_SIZE];
        psk_arr.copy_from_slice(psk);
        let mut raw_secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw_secret);
        Ok(Self {
            psk: psk_arr,
            secret: StaticSecret::from(raw_secret),
            min_ver: MIN_PROTOCOL_VERSION,
            max_ver: PROTOCOL_VERSION,
            caps,
        })
    }

    /// Overrides the protocol version range offered in the hello (for tests / interop checks).
    pub fn offer(&mut self, min_ver: u8, max_ver: u8) -> &mut Self {
        self.min_ver = min_ver;
        self.max_ver = max_ver;
        self
    }

    pub fn make_hello(&self) -> Result<Vec<u8>, TsubasaCryptoError> {
        self.make_hello_at(unix_now())
    }

    pub fn make_hello_at(&self, now_unix: i64) -> Result<Vec<u8>, TsubasaCryptoError> {
        let eph_c = PublicKey::from(&self.secret).to_bytes();
        let key = handshake_key(&self.psk, &eph_c);
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| TsubasaCryptoError::AuthFailed)?;

        let mut nonce_bytes = [0u8; NONCE_SIZE];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let target_len = rand_handshake_len();
        let pt_len = target_len - HS_INIT_HEAD - TAG_SIZE;
        let mut pt = vec![0u8; pt_len];
        pt[0..8].copy_from_slice(&(now_unix as u64).to_be_bytes());
        put_fields(&mut pt, 8, &[self.min_ver, self.max_ver], self.caps);

        let ct_and_tag = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &pt,
                    aad: &eph_c,
                },
            )
            .map_err(|_| TsubasaCryptoError::AuthFailed)?;

        let mut out = Vec::with_capacity(target_len);
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&eph_c);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct_and_tag);
        Ok(out)
    }

    pub fn finish(&self, resp: &[u8]) -> Result<TsubasaSession, TsubasaCryptoError> {
        self.finish_at(resp, unix_now())
    }

    pub fn finish_at(&self, resp: &[u8], now_unix: i64) -> Result<TsubasaSession, TsubasaCryptoError> {
        if resp.len() < HS_RESP_MIN {
            return Err(TsubasaCryptoError::ShortPacket);
        }
        let mut eph_s = [0u8; PUB_SIZE];
        eph_s.copy_from_slice(&resp[0..PUB_SIZE]);
        let nonce_bytes = &resp[PUB_SIZE..HS_RESP_HEAD];
        let ct_and_tag = &resp[HS_RESP_HEAD..];

        let eph_c = PublicKey::from(&self.secret).to_bytes();
        let mut bind = [0u8; 64];
        bind[0..32].copy_from_slice(&eph_c);
        bind[32..64].copy_from_slice(&eph_s);

        let key = handshake_key(&self.psk, &bind);
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| TsubasaCryptoError::AuthFailed)?;
        let pt = cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ct_and_tag,
                    aad: &eph_s,
                },
            )
            .map_err(|_| TsubasaCryptoError::AuthFailed)?;

        if pt.len() < 12 {
            return Err(TsubasaCryptoError::MalformedHandshake);
        }
        let raw_ts = u64::from_be_bytes([pt[0], pt[1], pt[2], pt[3], pt[4], pt[5], pt[6], pt[7]]);
        if raw_ts > i64::MAX as u64 {
            return Err(TsubasaCryptoError::StaleTimestamp);
        }
        let ts = raw_ts as i64;
        if ts < now_unix - MAX_SKEW_SECONDS || ts > now_unix + MAX_SKEW_SECONDS {
            return Err(TsubasaCryptoError::StaleTimestamp);
        }

        let sid = u32::from_be_bytes([pt[8], pt[9], pt[10], pt[11]]);
        let (versions, peer_caps) =
            parse_fields(&pt[12..]).ok_or(TsubasaCryptoError::MalformedHandshake)?;
        if sid == 0 {
            if versions.len() == 2 {
                return Err(TsubasaCryptoError::UnsupportedVersion {
                    peer_min: versions[0],
                    peer_max: versions[1],
                });
            }
            return Err(TsubasaCryptoError::MalformedHandshake);
        }
        if versions.len() != 1 || versions[0] < self.min_ver || versions[0] > self.max_ver {
            return Err(TsubasaCryptoError::MalformedHandshake);
        }

        let peer_pub = PublicKey::from(eph_s);
        let dh = self.secret.diffie_hellman(&peer_pub);
        // Reject all-zero low-order shared secret per RFC 7748.
        if !dh.was_contributory() {
            return Err(TsubasaCryptoError::InvalidPublicKey);
        }

        Ok(TsubasaSession::new(
            &self.psk,
            dh.as_bytes(),
            &eph_c,
            &eph_s,
            sid,
            true,
            versions[0],
            self.caps,
            peer_caps,
        ))
    }
}

/// 1-RTT X25519 + PSK responder (used for loopback / legacy capability fallback verification).
pub struct TsubasaResponder {
    psk: [u8; PSK_SIZE],
    min_ver: u8,
    max_ver: u8,
    caps: u64,
}

impl TsubasaResponder {
    pub fn new(psk: &[u8], caps: u64) -> Result<Self, TsubasaCryptoError> {
        if psk.len() != PSK_SIZE {
            return Err(TsubasaCryptoError::InvalidPskLength);
        }
        let mut psk_arr = [0u8; PSK_SIZE];
        psk_arr.copy_from_slice(psk);
        Ok(Self {
            psk: psk_arr,
            min_ver: MIN_PROTOCOL_VERSION,
            max_ver: PROTOCOL_VERSION,
            caps,
        })
    }

    /// Overrides the protocol version range spoken by this responder (for tests).
    pub fn speak(&mut self, min_ver: u8, max_ver: u8) -> &mut Self {
        self.min_ver = min_ver;
        self.max_ver = max_ver;
        self
    }

    pub fn accept(&self, pkt: &[u8]) -> Result<(Vec<u8>, TsubasaSession), TsubasaCryptoError> {
        self.accept_at(pkt, unix_now())
    }

    /// Accepts an init packet; if versions do not overlap, returns `Ok((refusal_wire, None))`
    /// carrying `sid = 0` and `[min_ver, max_ver]` matching Go `Responder.Accept`.
    pub fn accept_or_refuse_at(
        &self,
        pkt: &[u8],
        now_unix: i64,
    ) -> Result<(Vec<u8>, Option<TsubasaSession>), TsubasaCryptoError> {
        if pkt.len() < HS_INIT_MIN {
            return Err(TsubasaCryptoError::ShortPacket);
        }
        if !is_init(pkt) {
            return Err(TsubasaCryptoError::MalformedHandshake);
        }
        let mut eph_c = [0u8; PUB_SIZE];
        eph_c.copy_from_slice(&pkt[4..4 + PUB_SIZE]);
        let nonce_bytes = &pkt[4 + PUB_SIZE..HS_INIT_HEAD];
        let ct_and_tag = &pkt[HS_INIT_HEAD..];

        let init_key = handshake_key(&self.psk, &eph_c);
        let init_cipher =
            Aes256Gcm::new_from_slice(&init_key).map_err(|_| TsubasaCryptoError::AuthFailed)?;
        let pt = init_cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ct_and_tag,
                    aad: &eph_c,
                },
            )
            .map_err(|_| TsubasaCryptoError::AuthFailed)?;
        if pt.len() < 8 {
            return Err(TsubasaCryptoError::MalformedHandshake);
        }
        let raw_ts = u64::from_be_bytes([pt[0], pt[1], pt[2], pt[3], pt[4], pt[5], pt[6], pt[7]]);
        if raw_ts > i64::MAX as u64 {
            return Err(TsubasaCryptoError::StaleTimestamp);
        }
        let ts = raw_ts as i64;
        if ts < now_unix - MAX_SKEW_SECONDS || ts > now_unix + MAX_SKEW_SECONDS {
            return Err(TsubasaCryptoError::StaleTimestamp);
        }
        let (versions, peer_caps) =
            parse_fields(&pt[8..]).ok_or(TsubasaCryptoError::MalformedHandshake)?;
        if versions.len() != 2 || versions[0] > versions[1] {
            return Err(TsubasaCryptoError::MalformedHandshake);
        }

        let mut raw_secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw_secret);
        let secret = StaticSecret::from(raw_secret);
        let eph_s = PublicKey::from(&secret).to_bytes();

        let version = versions[1].min(self.max_ver);
        if version < versions[0] || version < self.min_ver {
            let mut resp_nonce = [0u8; NONCE_SIZE];
            rand::thread_rng().fill_bytes(&mut resp_nonce);
            let target_len = rand_handshake_len();
            let resp_pt_len = target_len - HS_RESP_HEAD - TAG_SIZE;
            let mut resp_pt = vec![0u8; resp_pt_len];
            resp_pt[0..8].copy_from_slice(&(now_unix as u64).to_be_bytes());
            // sid = 0 signals version refusal
            resp_pt[8..12].copy_from_slice(&0u32.to_be_bytes());
            put_fields(&mut resp_pt, 12, &[self.min_ver, self.max_ver], 0);

            let mut bind = [0u8; 64];
            bind[0..32].copy_from_slice(&eph_c);
            bind[32..64].copy_from_slice(&eph_s);
            let resp_key = handshake_key(&self.psk, &bind);
            let resp_cipher =
                Aes256Gcm::new_from_slice(&resp_key).map_err(|_| TsubasaCryptoError::AuthFailed)?;
            let resp_ct = resp_cipher
                .encrypt(
                    Nonce::from_slice(&resp_nonce),
                    Payload {
                        msg: &resp_pt,
                        aad: &eph_s,
                    },
                )
                .map_err(|_| TsubasaCryptoError::AuthFailed)?;
            let mut resp = Vec::with_capacity(target_len);
            resp.extend_from_slice(&eph_s);
            resp.extend_from_slice(&resp_nonce);
            resp.extend_from_slice(&resp_ct);
            return Ok((resp, None));
        }

        let peer_pub = PublicKey::from(eph_c);
        let dh = secret.diffie_hellman(&peer_pub);
        if !dh.was_contributory() {
            return Err(TsubasaCryptoError::InvalidPublicKey);
        }

        let sid: u32 = rand::thread_rng().gen_range(1..=u32::MAX);
        let sess = TsubasaSession::new(
            &self.psk,
            dh.as_bytes(),
            &eph_c,
            &eph_s,
            sid,
            false,
            version,
            self.caps,
            peer_caps,
        );

        let mut resp_nonce = [0u8; NONCE_SIZE];
        rand::thread_rng().fill_bytes(&mut resp_nonce);
        let target_len = rand_handshake_len();
        let resp_pt_len = target_len - HS_RESP_HEAD - TAG_SIZE;
        let mut resp_pt = vec![0u8; resp_pt_len];
        resp_pt[0..8].copy_from_slice(&(now_unix as u64).to_be_bytes());
        resp_pt[8..12].copy_from_slice(&sid.to_be_bytes());
        put_fields(&mut resp_pt, 12, &[version], self.caps);

        let mut bind = [0u8; 64];
        bind[0..32].copy_from_slice(&eph_c);
        bind[32..64].copy_from_slice(&eph_s);
        let resp_key = handshake_key(&self.psk, &bind);
        let resp_cipher =
            Aes256Gcm::new_from_slice(&resp_key).map_err(|_| TsubasaCryptoError::AuthFailed)?;
        let resp_ct = resp_cipher
            .encrypt(
                Nonce::from_slice(&resp_nonce),
                Payload {
                    msg: &resp_pt,
                    aad: &eph_s,
                },
            )
            .map_err(|_| TsubasaCryptoError::AuthFailed)?;

        let mut resp = Vec::with_capacity(target_len);
        resp.extend_from_slice(&eph_s);
        resp.extend_from_slice(&resp_nonce);
        resp.extend_from_slice(&resp_ct);
        Ok((resp, Some(sess)))
    }

    pub fn accept_at(
        &self,
        pkt: &[u8],
        now_unix: i64,
    ) -> Result<(Vec<u8>, TsubasaSession), TsubasaCryptoError> {
        let (resp, sess) = self.accept_or_refuse_at(pkt, now_unix)?;
        match sess {
            Some(s) => Ok((resp, s)),
            None => Err(TsubasaCryptoError::UnsupportedVersion {
                peer_min: self.min_ver,
                peer_max: self.max_ver,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_v2_capabilities_and_version_refusal() {
        assert_eq!(PROTOCOL_VERSION, 2);
        assert_eq!(MIN_PROTOCOL_VERSION, 2);
        assert_eq!(CAP_PQ, 1 << 0);
        assert_eq!(CAP_STREAM, 1 << 3);
        assert_eq!(CAP_DATAGRAM, 1 << 4);
        assert_eq!(CAP_CARRY, 1 << 5);
        assert_eq!(CAP_HOPS, 1 << 6);

        let psk = [0x42u8; PSK_SIZE];
        let mut min_seen = usize::MAX;
        let mut max_seen = 0usize;
        let mut distinct = std::collections::HashSet::new();
        for _ in 0..512 {
            let init = TsubasaInitiator::new(&psk, CAP_STREAM | CAP_DATAGRAM).unwrap();
            let hello = init.make_hello().unwrap();
            assert!(
                (128..=280).contains(&hello.len()),
                "hello length {} outside 128..=280",
                hello.len()
            );
            min_seen = min_seen.min(hello.len());
            max_seen = max_seen.max(hello.len());
            distinct.insert(hello.len());
        }
        assert!(distinct.len() > 80, "handshake sizes must vary across 128..=280");
        assert!(min_seen <= 135 && max_seen >= 273);

        // 1. Wire v2 handshake negotiates version=2 and CAP_STREAM | CAP_DATAGRAM | CAP_HOPS.
        let init_v2 = TsubasaInitiator::new(&psk, CAP_STREAM | CAP_DATAGRAM | CAP_HOPS).unwrap();
        let resp_v2 =
            TsubasaResponder::new(&psk, CAP_PQ | CAP_STREAM | CAP_DATAGRAM | CAP_HOPS).unwrap();
        let hello = init_v2.make_hello().unwrap();
        let (resp_pkt, srv_sess) = resp_v2.accept(&hello).unwrap();
        let cli_sess = init_v2.finish(&resp_pkt).unwrap();
        assert_eq!(cli_sess.version, 2);
        assert_eq!(srv_sess.version, 2);
        assert!(cli_sess.has_capability(CAP_STREAM));
        assert!(cli_sess.has_capability(CAP_DATAGRAM));
        assert!(cli_sess.has_capability(CAP_HOPS));
        assert!(!cli_sess.has_capability(CAP_PQ));
        assert!(srv_sess.has_capability(CAP_STREAM));

        // 2. Wire v1 responder refuses v2 initiator with sid=0 -> UnsupportedVersion { 1, 1 }.
        let init_v2b = TsubasaInitiator::new(&psk, CAP_STREAM | CAP_DATAGRAM).unwrap();
        let mut resp_v1 = TsubasaResponder::new(&psk, CAP_STREAM).unwrap();
        resp_v1.speak(1, 1);
        let hello_v2b = init_v2b.make_hello().unwrap();
        let (refusal, sess_none) = resp_v1.accept_or_refuse_at(&hello_v2b, unix_now()).unwrap();
        assert!(sess_none.is_none());
        let err = init_v2b.finish(&refusal).err().expect("must fail with UnsupportedVersion");
        assert_eq!(
            err,
            TsubasaCryptoError::UnsupportedVersion {
                peer_min: 1,
                peer_max: 1
            }
        );

        // Verify Session::arrived() counts admitted packets vs highest counter + 1
        let w0 = cli_sess.seal(0, b"pkt-0");
        let _w1_dropped = cli_sess.seal(0, b"pkt-1");
        let w2 = cli_sess.seal(0, b"pkt-2");
        assert_eq!(srv_sess.open_packet(&w0).unwrap().0, b"pkt-0");
        assert_eq!(srv_sess.open_packet(&w2).unwrap().0, b"pkt-2");
        assert!(srv_sess.open_packet(&w2).is_err());
        assert_eq!(srv_sess.arrived(), (2, 3));
    }
}
