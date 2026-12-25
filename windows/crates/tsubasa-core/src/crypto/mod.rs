// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

pub mod keccak;
pub mod mlkem768;

pub use mlkem768::{
    DecapsulationKey768, EncapsulationKey768, MlkemError, CIPHERTEXT_SIZE_768,
    ENCAPSULATION_KEY_SIZE_768, SEED_SIZE as MLKEM_SEED_SIZE, SHARED_KEY_SIZE as MLKEM_SHARED_SIZE,
};

use crate::crypto::keccak::volatile_zeroize;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use parking_lot::Mutex;
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

pub const HEADER_SIZE: usize = 12; // sid(4) + counter(8)
pub const SHORT_HEADER_SIZE: usize = 8; // sid(4) + phase|path(1) + counter_low24(3)
pub const OVERHEAD: usize = HEADER_SIZE + TAG_SIZE; // 28
pub const SHORT_OVERHEAD: usize = SHORT_HEADER_SIZE + TAG_SIZE; // 24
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
pub const CAP_310: u64 = (1 << 7) | (1 << 8);
pub const CAP_BACK: u64 = 1 << 12;
pub const CAP_312: u64 = 1 << 15;
pub const CAPABILITIES: u64 =
    CAP_PQ | CAP_STREAM | CAP_DATAGRAM | CAP_CARRY | CAP_HOPS | CAP_310 | CAP_BACK | CAP_312;

const SHORT_NUMBERS: u64 = 1 << 24;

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
const FIELD_PATH: u8 = 3;
const FIELD_HERE: u8 = 4;

pub const HYBRID_KEM_KEY_SIZE: usize = ENCAPSULATION_KEY_SIZE_768;
pub const HYBRID_KEM_CIPHER_SIZE: usize = CIPHERTEXT_SIZE_768;
pub const HYBRID_INIT_MIN: usize = 8 + 16 + TAG_SIZE; // 40
pub const HYBRID_REPLY_MIN: usize = 8 + 4 + 16 + TAG_SIZE; // 44
const HYBRID_LABEL: &[u8] = b"tsubasa-hybrid-v1|";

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
    #[error("crypto: the session takes no upgrade")]
    NoUpgrade,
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

    #[inline]
    pub fn counter(&self) -> u64 {
        ((self.upgraded as u64) << 63) | (((self.path & 0x7F) as u64) << PATH_SHIFT) | self.number
    }
}

/// Returns the path number of a sealed data packet (works for both 12B and 8B `Cap312` headers).
#[inline]
pub fn packet_path(wire: &[u8]) -> u8 {
    wire[4] & 0x7F
}

/// Reconstructs the full 56-bit packet number nearest to `next` whose low 24 bits equal `low`.
#[inline]
fn nearest(next: u64, low: u64) -> u64 {
    let mut n = (next & !(SHORT_NUMBERS - 1)) | (low & (SHORT_NUMBERS - 1));
    if n.saturating_add(SHORT_NUMBERS / 2) <= next {
        n = n.wrapping_add(SHORT_NUMBERS);
    } else if n > next.saturating_add(SHORT_NUMBERS / 2) && n >= SHORT_NUMBERS {
        n = n.wrapping_sub(SHORT_NUMBERS);
    }
    n & NUMBER_MASK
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

struct PhaseKeys {
    send: Aes256Gcm,
    recv: Aes256Gcm,
}

struct SessionState {
    phase: [Option<Arc<PhaseKeys>>; 2],
    send_num: [[u64; MAX_PATHS]; 2],
    windows: [[Option<Box<ReplayWindow>>; MAX_PATHS]; 2],
    chain: Option<[u8; 32]>,
    upgraded: bool,
}

impl Drop for SessionState {
    fn drop(&mut self) {
        if let Some(ref mut c) = self.chain {
            volatile_zeroize(c);
        }
    }
}

pub struct TsubasaSession {
    pub id: u32,
    pub is_initiator: bool,
    pub version: u8,
    pub caps: u64,
    pub peer_caps: u64,
    state: Mutex<SessionState>,
}

fn directional_keys(hk: &Hkdf<Sha256>, context: &[u8], initiator: bool) -> Arc<PhaseKeys> {
    let mut c2s_info = Vec::with_capacity(16 + context.len());
    c2s_info.extend_from_slice(b"tsubasa key c2s ");
    c2s_info.extend_from_slice(context);

    let mut s2c_info = Vec::with_capacity(16 + context.len());
    s2c_info.extend_from_slice(b"tsubasa key s2c ");
    s2c_info.extend_from_slice(context);

    let mut k_c2s = [0u8; 32];
    let mut k_s2c = [0u8; 32];
    hk.expand(&c2s_info, &mut k_c2s).expect("c2s key expand");
    hk.expand(&s2c_info, &mut k_s2c).expect("s2c key expand");

    let (sk, rk) = if initiator {
        (k_c2s, k_s2c)
    } else {
        (k_s2c, k_c2s)
    };
    let keys = Arc::new(PhaseKeys {
        send: Aes256Gcm::new_from_slice(&sk).expect("AES-256-GCM send key"),
        recv: Aes256Gcm::new_from_slice(&rk).expect("AES-256-GCM recv key"),
    });
    volatile_zeroize(&mut k_c2s);
    volatile_zeroize(&mut k_s2c);
    keys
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

        let mut ctx = Vec::with_capacity(3 + transcript.len());
        ctx.extend_from_slice(b"v0|");
        ctx.extend_from_slice(&transcript);
        let p0 = directional_keys(&hk, &ctx, initiator);

        let chain = if (caps & CAP_PQ) != 0 {
            let mut info = Vec::with_capacity(17 + transcript.len() + 8);
            info.extend_from_slice(b"tsubasa chain v1|");
            info.extend_from_slice(&transcript);
            info.extend_from_slice(&caps.to_le_bytes());
            let mut ch = [0u8; 32];
            hk.expand(&info, &mut ch).expect("chain key expand");
            Some(ch)
        } else {
            None
        };

        Self {
            id: sid,
            is_initiator: initiator,
            version,
            caps,
            peer_caps,
            state: Mutex::new(SessionState {
                phase: [Some(p0), None],
                send_num: [[0u64; MAX_PATHS]; 2],
                windows: [
                    std::array::from_fn(|_| None),
                    std::array::from_fn(|_| None),
                ],
                chain,
                upgraded: false,
            }),
        }
    }

    #[inline]
    pub fn has_capability(&self, cap: u64) -> bool {
        (self.caps & cap) == cap
    }

    #[inline]
    pub fn header_size(&self) -> usize {
        if self.has_capability(CAP_312) {
            SHORT_HEADER_SIZE
        } else {
            HEADER_SIZE
        }
    }

    #[inline]
    pub fn overhead(&self) -> usize {
        self.header_size() + TAG_SIZE
    }

    #[inline]
    pub fn peer_announced(&self, cap: u64) -> bool {
        (self.peer_caps & cap) != 0
    }

    #[inline]
    pub fn upgraded(&self) -> bool {
        self.state.lock().upgraded
    }

    /// Installs phase-1 post-quantum traffic keys derived from `chain` and `shared`, bound to
    /// `transcript`. Succeeds at most once per `CapPQ` session (`crypto.Session.Upgrade`).
    pub fn upgrade(&self, shared: &[u8], transcript: &[u8]) -> Result<(), TsubasaCryptoError> {
        let mut st = self.state.lock();
        let Some(mut chain) = st.chain.take() else {
            return Err(TsubasaCryptoError::NoUpgrade);
        };
        let (_, hk) = Hkdf::<Sha256>::extract(Some(&chain), shared);
        volatile_zeroize(&mut chain);
        let h = Sha256::digest(transcript);
        let mut ctx = Vec::with_capacity(6 + 32);
        ctx.extend_from_slice(b"pq v1|");
        ctx.extend_from_slice(&h);
        let p1 = directional_keys(&hk, &ctx, self.is_initiator);
        st.phase[1] = Some(p1);
        st.upgraded = true;
        Ok(())
    }

    fn drop_initial_keys(&self) {
        self.state.lock().phase[0] = None;
    }

    /// Counts peer packets admitted across all active paths and both key phases, and how many
    /// packet numbers the peer had used up to the highest counter on each (`crypto.Session.Arrived`).
    pub fn arrived(&self) -> (u64, u64) {
        let st = self.state.lock();
        let mut got = 0u64;
        let mut of = 0u64;
        for ph in &st.windows {
            for w in ph.iter().flatten() {
                if w.initialized {
                    got = got.wrapping_add(w.got);
                    of = of.wrapping_add(w.last.wrapping_add(1));
                }
            }
        }
        (got, of)
    }

    /// Seals a frame under the session's active key phase (phase 1 once upgraded, else phase 0).
    pub fn seal(&self, path: u8, plaintext: &[u8]) -> Vec<u8> {
        self.seal_inner(path, false, plaintext).0
    }

    /// Seals a frame under the session's active key phase and returns `(wire, full_64bit_ctr)`.
    /// Works identically for both 12B headers and 8B `Cap312` short headers.
    pub fn seal_with_ctr(&self, path: u8, plaintext: &[u8]) -> (Vec<u8>, u64) {
        self.seal_inner(path, false, plaintext)
    }

    /// Seals a frame under phase 0 (initial handshake keys) on path 0, even after `upgrade()`.
    /// Used exclusively by the two-step post-quantum `TypeKEM` exchange (`crypto.Session.SealInitial`).
    pub fn seal_initial(&self, plaintext: &[u8]) -> Vec<u8> {
        self.seal_inner(0, true, plaintext).0
    }

    fn seal_inner(&self, path: u8, initial: bool, plaintext: &[u8]) -> (Vec<u8>, u64) {
        assert!((path as usize) < MAX_PATHS, "crypto: path out of range");
        let (ph, keys, num) = {
            let mut st = self.state.lock();
            let ph = if st.upgraded && !initial { 1usize } else { 0usize };
            let keys = st.phase[ph]
                .as_ref()
                .expect("crypto: the session has no keys of that phase")
                .clone();
            let n = st.send_num[ph][path as usize];
            st.send_num[ph][path as usize] = n + 1;
            (ph, keys, n)
        };
        assert!(num <= NUMBER_MASK, "crypto: packet numbers exhausted");
        let ctr: u64 = ((ph as u64) << 63) | ((path as u64) << PATH_SHIFT) | num;
        let head = self.header_size();

        let mut header = [0u8; HEADER_SIZE];
        header[0..4].copy_from_slice(&self.id.to_be_bytes());
        if head == SHORT_HEADER_SIZE {
            header[4] = (ctr >> PATH_SHIFT) as u8;
            header[5] = (ctr >> 16) as u8;
            header[6] = (ctr >> 8) as u8;
            header[7] = ctr as u8;
        } else {
            header[4..12].copy_from_slice(&ctr.to_be_bytes());
        }

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&ctr.to_be_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ct_and_tag = keys
            .send
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: &header[..head],
                },
            )
            .expect("AES-GCM seal");

        let mut out = Vec::with_capacity(head + ct_and_tag.len());
        out.extend_from_slice(&header[..head]);
        out.extend_from_slice(&ct_and_tag);
        (out, ctr)
    }

    pub fn open_packet(&self, wire: &[u8]) -> Result<(Vec<u8>, TsubasaPacketHeader), TsubasaCryptoError> {
        let head = self.header_size();
        if wire.len() < head + TAG_SIZE {
            return Err(TsubasaCryptoError::ShortPacket);
        }
        let pkt_id = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]);
        if pkt_id != self.id {
            return Err(TsubasaCryptoError::WrongSession);
        }
        let path = packet_path(wire);
        let ph = (wire[4] >> 7) as usize;
        if (path as usize) >= MAX_PATHS {
            return Err(TsubasaCryptoError::AuthFailed);
        }
        let (keys, next) = {
            let st = self.state.lock();
            let k = st.phase[ph].clone();
            let nxt = st.windows[ph][path as usize]
                .as_ref()
                .filter(|w| w.initialized)
                .map(|w| w.last.wrapping_add(1))
                .unwrap_or(0);
            (k, nxt)
        };
        let Some(keys) = keys else {
            return Err(TsubasaCryptoError::AuthFailed);
        };

        let ctr = if head == SHORT_HEADER_SIZE {
            let low = ((wire[5] as u64) << 16) | ((wire[6] as u64) << 8) | (wire[7] as u64);
            ((wire[4] as u64) << PATH_SHIFT) | nearest(next, low)
        } else {
            u64::from_be_bytes([
                wire[4], wire[5], wire[6], wire[7], wire[8], wire[9], wire[10], wire[11],
            ])
        };
        let pk = TsubasaPacketHeader::parse(ctr);

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&ctr.to_be_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let pt = keys
            .recv
            .decrypt(
                nonce,
                Payload {
                    msg: &wire[head..],
                    aad: &wire[..head],
                },
            )
            .map_err(|_| TsubasaCryptoError::AuthFailed)?;

        let verdict = {
            let mut st = self.state.lock();
            let w = st.windows[ph][pk.path as usize]
                .get_or_insert_with(|| Box::new(ReplayWindow::new()));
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

    /// Responder side of the 1-RTT X25519+ML-KEM-768 hybrid handshake (`crypto/hybrid.go`).
    pub fn accept_hybrid_path(
        &self,
        init: &HybridInit,
        reply_len: usize,
    ) -> Result<(HybridReply, Option<TsubasaSession>, Option<PathJoin>), TsubasaCryptoError> {
        self.accept_hybrid_path_at(init, reply_len, unix_now())
    }

    pub fn accept_hybrid_path_at(
        &self,
        init: &HybridInit,
        reply_len: usize,
        now_unix: i64,
    ) -> Result<(HybridReply, Option<TsubasaSession>, Option<PathJoin>), TsubasaCryptoError> {
        self.accept_hybrid_path_with_here(init, reply_len, now_unix, None)
    }

    pub fn accept_hybrid_path_with_here(
        &self,
        init: &HybridInit,
        reply_len: usize,
        now_unix: i64,
        here_check: Option<&dyn Fn(u32) -> bool>,
    ) -> Result<(HybridReply, Option<TsubasaSession>, Option<PathJoin>), TsubasaCryptoError> {
        if init.x25519.len() != PUB_SIZE
            || init.kem_key.len() != HYBRID_KEM_KEY_SIZE
            || init.nonce.len() != NONCE_SIZE
            || init.sealed.len() < HYBRID_INIT_MIN
            || reply_len < HYBRID_REPLY_MIN
        {
            return Err(TsubasaCryptoError::ShortPacket);
        }
        let mut aad = Vec::with_capacity(PUB_SIZE + HYBRID_KEM_KEY_SIZE);
        aad.extend_from_slice(&init.x25519);
        aad.extend_from_slice(&init.kem_key);

        let key = hybrid_init_key(&self.psk, &init.x25519);
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| TsubasaCryptoError::AuthFailed)?;
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&init.nonce),
                Payload {
                    msg: &init.sealed,
                    aad: &aad,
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
        let path_join = parse_path_join(&pt[8..]);

        let version = versions[1].min(self.max_ver);
        if version < versions[0] || version < self.min_ver {
            let mut fake_eph = [0u8; PUB_SIZE];
            let mut fake_ct = vec![0u8; HYBRID_KEM_CIPHER_SIZE];
            rand::thread_rng().fill_bytes(&mut fake_eph);
            rand::thread_rng().fill_bytes(&mut fake_ct);
            let reply = self.build_hybrid_reply(
                &init.x25519,
                &fake_eph,
                &fake_ct,
                now_unix,
                0,
                &[self.min_ver, self.max_ver],
                None,
                reply_len,
            )?;
            return Ok((reply, None, path_join));
        }

        let ek = EncapsulationKey768::from_bytes(&init.kem_key)
            .map_err(|_| TsubasaCryptoError::MalformedHandshake)?;
        let mut raw_secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw_secret);
        let secret = StaticSecret::from(raw_secret);
        let eph_s = PublicKey::from(&secret).to_bytes();
        let mut eph_c_arr = [0u8; 32];
        eph_c_arr.copy_from_slice(&init.x25519);
        let dh = secret.diffie_hellman(&PublicKey::from(eph_c_arr));
        if !dh.was_contributory() {
            return Err(TsubasaCryptoError::InvalidPublicKey);
        }
        let (mut shared, ct) = ek.encapsulate();
        let sid: u32 = rand::thread_rng().gen_range(1..=u32::MAX);
        let sess = hybrid_session(
            &self.psk,
            dh.as_bytes(),
            &init.x25519,
            &eph_s,
            sid,
            false,
            version,
            self.caps,
            peer_caps,
            &shared,
            &init.kem_key,
            &ct,
        )?;
        volatile_zeroize(&mut shared);
        let here = path_join.and_then(|pj| {
            if pj.back {
                let present = here_check.map(|f| f(pj.sid)).unwrap_or(true);
                Some(if present { 1u8 } else { 0u8 })
            } else {
                None
            }
        });
        let reply = self.build_hybrid_reply(
            &init.x25519,
            &eph_s,
            &ct,
            now_unix,
            sid,
            &[version],
            here,
            reply_len,
        )?;
        Ok((reply, Some(sess), path_join))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_hybrid_reply(
        &self,
        eph_c: &[u8],
        eph_s: &[u8],
        ct: &[u8],
        now_unix: i64,
        sid: u32,
        versions: &[u8],
        here: Option<u8>,
        reply_len: usize,
    ) -> Result<HybridReply, TsubasaCryptoError> {
        let mut nonce = [0u8; NONCE_SIZE];
        rand::thread_rng().fill_bytes(&mut nonce);
        let mut pt = vec![0u8; reply_len - TAG_SIZE];
        pt[0..8].copy_from_slice(&(now_unix as u64).to_be_bytes());
        pt[8..12].copy_from_slice(&sid.to_be_bytes());
        put_fields(&mut pt, 12, versions, self.caps);
        if let Some(h) = here {
            let at = 12 + 2 + versions.len() + 2 + 8;
            if pt.len() >= at + 3 {
                pt[at] = FIELD_HERE;
                pt[at + 1] = 1;
                pt[at + 2] = h;
            }
        }

        let key = hybrid_reply_key(&self.psk, eph_c, eph_s);
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| TsubasaCryptoError::AuthFailed)?;
        let mut aad = Vec::with_capacity(eph_s.len() + ct.len());
        aad.extend_from_slice(eph_s);
        aad.extend_from_slice(ct);
        let sealed = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &pt, aad: &aad })
            .map_err(|_| TsubasaCryptoError::AuthFailed)?;
        Ok(HybridReply {
            x25519: eph_s.to_vec(),
            kem_cipher: ct.to_vec(),
            nonce: nonce.to_vec(),
            sealed,
        })
    }
}

// MARK: - 1-RTT Hybrid Post-Quantum Handshake (`crypto/hybrid.go`, used by `-look quic` / `-look tls`)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathJoin {
    pub sid: u32,
    pub path: u8,
    pub back: bool,
}

#[derive(Debug, Clone)]
pub struct HybridInit {
    pub x25519: Vec<u8>,  // 32 bytes
    pub kem_key: Vec<u8>, // 1184 bytes
    pub nonce: Vec<u8>,   // 12 bytes
    pub sealed: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HybridReply {
    pub x25519: Vec<u8>,     // 32 bytes
    pub kem_cipher: Vec<u8>, // 1088 bytes
    pub nonce: Vec<u8>,      // 12 bytes
    pub sealed: Vec<u8>,
}

fn hybrid_init_key(psk: &[u8], eph_c: &[u8]) -> [u8; 32] {
    let mut bind = Vec::with_capacity(HYBRID_LABEL.len() + 5 + eph_c.len());
    bind.extend_from_slice(HYBRID_LABEL);
    bind.extend_from_slice(b"init|");
    bind.extend_from_slice(eph_c);
    handshake_key(psk, &bind)
}

fn hybrid_reply_key(psk: &[u8], eph_c: &[u8], eph_s: &[u8]) -> [u8; 32] {
    let mut bind = Vec::with_capacity(HYBRID_LABEL.len() + 6 + eph_c.len() + eph_s.len());
    bind.extend_from_slice(HYBRID_LABEL);
    bind.extend_from_slice(b"reply|");
    bind.extend_from_slice(eph_c);
    bind.extend_from_slice(eph_s);
    handshake_key(psk, &bind)
}

fn find_field(slice: &[u8], want: u8) -> Option<&[u8]> {
    let mut idx = 0usize;
    while slice.len().saturating_sub(idx) >= 2 && slice[idx] != FIELD_END {
        let t = slice[idx];
        let l = slice[idx + 1] as usize;
        if idx + 2 + l > slice.len() {
            return None;
        }
        if t == want {
            return Some(&slice[idx + 2..idx + 2 + l]);
        }
        idx += 2 + l;
    }
    None
}

fn parse_path_join(slice: &[u8]) -> Option<PathJoin> {
    let v = find_field(slice, FIELD_PATH)?;
    let back = v.len() == 6 && v[5] == 1;
    if v.len() != 5 && !back {
        return None;
    }
    let sid = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
    let path = v[4];
    Some(PathJoin { sid, path, back })
}

#[allow(clippy::too_many_arguments)]
fn hybrid_session(
    psk: &[u8],
    dh: &[u8],
    eph_c: &[u8],
    eph_s: &[u8],
    sid: u32,
    initiator: bool,
    version: u8,
    mine_caps: u64,
    peer_caps: u64,
    shared: &[u8],
    kem_key: &[u8],
    kem_cipher: &[u8],
) -> Result<TsubasaSession, TsubasaCryptoError> {
    let s = TsubasaSession::new(
        psk,
        dh,
        eph_c,
        eph_s,
        sid,
        initiator,
        version,
        mine_caps | CAP_PQ,
        peer_caps | CAP_PQ,
    );
    let mut transcript = Vec::with_capacity(HYBRID_LABEL.len() + kem_key.len() + kem_cipher.len());
    transcript.extend_from_slice(HYBRID_LABEL);
    transcript.extend_from_slice(kem_key);
    transcript.extend_from_slice(kem_cipher);
    s.upgrade(shared, &transcript)?;
    s.drop_initial_keys();
    Ok(s)
}

/// 1-RTT X25519 + ML-KEM-768 hybrid handshake initiator (`crypto.HybridInitiator`).
pub struct HybridInitiator {
    psk: [u8; PSK_SIZE],
    secret: StaticSecret,
    dk: DecapsulationKey768,
    ek: Vec<u8>,
    min_ver: u8,
    max_ver: u8,
    caps: u64,
    path: Option<PathJoin>,
    gone: std::sync::atomic::AtomicBool,
}

impl HybridInitiator {
    pub fn new(psk: &[u8], caps: u64) -> Result<Self, TsubasaCryptoError> {
        if psk.len() != PSK_SIZE {
            return Err(TsubasaCryptoError::InvalidPskLength);
        }
        let mut psk_arr = [0u8; PSK_SIZE];
        psk_arr.copy_from_slice(psk);
        let mut raw_secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw_secret);
        let dk = DecapsulationKey768::generate();
        let ek = dk.encapsulation_key_bytes();
        Ok(Self {
            psk: psk_arr,
            secret: StaticSecret::from(raw_secret),
            dk,
            ek,
            min_ver: MIN_PROTOCOL_VERSION,
            max_ver: PROTOCOL_VERSION,
            caps,
            path: None,
            gone: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub fn for_path(&mut self, join: PathJoin) -> &mut Self {
        self.path = Some(join);
        self
    }

    /// Reports whether the server answered a `PathJoin { back: true }` handshake with `fieldHere == 0`
    /// (the session is gone and must be reopened cleanly).
    pub fn gone(&self) -> bool {
        self.gone.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn offer(&mut self, min_ver: u8, max_ver: u8) -> &mut Self {
        self.min_ver = min_ver;
        self.max_ver = max_ver;
        self
    }

    pub fn announce(&mut self, caps: u64) -> &mut Self {
        self.caps = caps;
        self
    }

    pub fn init(&self, sealed_len: usize) -> Result<HybridInit, TsubasaCryptoError> {
        self.init_at(sealed_len, unix_now())
    }

    pub fn init_at(
        &self,
        sealed_len: usize,
        now_unix: i64,
    ) -> Result<HybridInit, TsubasaCryptoError> {
        if sealed_len < HYBRID_INIT_MIN {
            return Err(TsubasaCryptoError::ShortPacket);
        }
        let eph_c = PublicKey::from(&self.secret).to_bytes();
        let key = hybrid_init_key(&self.psk, &eph_c);
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| TsubasaCryptoError::AuthFailed)?;

        let mut nonce = [0u8; NONCE_SIZE];
        rand::thread_rng().fill_bytes(&mut nonce);

        let mut pt = vec![0u8; sealed_len - TAG_SIZE];
        pt[0..8].copy_from_slice(&(now_unix as u64).to_be_bytes());
        put_fields(&mut pt, 8, &[self.min_ver, self.max_ver], self.caps);
        if let Some(pj) = self.path {
            const AT: usize = 8 + 4 + 10;
            let need = if pj.back { AT + 8 } else { AT + 7 };
            if pt.len() < need {
                return Err(TsubasaCryptoError::ShortPacket);
            }
            pt[AT] = FIELD_PATH;
            pt[AT + 1] = if pj.back { 6 } else { 5 };
            pt[AT + 2..AT + 6].copy_from_slice(&pj.sid.to_be_bytes());
            pt[AT + 6] = pj.path;
            if pj.back {
                pt[AT + 7] = 1;
            }
        }

        let mut aad = Vec::with_capacity(PUB_SIZE + self.ek.len());
        aad.extend_from_slice(&eph_c);
        aad.extend_from_slice(&self.ek);

        let sealed = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &pt, aad: &aad })
            .map_err(|_| TsubasaCryptoError::AuthFailed)?;

        Ok(HybridInit {
            x25519: eph_c.to_vec(),
            kem_key: self.ek.clone(),
            nonce: nonce.to_vec(),
            sealed,
        })
    }

    pub fn finish(&self, reply: &HybridReply) -> Result<TsubasaSession, TsubasaCryptoError> {
        self.finish_at(reply, unix_now())
    }

    pub fn finish_at(
        &self,
        reply: &HybridReply,
        now_unix: i64,
    ) -> Result<TsubasaSession, TsubasaCryptoError> {
        if reply.x25519.len() != PUB_SIZE
            || reply.kem_cipher.len() != HYBRID_KEM_CIPHER_SIZE
            || reply.nonce.len() != NONCE_SIZE
            || reply.sealed.len() < HYBRID_REPLY_MIN
        {
            return Err(TsubasaCryptoError::ShortPacket);
        }
        let eph_c = PublicKey::from(&self.secret).to_bytes();
        let key = hybrid_reply_key(&self.psk, &eph_c, &reply.x25519);
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| TsubasaCryptoError::AuthFailed)?;

        let mut aad = Vec::with_capacity(PUB_SIZE + HYBRID_KEM_CIPHER_SIZE);
        aad.extend_from_slice(&reply.x25519);
        aad.extend_from_slice(&reply.kem_cipher);

        let pt = cipher
            .decrypt(
                Nonce::from_slice(&reply.nonce),
                Payload {
                    msg: &reply.sealed,
                    aad: &aad,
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
        let is_gone = find_field(&pt[12..], FIELD_HERE) == Some(&[0]);
        self.gone
            .store(is_gone, std::sync::atomic::Ordering::Release);

        let mut eph_s_arr = [0u8; 32];
        eph_s_arr.copy_from_slice(&reply.x25519);
        let dh = self.secret.diffie_hellman(&PublicKey::from(eph_s_arr));
        if !dh.was_contributory() {
            return Err(TsubasaCryptoError::InvalidPublicKey);
        }
        let mut shared = self
            .dk
            .decapsulate(&reply.kem_cipher)
            .map_err(|_| TsubasaCryptoError::AuthFailed)?;
        let res = hybrid_session(
            &self.psk,
            dh.as_bytes(),
            &eph_c,
            &reply.x25519,
            sid,
            true,
            versions[0],
            self.caps,
            peer_caps,
            &shared,
            &self.ek,
            &reply.kem_cipher,
        );
        volatile_zeroize(&mut shared);
        res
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

    #[test]
    fn cap312_short_header_24bit_wraparound_and_capback_here_field() {
        assert_eq!(CAP_310, (1 << 7) | (1 << 8));
        assert_eq!(CAP_BACK, 1 << 12);
        assert_eq!(CAP_312, 1 << 15);

        let psk = [0x91u8; PSK_SIZE];
        let init = TsubasaInitiator::new(&psk, CAPABILITIES).unwrap();
        let resp = TsubasaResponder::new(&psk, CAPABILITIES).unwrap();
        let hello = init.make_hello().unwrap();
        let (resp_pkt, srv) = resp.accept(&hello).unwrap();
        let cli = init.finish(&resp_pkt).unwrap();

        assert!(cli.has_capability(CAP_312));
        assert_eq!(cli.header_size(), SHORT_HEADER_SIZE);
        assert_eq!(cli.overhead(), SHORT_OVERHEAD);
        assert_eq!(srv.header_size(), SHORT_HEADER_SIZE);

        // Seal & open across 2^24 counter boundary
        {
            let mut st = cli.state.lock();
            st.send_num[0][3] = (1 << 24) - 2;
        }
        {
            let mut st = srv.state.lock();
            let mut w = ReplayWindow::new();
            assert_eq!(w.admit((1 << 24) - 3), ReplayVerdict::Accepted);
            st.windows[0][3] = Some(Box::new(w));
        }
        for expected in [(1u64 << 24) - 2, (1u64 << 24) - 1, 1u64 << 24, (1u64 << 24) + 1] {
            let wire = cli.seal(3, b"short-hdr-msg");
            assert_eq!(wire.len(), SHORT_OVERHEAD + 13);
            assert_eq!(packet_path(&wire), 3);
            let (pt, hdr) = srv.open_packet(&wire).expect("open across 2^24 wrap");
            assert_eq!(pt, b"short-hdr-msg");
            assert_eq!(hdr.path, 3);
            assert_eq!(hdr.number, expected);
        }

        // CapBack PathJoin { back: true } + FIELD_HERE = 0 -> initiator.gone() == true
        let mut hi = HybridInitiator::new(&psk, CAPABILITIES).unwrap();
        hi.for_path(PathJoin {
            sid: 0x1234_5678,
            path: 2,
            back: true,
        });
        let h_init = hi.init(96).unwrap();
        let (h_reply, _, pj) = resp
            .accept_hybrid_path_with_here(&h_init, 96, unix_now(), Some(&|_| false))
            .unwrap();
        assert_eq!(
            pj,
            Some(PathJoin {
                sid: 0x1234_5678,
                path: 2,
                back: true,
            })
        );
        let _ = hi.finish(&h_reply).unwrap();
        assert!(hi.gone(), "fieldHere=0 must mark HybridInitiator::gone() == true");
    }
}
