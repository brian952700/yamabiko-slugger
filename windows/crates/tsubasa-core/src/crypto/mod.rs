use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use parking_lot::Mutex;
use rand::RngCore;
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

pub const OVERHEAD: usize = 28; // sid(4) + counter(8) + GCM tag(16)
pub const HS_PAD_MIN: usize = 128;
pub const HS_PAD_MAX: usize = 276;
pub const PSK_SIZE: usize = 32;
pub const MAX_PATHS: usize = 16;
pub const PROTOCOL_VERSION: u8 = 1;
pub const MIN_PROTOCOL_VERSION: u8 = 1;
pub const CAP_PQ: u64 = 1 << 0;
pub const CAP_STREAM: u64 = 1 << 1;
pub const CAP_DATAGRAM: u64 = 1 << 2;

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

fn rand_handshake_len() -> usize {
    let span = (HS_PAD_MAX - HS_PAD_MIN + 1) as u16;
    let mut rb = [0u8; 2];
    rand::thread_rng().fill_bytes(&mut rb);
    let v = u16::from_be_bytes(rb);
    HS_PAD_MIN + (v % span) as usize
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
        }
    }

    pub fn admit(&mut self, ctr: u64) -> ReplayVerdict {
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
        caps: u64,
    ) -> Self {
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
            self.caps & peer_caps,
        ))
    }
}
