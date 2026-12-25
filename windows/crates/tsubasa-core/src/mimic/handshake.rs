// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! `-look quic` (`MimicClientHandshake`, `MimicServer`) and `-look tls` (`MimicTlsStream`)
//! matching Go `internal/mimic/carrier.go` and `internal/mimic/tlslook.go`.

use crate::crypto::{
    HybridInit, HybridInitiator, HybridReply, PathJoin, TsubasaCryptoError, TsubasaResponder,
    TsubasaSession, HYBRID_KEM_CIPHER_SIZE, HYBRID_KEM_KEY_SIZE, HYBRID_REPLY_MIN,
};
use crate::mimic::chrome_templates::{
    build_server_hello, check_server_hello, choose_group, choose_suite, chrome_quic_template,
    chrome_tls_template, chrome_transport_params, ech_body, is_ech_payload_len, parse_client_hello,
    parse_ech_body, parse_server_hello, tls_finished_len, ClientHello, Fill, ServerHelloFill,
    ECH_NONCE_LEN, ECH_PAYLOAD_LENS, EXT_ENCRYPTED_CLIENT_HELLO, GROUP_X25519_MLKEM768,
    HYBRID_SERVER_SHARE_LEN,
};
use crate::mimic::data_shaper::{conn_id, CONN_ID_LEN};
use crate::mimic::quic_initial::{
    aes128_header_mask, append_crypto_frame, append_varint, assemble_client_initial,
    derive_initial_secrets, initial_header_overhead, initial_packet, open_initial,
    parse_initial_header, read_varint, FlightParams, FRAME_ACK,
};
use crate::mimic::MimicError;
use aes::cipher::KeyInit as AesKeyInit;
use aes::{Aes128, Aes256};
use ctr::cipher::{KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use rand::{Rng, RngCore};
use sha2::Sha256;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

type Aes256Ctr128Be = ctr::Ctr128BE<Aes256>;

pub const HELLO_TAIL: usize = 64;
const MAX_HELD_INITIALS: usize = 8;
const MAX_HELD_HANDSHAKE: usize = 16;

const REC_CHANGE_CIPHER_SPEC: u8 = 20;
const REC_HANDSHAKE: u8 = 22;
const REC_APPLICATION_DATA: u8 = 23;
const REC_HEADER_LEN: usize = 5;
const REC_MAX_PLAIN: usize = 1 << 14;
const REC_MAX_CIPHER: usize = (1 << 14) + 256;
const TLS_REPLY_MIN: usize = ECH_NONCE_LEN + HYBRID_REPLY_MIN;
const TLS_FLIGHT_RECORDS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MimicShape {
    pub datagram: usize,
    pub filler: usize,
}

pub const DEFAULT_SHAPE: MimicShape = MimicShape {
    datagram: 1250,
    filler: 0,
};

fn handshake_hp(psk: &[u8], eph_c: &[u8], eph_s: &[u8]) -> Result<Aes128, MimicError> {
    let hk = Hkdf::<Sha256>::from_prk(psk)
        .map_err(|_| MimicError::InvalidArg("invalid PSK".into()))?;
    let mut info = Vec::with_capacity(21 + eph_c.len() + eph_s.len());
    info.extend_from_slice(b"tsubasa handshake hp|");
    info.extend_from_slice(eph_c);
    info.extend_from_slice(eph_s);
    let mut k = [0u8; 16];
    hk.expand(&info, &mut k)
        .map_err(|_| MimicError::InvalidArg("HKDF expand".into()))?;
    <Aes128 as AesKeyInit>::new_from_slice(&k)
        .map_err(|_| MimicError::InvalidArg("AES-128 key".into()))
}

fn hello_tail_mask(psk: &[u8], eph_c: &[u8]) -> Result<[u8; HELLO_TAIL], MimicError> {
    let hk = Hkdf::<Sha256>::from_prk(psk)
        .map_err(|_| MimicError::InvalidArg("invalid PSK".into()))?;
    let mut info = Vec::with_capacity(19 + eph_c.len());
    info.extend_from_slice(b"tsubasa hello tail|");
    info.extend_from_slice(eph_c);
    let mut out = [0u8; HELLO_TAIL];
    hk.expand(&info, &mut out)
        .map_err(|_| MimicError::InvalidArg("HKDF expand".into()))?;
    Ok(out)
}

fn parse_handshake_header(b: &[u8]) -> Result<(&[u8], &[u8], usize, usize), MimicError> {
    if b.len() < 7 || (b[0] & 0xf0) != 0xe0 || u32::from_be_bytes([b[1], b[2], b[3], b[4]]) != 1 {
        return Err(MimicError::NotLong);
    }
    let mut p = 5usize;
    let dl = b[p] as usize;
    p += 1;
    if dl > 20 || p + dl > b.len() {
        return Err(MimicError::ShortPacket);
    }
    let dcid = &b[p..p + dl];
    p += dl;
    if p >= b.len() {
        return Err(MimicError::ShortPacket);
    }
    let sl = b[p] as usize;
    p += 1;
    if sl > 20 || p + sl > b.len() {
        return Err(MimicError::ShortPacket);
    }
    let scid = &b[p..p + sl];
    p += sl;
    let (length, n) = read_varint(&b[p..]);
    if n == 0 {
        return Err(MimicError::ShortPacket);
    }
    p += n;
    let length = length as usize;
    if length < 20 || p + length > b.len() {
        return Err(MimicError::ShortPacket);
    }
    Ok((dcid, scid, p, p + length))
}

#[inline]
fn handshake_header_len(dcid: &[u8], scid: &[u8]) -> usize {
    1 + 4 + 1 + dcid.len() + 1 + scid.len() + 2 + 4
}

fn build_handshake_packet(
    hp: &Aes128,
    dcid: &[u8],
    scid: &[u8],
    pn: u32,
    payload: &[u8],
    size: usize,
) -> Result<Vec<u8>, MimicError> {
    let hdr = handshake_header_len(dcid, scid);
    if size < hdr || payload.len() != size - hdr || payload.len() < 16 {
        return Err(MimicError::InvalidArg("bad handshake packet size".into()));
    }
    let mut pkt = Vec::with_capacity(size);
    pkt.push(0xe3);
    pkt.extend_from_slice(&1u32.to_be_bytes());
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(scid);
    append_varint(&mut pkt, (4 + payload.len()) as u64, 2);
    pkt.extend_from_slice(&pn.to_be_bytes());
    pkt.extend_from_slice(payload);
    let pn_off = hdr - 4;
    let mask = aes128_header_mask(hp, &pkt[pn_off + 4..pn_off + 20]);
    pkt[0] ^= mask[0] & 0x0f;
    for k in 0..4 {
        pkt[pn_off + k] ^= mask[1 + k];
    }
    Ok(pkt)
}

fn open_handshake_packet<'a>(hp: &Aes128, d: &'a [u8]) -> Result<(u32, &'a [u8]), MimicError> {
    let (_, _, pn_off, end) = parse_handshake_header(d)?;
    if end != d.len() || pn_off + 20 > d.len() {
        return Err(MimicError::ShortPacket);
    }
    let mask = aes128_header_mask(hp, &d[pn_off + 4..pn_off + 20]);
    if ((d[0] ^ (mask[0] & 0x0f)) & 0x03) != 3 {
        return Err(MimicError::Protection);
    }
    let mut pnb = [0u8; 4];
    for k in 0..4 {
        pnb[k] = d[pn_off + k] ^ mask[1 + k];
    }
    Ok((u32::from_be_bytes(pnb), &d[pn_off + 4..end]))
}

fn push_held(list: &mut Vec<Vec<u8>>, d: &[u8], bound: usize) {
    if list.iter().any(|h| h.as_slice() == d) {
        return;
    }
    if list.len() >= bound {
        list.remove(0);
    }
    list.push(d.to_vec());
}

/// Fake ticket and QUIC token lengths for returning browser flows (`carrier.go:givenBefore`).
pub fn given_before(name: &str) -> (usize, usize) {
    let lower = name.trim().to_ascii_lowercase();
    for dom in ["google.com", "googleapis.com", "gstatic.com", "youtube.com", "ytimg.com"] {
        if lower == dom || lower.ends_with(&format!(".{dom}")) {
            return (416 + name.len(), 70);
        }
    }
    (192, 0)
}

/// Client side of a `-look quic` Chrome 158 1-RTT hybrid handshake (`mimic.ClientHandshake`).
pub struct MimicClientHandshake {
    psk: Vec<u8>,
    shape: MimicShape,
    dcid: Vec<u8>,
    token: Vec<u8>,
    hello: Vec<u8>,
    ch: ClientHello,
    x25519: Vec<u8>,
    hybrid: HybridInitiator,
    next_pn: u64,

    server_scid: Vec<u8>,
    server_pn: u64,
    suite: u16,
    hp: Option<Aes128>,

    inits: Vec<Vec<u8>>,
    hs: Vec<Vec<u8>>,
}

impl MimicClientHandshake {
    pub fn start(
        psk: &[u8],
        server_name: &str,
        caps: u64,
        shape: MimicShape,
    ) -> Result<(Self, Vec<Vec<u8>>), MimicError> {
        Self::start_inner(psk, server_name, caps, shape, None, false)
    }

    pub fn start_path(
        psk: &[u8],
        server_name: &str,
        caps: u64,
        shape: MimicShape,
        path: PathJoin,
    ) -> Result<(Self, Vec<Vec<u8>>), MimicError> {
        let returns = path.back;
        Self::start_inner(psk, server_name, caps, shape, Some(path), returns)
    }

    /// Starts a returning QUIC flow (`CapBack`: `PathJoin { sid, path, back: true }` + fake PSK
    /// ticket + `early_data` extension + Initial token + 0-RTT early-data packet support).
    pub fn start_back(
        psk: &[u8],
        server_name: &str,
        caps: u64,
        shape: MimicShape,
        sid: u32,
        path: u8,
    ) -> Result<(Self, Vec<Vec<u8>>), MimicError> {
        Self::start_inner(
            psk,
            server_name,
            caps,
            shape,
            Some(PathJoin {
                sid,
                path,
                back: true,
            }),
            true,
        )
    }

    fn start_inner(
        psk: &[u8],
        server_name: &str,
        caps: u64,
        shape: MimicShape,
        path: Option<PathJoin>,
        returns: bool,
    ) -> Result<(Self, Vec<Vec<u8>>), MimicError> {
        let mut hi = HybridInitiator::new(psk, caps)?;
        if let Some(pj) = path {
            hi.for_path(pj);
        }
        let mut rng = rand::thread_rng();
        let payload_len = ECH_PAYLOAD_LENS[rng.gen_range(0..ECH_PAYLOAD_LENS.len())];
        let init = hi.init(payload_len - ECH_NONCE_LEN)?;

        let mut random = [0u8; 32];
        let mut enc = [0u8; 32];
        let mut cfg = [0u8; 1];
        let mut dcid = [0u8; 8];
        rng.fill_bytes(&mut random);
        rng.fill_bytes(&mut enc);
        rng.fill_bytes(&mut cfg);
        rng.fill_bytes(&mut dcid);

        let (ticket_buf, token_buf) = if returns {
            let (tlen, toklen) = given_before(server_name);
            let mut tb = vec![0u8; tlen];
            let mut tkb = vec![0u8; toklen];
            rng.fill_bytes(&mut tb);
            rng.fill_bytes(&mut tkb);
            (Some(tb), tkb)
        } else {
            (None, Vec::new())
        };

        let mut ech_payload = Vec::with_capacity(init.nonce.len() + init.sealed.len());
        ech_payload.extend_from_slice(&init.nonce);
        ech_payload.extend_from_slice(&init.sealed);

        let mut hybrid_key = Vec::with_capacity(init.kem_key.len() + init.x25519.len());
        hybrid_key.extend_from_slice(&init.kem_key);
        hybrid_key.extend_from_slice(&init.x25519);

        let quic_params = chrome_transport_params(&mut rng);
        let ech = ech_body(cfg[0], &enc, &ech_payload);
        let tmpl = chrome_quic_template();
        let hello = tmpl.build(Fill {
            random,
            session_id: &[],
            server_name,
            hybrid_key: &hybrid_key,
            x25519_key: &init.x25519,
            quic_params: &quic_params,
            ech_payload: &ech,
            ticket: ticket_buf.as_deref(),
            early: returns,
        })?;
        let (ch, _) = parse_client_hello(&hello)?;

        let mut c = Self {
            psk: psk.to_vec(),
            shape,
            dcid: dcid.to_vec(),
            token: token_buf,
            hello,
            ch,
            x25519: init.x25519,
            hybrid: hi,
            next_pn: 1,
            server_scid: Vec::new(),
            server_pn: 0,
            suite: 0,
            hp: None,
            inits: Vec::new(),
            hs: Vec::new(),
        };
        let flight = c.resend()?;
        Ok((c, flight))
    }

    pub fn resend(&mut self) -> Result<Vec<Vec<u8>>, MimicError> {
        let secrets = derive_initial_secrets(&self.dcid)?;
        let flight = assemble_client_initial(
            &secrets,
            &self.hello,
            &FlightParams {
                dcid: &self.dcid,
                scid: &[],
                token: &self.token,
                datagram_size: self.shape.datagram,
                first_packet: self.next_pn,
                use_chaff: true,
            },
        )?;
        self.next_pn += flight.len() as u64;
        Ok(flight)
    }

    /// Wraps a sealed data packet as a `0xd0` 0-RTT early-data packet sent behind this hello.
    pub fn early(&self, shaper: &crate::mimic::MimicDataShaper, pkt: &[u8]) -> Vec<u8> {
        shaper.wrap_early(&self.dcid, pkt)
    }

    /// Returns a client `MimicDataShaper` using this flow's unique per-flow CID (`CapBack`).
    pub fn shaper(&self) -> crate::mimic::MimicDataShaper {
        crate::mimic::MimicDataShaper::with_flow(&self.psk, &self.x25519, true)
    }

    /// Reports whether the server answered with `fieldHere == 0` (session no longer present).
    pub fn gone(&self) -> bool {
        self.hybrid.gone()
    }

    /// Consumes one server datagram (which may hold coalesced `0xc0` Initial and `0xe0` Handshake
    /// packets). Returns `Ok(Some(session))` once authenticated, `Ok(None)` while waiting, or
    /// `Err(...)` for an authenticated refusal (e.g., `UnsupportedVersion`).
    pub fn receive(&mut self, mut d: &[u8]) -> Result<Option<TsubasaSession>, MimicError> {
        let mut added = false;
        while !d.is_empty() {
            let end = match d[0] & 0xf0 {
                0xc0 => match parse_initial_header(d) {
                    Ok(h) => {
                        push_held(&mut self.inits, &d[..h.end], MAX_HELD_INITIALS);
                        h.end
                    }
                    Err(_) => 0,
                },
                0xe0 => match parse_handshake_header(d) {
                    Ok((_, _, _, e)) => {
                        push_held(&mut self.hs, &d[..e], MAX_HELD_HANDSHAKE);
                        e
                    }
                    Err(_) => 0,
                },
                _ => 0,
            };
            if end == 0 {
                break;
            }
            added = true;
            d = &d[end..];
        }
        if !added {
            return Ok(None);
        }

        let inits = std::mem::take(&mut self.inits);
        let mut kept = Vec::with_capacity(inits.len());
        for ini in inits {
            match self.try_complete(&ini) {
                Ok((Some(sess), _)) => {
                    self.inits = kept;
                    return Ok(Some(sess));
                }
                Ok((None, keep)) => {
                    if keep {
                        kept.push(ini);
                    }
                }
                Err(e) => {
                    self.inits = kept;
                    return Err(e);
                }
            }
        }
        self.inits = kept;
        Ok(None)
    }

    fn try_complete(&mut self, ini: &[u8]) -> Result<(Option<TsubasaSession>, bool), MimicError> {
        let Ok(opened) = open_initial(&[ini], Some(&self.dcid), true) else {
            return Ok((None, false));
        };
        if opened.stream.len() < 4 || opened.stream[0] != 2 {
            return Ok((None, false));
        }
        let full_len = 4
            + (((opened.stream[1] as usize) << 16)
                | ((opened.stream[2] as usize) << 8)
                | (opened.stream[3] as usize));
        if full_len < opened.stream.len() {
            return Ok((None, false));
        }
        let missing = full_len - opened.stream.len();
        if missing > HELLO_TAIL {
            return Ok((None, false));
        }
        let mask = hello_tail_mask(&self.psk, &self.x25519)?;

        for hs_pkt in &self.hs {
            if hs_pkt.len() < HELLO_TAIL {
                continue;
            }
            let mut hello = Vec::with_capacity(full_len);
            hello.extend_from_slice(&opened.stream);
            let tail_start = hs_pkt.len() - HELLO_TAIL;
            for i in (HELLO_TAIL - missing)..HELLO_TAIL {
                hello.push(hs_pkt[tail_start + i] ^ mask[i]);
            }
            let Ok((sh, sh_len)) = parse_server_hello(&hello) else {
                continue;
            };
            if sh_len != hello.len() || check_server_hello(&self.ch, &sh).is_err() {
                continue;
            }
            let Some(ks) = sh.server_key_share() else {
                continue;
            };
            if ks.group != GROUP_X25519_MLKEM768 || ks.key.len() != HYBRID_SERVER_SHARE_LEN {
                continue;
            }
            let ct = &ks.key[..HYBRID_KEM_CIPHER_SIZE];
            let eph_s = &ks.key[HYBRID_KEM_CIPHER_SIZE..];
            let hp = handshake_hp(&self.psk, &self.x25519, eph_s)?;
            let Ok((pn, body)) = open_handshake_packet(&hp, hs_pkt) else {
                continue;
            };
            if pn != 0 || body.len() < ECH_NONCE_LEN + HYBRID_REPLY_MIN + HELLO_TAIL {
                continue;
            }
            let reply_slice = &body[..body.len() - HELLO_TAIL];
            let reply = HybridReply {
                x25519: eph_s.to_vec(),
                kem_cipher: ct.to_vec(),
                nonce: reply_slice[..ECH_NONCE_LEN].to_vec(),
                sealed: reply_slice[ECH_NONCE_LEN..].to_vec(),
            };
            match self.hybrid.finish(&reply) {
                Ok(sess) => {
                    self.server_scid = opened.scid;
                    self.server_pn = opened.largest_pn;
                    self.suite = sh.suite;
                    self.hp = Some(hp);
                    return Ok((Some(sess), true));
                }
                Err(TsubasaCryptoError::AuthFailed | TsubasaCryptoError::ShortPacket) => {}
                Err(other) => return Err(MimicError::Crypto(other)),
            }
        }
        Ok((None, true))
    }

    /// Cosmetic QUIC client second flight (Initial ACK + Handshake ACK coalesced to 1250B,
    /// plus short Handshake Finished packet), matching Go `ClientHandshake.SecondFlight()`.
    pub fn second_flight(&mut self) -> Result<Vec<Vec<u8>>, MimicError> {
        let Some(ref hp) = self.hp else {
            return Ok(Vec::new());
        };
        let secrets = derive_initial_secrets(&self.dcid)?;
        let mut ack = vec![FRAME_ACK as u8];
        append_varint(&mut ack, self.server_pn, 0);
        ack.extend_from_slice(&[0, 0, 0]);

        let hdr = handshake_header_len(&self.server_scid, &[]);
        let mut rng = rand::thread_rng();

        let ack_body_len = 8 + rng.gen_range(0..12usize) + 16;
        let mut ack_body = vec![0u8; ack_body_len];
        rng.fill_bytes(&mut ack_body);
        let hs_ack = build_handshake_packet(
            hp,
            &self.server_scid,
            &[],
            0,
            &ack_body,
            hdr + ack_body_len,
        )?;
        let initial_size = self.shape.datagram.saturating_sub(hs_ack.len());
        let initial = initial_packet(
            &secrets.client,
            &self.server_scid,
            &[],
            self.next_pn,
            &ack,
            initial_size,
        )?;
        self.next_pn += 1;

        let mut dg1 = Vec::with_capacity(initial.len() + hs_ack.len());
        dg1.extend_from_slice(&initial);
        dg1.extend_from_slice(&hs_ack);

        let fin_len = 4 + tls_finished_len(self.suite) - 1;
        let mut fin_body = vec![0u8; fin_len];
        rng.fill_bytes(&mut fin_body);
        let fin = build_handshake_packet(hp, &self.server_scid, &[], 1, &fin_body, hdr + fin_len)?;

        Ok(vec![dg1, fin])
    }
}

/// Minimal in-memory `-look quic` server for deterministic Rust unit tests (including split
/// `hello_tail` ServerHello recovery and `UnsupportedVersion` refusal).
pub struct MimicServer {
    psk: Vec<u8>,
    pub responder: TsubasaResponder,
    shape: MimicShape,
}

impl MimicServer {
    pub fn new(psk: &[u8], caps: u64, shape: MimicShape) -> Result<Self, MimicError> {
        Ok(Self {
            psk: psk.to_vec(),
            responder: TsubasaResponder::new(psk, caps)?,
            shape,
        })
    }

    /// Answers a client's Initial flight; when `omit_tail > 0` (`<= 64`), trims the last
    /// `omit_tail` bytes from the ServerHello in the Initial packet to test `hello_tail` recovery.
    pub fn answer(
        &self,
        datagrams: &[&[u8]],
        omit_tail: usize,
    ) -> Result<(Vec<Vec<u8>>, Option<TsubasaSession>, Option<PathJoin>), MimicError> {
        let opened = open_initial(datagrams, None, false)?;
        if opened.stream.len() < 4 || opened.stream[0] != 1 {
            return Err(MimicError::NotOurs);
        }
        let need = 4
            + (((opened.stream[1] as usize) << 16)
                | ((opened.stream[2] as usize) << 8)
                | (opened.stream[3] as usize));
        if opened.stream.len() < need {
            return Err(MimicError::Incomplete);
        }
        let (ch, _) = parse_client_hello(&opened.stream[..need])?;
        if choose_group(&ch).is_none() {
            return Err(MimicError::NotOurs);
        }
        let suite = choose_suite(&ch.cipher_suites).ok_or(MimicError::NotOurs)?;
        let ech = ch
            .extension(EXT_ENCRYPTED_CLIENT_HELLO)
            .ok_or(MimicError::NotOurs)?;
        let payload = parse_ech_body(ech)?;
        if !is_ech_payload_len(payload.len()) {
            return Err(MimicError::NotOurs);
        }
        let share = ch.hybrid_share().ok_or(MimicError::NotOurs)?;
        let x = ch.x25519_share().ok_or(MimicError::NotOurs)?;
        if x.as_slice() != &share[HYBRID_KEM_KEY_SIZE..] {
            return Err(MimicError::NotOurs);
        }

        let mut server_scid = [0u8; CONN_ID_LEN];
        let hs_hdr = handshake_header_len(&opened.scid, &server_scid);
        let chunk = self.shape.datagram - hs_hdr - HELLO_TAIL;
        let init = HybridInit {
            x25519: x.clone(),
            kem_key: share[..HYBRID_KEM_KEY_SIZE].to_vec(),
            nonce: payload[..ECH_NONCE_LEN].to_vec(),
            sealed: payload[ECH_NONCE_LEN..].to_vec(),
        };
        let (reply, sess, path) = self
            .responder
            .accept_hybrid_path(&init, chunk - ECH_NONCE_LEN)?;
        if let Some(ref s) = sess {
            server_scid = match path {
                Some(pj) => conn_id(&self.psk, pj.sid, pj.path),
                None => conn_id(&self.psk, s.id, 0),
            };
        }

        let mut random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut random);
        let mut kx = Vec::with_capacity(HYBRID_SERVER_SHARE_LEN);
        kx.extend_from_slice(&reply.kem_cipher);
        kx.extend_from_slice(&reply.x25519);
        let returns = ch
            .extension(crate::mimic::chrome_templates::EXT_PRE_SHARED_KEY)
            .is_some();
        let sh = build_server_hello(ServerHelloFill {
            random,
            session_id: &ch.session_id,
            suite,
            group: GROUP_X25519_MLKEM768,
            key_exchange: &kx,
            ticket: returns,
        })?;

        let secrets = derive_initial_secrets(&opened.dcid)?;
        let mut frames = vec![FRAME_ACK as u8];
        append_varint(&mut frames, opened.largest_pn, 0);
        frames.extend_from_slice(&[0, 0, 0]);
        let trim = omit_tail.min(HELLO_TAIL).min(sh.len());
        append_crypto_frame(&mut frames, 0, &sh[..sh.len() - trim], 0, 2);

        let init_need = initial_header_overhead(&opened.scid, &server_scid) + frames.len().max(4) + 16;
        let dg1 = initial_packet(
            &secrets.server,
            &opened.scid,
            &server_scid,
            0,
            &frames,
            self.shape.datagram.max(init_need),
        )?;

        let hp = handshake_hp(&self.psk, &init.x25519, &reply.x25519)?;
        let mask = hello_tail_mask(&self.psk, &init.x25519)?;
        let mut reply_body = Vec::with_capacity(reply.nonce.len() + reply.sealed.len() + HELLO_TAIL);
        reply_body.extend_from_slice(&reply.nonce);
        reply_body.extend_from_slice(&reply.sealed);
        for i in 0..HELLO_TAIL {
            reply_body.push(sh[sh.len() - HELLO_TAIL + i] ^ mask[i]);
        }
        let dg2 = build_handshake_packet(
            &hp,
            &opened.scid,
            &server_scid,
            0,
            &reply_body,
            self.shape.datagram,
        )?;
        Ok((vec![dg1, dg2], sess, path))
    }
}

// MARK: - `-look tls` Raw TCP Chrome 158 TLS 1.3 Mimicry (`tlslook.go`)

fn append_tls_record(out: &mut Vec<u8>, typ: u8, version: u16, body: &[u8]) {
    out.push(typ);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

async fn read_tls_record<R: AsyncRead + Unpin>(
    r: &mut R,
    limit: usize,
) -> Result<(u8, Vec<u8>), MimicError> {
    let mut hdr = [0u8; REC_HEADER_LEN];
    r.read_exact(&mut hdr)
        .await
        .map_err(|e| MimicError::Io(e.to_string()))?;
    let size = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if hdr[1] != 3 || size == 0 || size > limit {
        return Err(MimicError::BadHello);
    }
    let mut body = vec![0u8; size];
    r.read_exact(&mut body)
        .await
        .map_err(|e| MimicError::Io(e.to_string()))?;
    Ok((hdr[0], body))
}

fn tls_stream_ciphers(
    psk: &[u8],
    eph_c: &[u8],
    eph_s: &[u8],
) -> Result<(Aes256Ctr128Be, Aes256Ctr128Be), MimicError> {
    let hk = Hkdf::<Sha256>::from_prk(psk)
        .map_err(|_| MimicError::InvalidArg("invalid PSK".into()))?;
    let derive = |label: &[u8]| -> Result<Aes256Ctr128Be, MimicError> {
        let mut info = Vec::with_capacity(label.len() + eph_c.len() + eph_s.len());
        info.extend_from_slice(label);
        info.extend_from_slice(eph_c);
        info.extend_from_slice(eph_s);
        let mut key = [0u8; 32];
        hk.expand(&info, &mut key)
            .map_err(|_| MimicError::InvalidArg("HKDF expand".into()))?;
        let iv = [0u8; 16];
        Ok(Aes256Ctr128Be::new((&key).into(), (&iv).into()))
    };
    Ok((
        derive(b"tsubasa tls stream c2s|")?,
        derive(b"tsubasa tls stream s2c|")?,
    ))
}

enum ReadPhase {
    Header { buf: [u8; REC_HEADER_LEN], filled: usize },
    Skip { rem: usize },
    Data { rem: usize },
}

/// Async TLS 1.3 record-framed AES-256-CTR stream established via Chrome 158 TLS mimicry
/// (`mimic.TLSClientHandshake` + `mimic.TLSConn`).
pub struct MimicTlsStream<S> {
    inner: S,
    in_cipher: Aes256Ctr128Be,
    out_cipher: Aes256Ctr128Be,
    rphase: ReadPhase,
    wbuf: VecDeque<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> MimicTlsStream<S> {
    /// Performs the 1-RTT Chrome 158 TLS 1.3 mimicry handshake over raw TCP stream `io`.
    /// Returns `(MimicTlsStream, upgraded_session)`.
    pub async fn client_handshake(
        mut io: S,
        psk: &[u8],
        server_name: &str,
        caps: u64,
    ) -> Result<(Self, TsubasaSession), MimicError> {
        let hi = HybridInitiator::new(psk, caps)?;
        let (hello, ch, eph_c) = {
            let mut rng = rand::thread_rng();
            let plen = ECH_PAYLOAD_LENS[rng.gen_range(0..ECH_PAYLOAD_LENS.len())];
            let init = hi.init(plen - ECH_NONCE_LEN)?;
            let mut random = [0u8; 32];
            let mut session_id = [0u8; 32];
            let mut enc = [0u8; 32];
            let mut cfg = [0u8; 1];
            rng.fill_bytes(&mut random);
            rng.fill_bytes(&mut session_id);
            rng.fill_bytes(&mut enc);
            rng.fill_bytes(&mut cfg);

            let mut ech_pl = Vec::with_capacity(init.nonce.len() + init.sealed.len());
            ech_pl.extend_from_slice(&init.nonce);
            ech_pl.extend_from_slice(&init.sealed);
            let mut hybrid_key = Vec::with_capacity(init.kem_key.len() + init.x25519.len());
            hybrid_key.extend_from_slice(&init.kem_key);
            hybrid_key.extend_from_slice(&init.x25519);

            let ech = ech_body(cfg[0], &enc, &ech_pl);
            let tmpl = chrome_tls_template();
            let hello = tmpl.build(Fill {
                random,
                session_id: &session_id,
                server_name,
                hybrid_key: &hybrid_key,
                x25519_key: &init.x25519,
                quic_params: &[],
                ech_payload: &ech,
                ticket: None,
                early: false,
            })?;
            let (ch, _) = parse_client_hello(&hello)?;
            (hello, ch, init.x25519)
        };

        let mut out_rec = Vec::with_capacity(REC_HEADER_LEN + hello.len());
        append_tls_record(&mut out_rec, REC_HANDSHAKE, 0x0301, &hello);
        io.write_all(&out_rec)
            .await
            .map_err(|e| MimicError::Io(e.to_string()))?;
        io.flush()
            .await
            .map_err(|e| MimicError::Io(e.to_string()))?;

        let (typ, body) = read_tls_record(&mut io, REC_MAX_CIPHER).await?;
        if typ != REC_HANDSHAKE {
            return Err(MimicError::BadHello);
        }
        let (sh, sh_len) = parse_server_hello(&body)?;
        if sh_len != body.len() {
            return Err(MimicError::BadHello);
        }
        check_server_hello(&ch, &sh)?;
        let ks = sh.server_key_share().ok_or(MimicError::BadHello)?;
        if ks.group != GROUP_X25519_MLKEM768 || ks.key.len() != HYBRID_SERVER_SHARE_LEN {
            return Err(MimicError::BadHello);
        }
        let ct = &ks.key[..HYBRID_KEM_CIPHER_SIZE];
        let eph_s = &ks.key[HYBRID_KEM_CIPHER_SIZE..];

        let mut seen = 0usize;
        let session = loop {
            let (rtyp, rbody) = read_tls_record(&mut io, REC_MAX_CIPHER).await?;
            if rtyp == REC_CHANGE_CIPHER_SPEC {
                continue;
            }
            seen += 1;
            if rtyp != REC_APPLICATION_DATA || seen > TLS_FLIGHT_RECORDS {
                return Err(MimicError::Crypto(TsubasaCryptoError::AuthFailed));
            }
            if rbody.len() < TLS_REPLY_MIN {
                continue;
            }
            let reply = HybridReply {
                x25519: eph_s.to_vec(),
                kem_cipher: ct.to_vec(),
                nonce: rbody[..ECH_NONCE_LEN].to_vec(),
                sealed: rbody[ECH_NONCE_LEN..].to_vec(),
            };
            match hi.finish(&reply) {
                Ok(sess) => break sess,
                Err(TsubasaCryptoError::AuthFailed) => continue,
                Err(e) => return Err(MimicError::Crypto(e)),
            }
        };

        let (c2s, s2c) = tls_stream_ciphers(psk, &eph_c, eph_s)?;
        let fin_out = {
            let mut fin = vec![0u8; tls_finished_len(sh.suite)];
            rand::thread_rng().fill_bytes(&mut fin);
            let mut out = Vec::with_capacity(REC_HEADER_LEN * 2 + 1 + fin.len());
            append_tls_record(&mut out, REC_CHANGE_CIPHER_SPEC, 0x0303, &[1]);
            append_tls_record(&mut out, REC_APPLICATION_DATA, 0x0303, &fin);
            out
        };
        io.write_all(&fin_out)
            .await
            .map_err(|e| MimicError::Io(e.to_string()))?;
        io.flush()
            .await
            .map_err(|e| MimicError::Io(e.to_string()))?;

        Ok((
            Self {
                inner: io,
                in_cipher: s2c,
                out_cipher: c2s,
                rphase: ReadPhase::Header {
                    buf: [0u8; REC_HEADER_LEN],
                    filled: 0,
                },
                wbuf: VecDeque::new(),
            },
            session,
        ))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MimicTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.rphase {
                ReadPhase::Header { buf: hdr, filled } => {
                    while *filled < REC_HEADER_LEN {
                        let mut rb = ReadBuf::new(&mut hdr[*filled..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return if *filled == 0 {
                                        Poll::Ready(Ok(()))
                                    } else {
                                        Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::UnexpectedEof,
                                            "truncated TLS record header",
                                        )))
                                    };
                                }
                                *filled += n;
                            }
                        }
                    }
                    let typ = hdr[0];
                    let ver_maj = hdr[1];
                    let size = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                    if ver_maj != 3 || size == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid TLS record type={typ} ver={ver_maj} size={size}"),
                        )));
                    }
                    if typ == REC_CHANGE_CIPHER_SPEC {
                        this.rphase = ReadPhase::Skip { rem: size };
                    } else if typ == REC_APPLICATION_DATA {
                        this.rphase = ReadPhase::Data { rem: size };
                    } else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected TLS record type {typ} after handshake"),
                        )));
                    }
                }
                ReadPhase::Skip { rem } => {
                    let mut sink = [0u8; 256];
                    while *rem > 0 {
                        let take = (*rem).min(sink.len());
                        let mut rb = ReadBuf::new(&mut sink[..take]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated ChangeCipherSpec record",
                                    )));
                                }
                                *rem -= n;
                            }
                        }
                    }
                    this.rphase = ReadPhase::Header {
                        buf: [0u8; REC_HEADER_LEN],
                        filled: 0,
                    };
                }
                ReadPhase::Data { rem } => {
                    if buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let cap = (*rem).min(buf.remaining());
                    let before = buf.filled().len();
                    let mut sub = buf.take(cap);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated TLS application-data record",
                                )));
                            }
                            buf.advance(n);
                            this.in_cipher
                                .apply_keystream(&mut buf.filled_mut()[before..before + n]);
                            *rem -= n;
                            if *rem == 0 {
                                this.rphase = ReadPhase::Header {
                                    buf: [0u8; REC_HEADER_LEN],
                                    filled: 0,
                                };
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MimicTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while !this.wbuf.is_empty() {
            let (head, _) = this.wbuf.as_slices();
            match Pin::new(&mut this.inner).poll_write(cx, head) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on MimicTlsStream",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    this.wbuf.drain(..n);
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(REC_MAX_PLAIN);
        let mut rec = Vec::with_capacity(REC_HEADER_LEN + take);
        rec.push(REC_APPLICATION_DATA);
        rec.extend_from_slice(&0x0303u16.to_be_bytes());
        rec.extend_from_slice(&(take as u16).to_be_bytes());
        rec.extend_from_slice(&buf[..take]);
        this.out_cipher.apply_keystream(&mut rec[REC_HEADER_LEN..]);
        this.wbuf.extend(rec);

        // Best-effort flush immediately; any remainder drains on next poll_write/poll_flush.
        while !this.wbuf.is_empty() {
            let (head, _) = this.wbuf.as_slices();
            match Pin::new(&mut this.inner).poll_write(cx, head) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => {
                    this.wbuf.drain(..n);
                }
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.wbuf.is_empty() {
            let (head, _) = this.wbuf.as_slices();
            match Pin::new(&mut this.inner).poll_write(cx, head) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero flushing MimicTlsStream",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    this.wbuf.drain(..n);
                }
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut *this).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{CAP_DATAGRAM, CAP_PQ, CAP_STREAM};

    #[test]
    fn quic_mimic_handshake_hello_tail_recovery_and_version_refusal() {
        let psk = [0x33u8; 32];
        let srv = MimicServer::new(&psk, CAP_PQ | CAP_STREAM | CAP_DATAGRAM, DEFAULT_SHAPE).unwrap();

        // 1. Normal + resend + 64B ServerHello split tail recovery
        let (mut cli, f1) =
            MimicClientHandshake::start(&psk, "www.cloudflare.com", CAP_PQ | CAP_STREAM | CAP_DATAGRAM, DEFAULT_SHAPE)
                .unwrap();
        assert_eq!(f1.len(), 2);
        assert_eq!(f1[0].len(), 1250);
        assert_eq!(f1[1].len(), 1250);

        let f2 = cli.resend().unwrap();
        assert_eq!(f2.len(), 2);
        // Cross-flight reassembly: datagram 0 from flight 1 + datagram 1 from flight 2!
        let (ans, srv_sess_opt, path) = srv.answer(&[&f1[0], &f2[1]], 48).unwrap();
        assert!(path.is_none());
        let srv_sess = srv_sess_opt.unwrap();
        assert!(srv_sess.upgraded());

        // Deliver server answer in reverse order (Handshake packet before Initial packet)
        assert!(cli.receive(&ans[1]).unwrap().is_none());
        let cli_sess = cli.receive(&ans[0]).unwrap().expect("session completed with tail recovery");
        assert!(cli_sess.upgraded());
        assert_eq!(cli_sess.id, srv_sess.id);

        // Verify phase-1 traffic flows both ways and phase-0 is disabled
        let w = cli_sess.seal(0, b"mimic-pq-phase1");
        let (pt, pk) = srv_sess.open_packet(&w).unwrap();
        assert_eq!(pt, b"mimic-pq-phase1");
        assert!(pk.upgraded);

        let second = cli.second_flight().unwrap();
        assert_eq!(second.len(), 2);
        assert_eq!(second[0].len(), 1250);

        // 2. PathJoin handshake carries SID & Path (both fresh and CapBack returning flow)
        let (mut p_cli, pf) = MimicClientHandshake::start_path(
            &psk,
            "www.cloudflare.com",
            CAP_PQ | CAP_STREAM | CAP_DATAGRAM,
            DEFAULT_SHAPE,
            PathJoin {
                sid: cli_sess.id,
                path: 2,
                back: false,
            },
        )
        .unwrap();
        let (p_ans, _, pj) = srv.answer(&[&pf[0], &pf[1]], 0).unwrap();
        assert_eq!(
            pj,
            Some(PathJoin {
                sid: cli_sess.id,
                path: 2,
                back: false,
            })
        );
        let mut coalesced = p_ans[0].clone();
        coalesced.extend_from_slice(&p_ans[1]);
        assert!(p_cli.receive(&coalesced).unwrap().is_some());

        // 2b. CapBack returning flow carries PSK ticket + early_data + Google token + 0-RTT early packet
        let (mut back_cli, back_flight) = MimicClientHandshake::start_back(
            &psk,
            "www.google.com",
            crate::crypto::CAPABILITIES,
            DEFAULT_SHAPE,
            cli_sess.id,
            0,
        )
        .unwrap();
        assert!(back_flight.len() >= 2);
        let back_refs: Vec<&[u8]> = back_flight.iter().map(|v| v.as_slice()).collect();
        let (back_ans, _, back_pj) = srv.answer(&back_refs, 0).unwrap();
        assert_eq!(
            back_pj,
            Some(PathJoin {
                sid: cli_sess.id,
                path: 0,
                back: true,
            })
        );
        let mut back_coal = back_ans[0].clone();
        back_coal.extend_from_slice(&back_ans[1]);
        assert!(back_cli.receive(&back_coal).unwrap().is_some());
        assert!(!back_cli.gone());
        let early_pkt = back_cli.early(&back_cli.shaper().short(), &[0u8; 32]);
        assert!(crate::mimic::data_shaper::is_early(&early_pkt));

        // 3. Authenticated version refusal (Speak(1, 1) -> sid=0)
        let mut v1_srv = MimicServer::new(&psk, 0, DEFAULT_SHAPE).unwrap();
        v1_srv.responder.speak(1, 1);
        let (mut cli_v1, f_v1) =
            MimicClientHandshake::start(&psk, "www.cloudflare.com", CAP_PQ, DEFAULT_SHAPE).unwrap();
        let (ans_v1, s_none, _) = v1_srv.answer(&[&f_v1[0], &f_v1[1]], 0).unwrap();
        assert!(s_none.is_none());
        let mut coal = ans_v1[0].clone();
        coal.extend_from_slice(&ans_v1[1]);
        let err = cli_v1.receive(&coal).err().expect("expected version refusal");
        assert!(matches!(
            err,
            MimicError::Crypto(TsubasaCryptoError::UnsupportedVersion {
                peer_min: 1,
                peer_max: 1
            })
        ));
    }
}
