// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Fake-TCP TLS 1.3 segment handshake (`TLSSegment = 1400B`) and 5-byte `RecordShaper`
//! (`internal/mimic/tlsseg.go`).

use crate::crypto::{
    HybridInitiator, HybridReply, PathJoin, TsubasaCryptoError, TsubasaSession, HEADER_SIZE,
    HYBRID_KEM_CIPHER_SIZE, HYBRID_REPLY_MIN, SHORT_HEADER_SIZE,
};
use crate::mimic::chrome_templates::{
    check_server_hello, chrome_tls_template, ech_body, parse_client_hello, parse_server_hello,
    tls_finished_len, ClientHello, Fill, ECH_NONCE_LEN, ECH_PAYLOAD_LENS, GROUP_X25519_MLKEM768,
    HYBRID_SERVER_SHARE_LEN,
};
use crate::mimic::handshake::given_before;
use crate::mimic::{MimicError, WireShaper};
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Block};
use hkdf::Hkdf;
use rand::{Rng, RngCore};
use sha2::Sha256;

pub const TLS_SEGMENT: usize = 1400;
pub const RECORD_OVERHEAD: usize = 5;

const REC_CHANGE_CIPHER_SPEC: u8 = 20;
const REC_HANDSHAKE: u8 = 22;
const REC_APPLICATION_DATA: u8 = 23;
const REC_HEADER_LEN: usize = 5;
const TLS_REPLY_MIN: usize = ECH_NONCE_LEN + HYBRID_REPLY_MIN;
const SHORT_SAMPLE: usize = 16;

fn append_record(out: &mut Vec<u8>, typ: u8, version: u16, body: &[u8]) {
    out.push(typ);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn cut_record(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if b.len() < REC_HEADER_LEN || b[1] != 3 {
        return None;
    }
    let size = u16::from_be_bytes([b[3], b[4]]) as usize;
    if size == 0 || REC_HEADER_LEN + size > b.len() {
        return None;
    }
    Some((
        b[0],
        &b[REC_HEADER_LEN..REC_HEADER_LEN + size],
        &b[REC_HEADER_LEN + size..],
    ))
}

/// Client side of a Chrome 158 TLS 1.3 handshake over Fake-TCP segments (`mimic.SegClient`).
pub struct SegClient {
    hi: HybridInitiator,
    ch: ClientHello,
    hello: Vec<Vec<u8>>,
    suite: u16,
}

impl SegClient {
    pub fn start_tls_segments(
        psk: &[u8],
        server_name: &str,
        caps: u64,
    ) -> Result<(Self, Vec<Vec<u8>>), MimicError> {
        Self::start_tls_segments_with(psk, server_name, caps, None, false)
    }

    pub fn start_tls_segments_with(
        psk: &[u8],
        server_name: &str,
        caps: u64,
        path: Option<PathJoin>,
        returns: bool,
    ) -> Result<(Self, Vec<Vec<u8>>), MimicError> {
        let mut hi = HybridInitiator::new(psk, caps)?;
        if let Some(pj) = path {
            hi.for_path(pj);
        }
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

        let ticket_buf = if returns {
            let (mut n, more) = given_before(server_name);
            if more > 0 {
                n = n.saturating_sub(23);
            }
            let mut tb = vec![0u8; n];
            rng.fill_bytes(&mut tb);
            Some(tb)
        } else {
            None
        };

        let mut payload = Vec::with_capacity(init.nonce.len() + init.sealed.len());
        payload.extend_from_slice(&init.nonce);
        payload.extend_from_slice(&init.sealed);
        let mut hybrid_key = Vec::with_capacity(init.kem_key.len() + init.x25519.len());
        hybrid_key.extend_from_slice(&init.kem_key);
        hybrid_key.extend_from_slice(&init.x25519);

        let ech = ech_body(cfg[0], &enc, &payload);
        let hello_bytes = chrome_tls_template().build(Fill {
            random,
            session_id: &session_id,
            server_name,
            hybrid_key: &hybrid_key,
            x25519_key: &init.x25519,
            quic_params: &[],
            ech_payload: &ech,
            ticket: ticket_buf.as_deref(),
            early: false,
        })?;
        let (ch, _) = parse_client_hello(&hello_bytes)?;

        let mut record = Vec::with_capacity(REC_HEADER_LEN + hello_bytes.len());
        append_record(&mut record, REC_HANDSHAKE, 0x0301, &hello_bytes);

        let mut hello = Vec::new();
        for chunk in record.chunks(TLS_SEGMENT) {
            hello.push(chunk.to_vec());
        }
        let ret = hello.clone();
        Ok((
            Self {
                hi,
                ch,
                hello,
                suite: 0,
            },
            ret,
        ))
    }

    pub fn gone(&self) -> bool {
        self.hi.gone()
    }

    pub fn hello(&self) -> Vec<Vec<u8>> {
        self.hello.clone()
    }

    pub fn receive(&mut self, seg: &[u8]) -> Result<Option<TsubasaSession>, MimicError> {
        let Some((typ, body, mut rest)) = cut_record(seg) else {
            return Ok(None);
        };
        if typ != REC_HANDSHAKE {
            return Ok(None);
        }
        let Ok((sh, sh_len)) = parse_server_hello(body) else {
            return Ok(None);
        };
        if sh_len != body.len() || check_server_hello(&self.ch, &sh).is_err() {
            return Ok(None);
        }
        let Some(ks) = sh.server_key_share() else {
            return Ok(None);
        };
        if ks.group != GROUP_X25519_MLKEM768 || ks.key.len() != HYBRID_SERVER_SHARE_LEN {
            return Ok(None);
        }
        let ct = &ks.key[..HYBRID_KEM_CIPHER_SIZE];
        let eph_s = &ks.key[HYBRID_KEM_CIPHER_SIZE..];

        while rest.len() > REC_HEADER_LEN {
            let rtyp = rest[0];
            let size = u16::from_be_bytes([rest[3], rest[4]]) as usize;
            if rest[1] != 3 || size == 0 {
                return Ok(None);
            }
            let end = rest.len().min(REC_HEADER_LEN + size);
            let rbody = &rest[REC_HEADER_LEN..end];
            rest = &rest[end..];
            if rtyp != REC_APPLICATION_DATA || rbody.len() < TLS_REPLY_MIN {
                continue;
            }
            let reply = HybridReply {
                x25519: eph_s.to_vec(),
                kem_cipher: ct.to_vec(),
                nonce: rbody[..ECH_NONCE_LEN].to_vec(),
                sealed: rbody[ECH_NONCE_LEN..].to_vec(),
            };
            match self.hi.finish(&reply) {
                Ok(sess) => {
                    self.suite = sh.suite;
                    return Ok(Some(sess));
                }
                Err(TsubasaCryptoError::AuthFailed | TsubasaCryptoError::ShortPacket) => {}
                Err(other) => return Err(MimicError::Crypto(other)),
            }
        }
        Ok(None)
    }

    pub fn finished(&self) -> Vec<u8> {
        let mut fin = vec![0u8; tls_finished_len(self.suite)];
        rand::thread_rng().fill_bytes(&mut fin);
        let mut out = Vec::with_capacity(REC_HEADER_LEN * 2 + 1 + fin.len());
        append_record(&mut out, REC_CHANGE_CIPHER_SPEC, 0x0303, &[1]);
        append_record(&mut out, REC_APPLICATION_DATA, 0x0303, &fin);
        out
    }
}

/// 5-byte TLS application-data record shaper for Fake-TCP segments (`mimic.RecordShaper`).
#[derive(Clone)]
pub struct RecordShaper {
    hp: Aes128,
    inner: usize,
}

impl RecordShaper {
    pub fn new(psk: &[u8]) -> Self {
        let hk = Hkdf::<Sha256>::from_prk(psk).expect("valid 32-byte PSK");
        let mut k = [0u8; 16];
        hk.expand(b"tsubasa tls record hp v1", &mut k)
            .expect("HKDF expand 16B");
        Self {
            hp: Aes128::new_from_slice(&k).expect("AES-128 key"),
            inner: HEADER_SIZE,
        }
    }

    /// Returns a `Cap312` short-header variant (`inner = 8`).
    pub fn short(&self) -> Self {
        Self {
            hp: self.hp.clone(),
            inner: SHORT_HEADER_SIZE,
        }
    }

    fn mask(&self, sample: &[u8]) -> [u8; 16] {
        let mut block = [0u8; 16];
        block.copy_from_slice(&sample[..SHORT_SAMPLE]);
        self.hp.encrypt_block(Block::from_mut_slice(&mut block));
        block
    }
}

impl WireShaper for RecordShaper {
    fn overhead(&self) -> usize {
        RECORD_OVERHEAD
    }

    fn wrap(&self, pkt: &[u8]) -> Vec<u8> {
        assert!(
            pkt.len() >= self.inner + SHORT_SAMPLE,
            "mimic: data packet shorter than header + tag"
        );
        let mut out = Vec::with_capacity(REC_HEADER_LEN + pkt.len());
        append_record(&mut out, REC_APPLICATION_DATA, 0x0303, pkt);
        let m = self.mask(&out[REC_HEADER_LEN + self.inner..]);
        for i in 0..self.inner {
            out[REC_HEADER_LEN + i] ^= m[i];
        }
        out
    }

    fn unwrap(&self, b: &[u8]) -> Result<Vec<u8>, MimicError> {
        let Some((typ, body, rest)) = cut_record(b) else {
            return Err(MimicError::NotData);
        };
        if !rest.is_empty() || typ != REC_APPLICATION_DATA || body.len() < self.inner + SHORT_SAMPLE {
            return Err(MimicError::NotData);
        }
        let mut out = body.to_vec();
        let m = self.mask(&out[self.inner..]);
        for i in 0..self.inner {
            out[i] ^= m[i];
        }
        Ok(out)
    }

    fn peek_sid(&self, b: &[u8]) -> Option<u32> {
        let (typ, body, rest) = cut_record(b)?;
        if !rest.is_empty() || typ != REC_APPLICATION_DATA || body.len() < self.inner + SHORT_SAMPLE {
            return None;
        }
        let m = self.mask(&body[self.inner..]);
        let mut hdr = [0u8; 4];
        for i in 0..4 {
            hdr[i] = body[i] ^ m[i];
        }
        Some(u32::from_be_bytes(hdr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::CAP_PQ;

    #[test]
    fn record_shaper_and_tls_segments_roundtrip() {
        let psk = [0xABu8; 32];
        let shaper = RecordShaper::new(&psk);
        assert_eq!(shaper.overhead(), 5);
        let mut pkt = vec![0u8; 64];
        pkt[0..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        for (i, b) in pkt[4..].iter_mut().enumerate() {
            *b = i as u8;
        }
        let wire = shaper.wrap(&pkt);
        assert_eq!(wire.len(), pkt.len() + 5);
        assert_eq!(&wire[0..3], &[0x17, 0x03, 0x03]);
        assert_eq!(shaper.peek_sid(&wire), Some(0xCAFE_BABE));
        assert_eq!(shaper.unwrap(&wire).unwrap(), pkt);

        let (seg_cli, segs) =
            SegClient::start_tls_segments(&psk, "www.cloudflare.com", CAP_PQ).unwrap();
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].len(), TLS_SEGMENT);
        assert_eq!(seg_cli.hello(), segs);
        let fin = seg_cli.finished();
        assert_eq!(fin[0], REC_CHANGE_CIPHER_SPEC);

        // Cap312 RecordShaper::short() (8B header mask)
        let short_shaper = shaper.short();
        let mut spkt = vec![0u8; 32];
        spkt[0..4].copy_from_slice(&0x1122_3344u32.to_be_bytes());
        let swire = short_shaper.wrap(&spkt);
        assert_eq!(short_shaper.peek_sid(&swire), Some(0x1122_3344));
        assert_eq!(short_shaper.unwrap(&swire).unwrap(), spkt);
    }
}
