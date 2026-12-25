// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use std::collections::{HashMap, VecDeque};
use thiserror::Error;

/// Top two bits of the first plaintext byte carry per-packet flags in Wire v2.
pub const FLAG_WANT: u8 = 0x40;
pub const FLAG_FIELDS: u8 = 0x80;
pub const TYPE_MASK: u8 = 0x3F;

/// Piggybacked TLV field tags (Wire v2, matching Go `internal/frame/frame.go`).
pub const FIELD_REPORT: u8 = 0x01;
pub const FIELD_SEEN: u8 = 0x02;
pub const FIELD_WANT_HOPS: u8 = 0x03;
pub const FIELD_HOPS: u8 = 0x04;

pub const FIELD_FEC: u8 = 0x10;
pub const FIELD_SHAPE: u8 = 0x11;
pub const FIELD_CARRY: u8 = 0x12;
pub const FIELD_PORTS: u8 = 0x13;
pub const FIELD_ADDRS4: u8 = 0x14;
pub const FIELD_ADDRS6: u8 = 0x15;
pub const FIELD_PLACE: u8 = 0x16;
pub const FIELD_EVERY: u8 = 0x17;

pub const FIELD_DECL_LO: u8 = 0x10;
pub const FIELD_DECL_HI: u8 = 0x17;

/// `FIELD_CARRY` flag bits (`link/fields.go`).
pub const CARRY_ALONE: u8 = 0x80;
pub const CARRY_FEW: u8 = 0x40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    None = 0x00,
    Data = 0x01,
    Frag = 0x02,
    Keepalive = 0x03,
    ProbeReq = 0x04,
    Probe = 0x05,
    FecData = 0x07,
    FecRepair = 0x08,
    Nack = 0x0D,
    Kem = 0x0E,
    Stream = 0x0F,
    StreamShort = 0x13,
    DataShort = 0x14,
    FecDataShort = 0x15,
    FecRepairShort = 0x16,
}

impl FrameType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::None),
            0x01 => Some(Self::Data),
            0x02 => Some(Self::Frag),
            0x03 => Some(Self::Keepalive),
            0x04 => Some(Self::ProbeReq),
            0x05 => Some(Self::Probe),
            0x07 => Some(Self::FecData),
            0x08 => Some(Self::FecRepair),
            0x0D => Some(Self::Nack),
            0x0E => Some(Self::Kem),
            0x0F => Some(Self::Stream),
            0x13 => Some(Self::StreamShort),
            0x14 => Some(Self::DataShort),
            0x15 => Some(Self::FecDataShort),
            0x16 => Some(Self::FecRepairShort),
            _ => None,
        }
    }

    #[inline]
    pub fn canonical(self) -> Self {
        match self {
            Self::StreamShort => Self::Stream,
            Self::DataShort => Self::Data,
            Self::FecDataShort => Self::FecData,
            Self::FecRepairShort => Self::FecRepair,
            other => other,
        }
    }
}

/// `TypeKEM` sub-kinds (`internal/frame/frame.go`).
pub const KEM_KEY_SOURCE: u8 = 1;
pub const KEM_KEY_REPAIR: u8 = 2;
pub const KEM_CIPHER_SOURCE: u8 = 3;
pub const KEM_CIPHER_REPAIR: u8 = 4;
pub const KEM_HAVE: u8 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KemKind {
    KeySource = 1,
    KeyRepair = 2,
    CipherSource = 3,
    CipherRepair = 4,
    Have = 5,
}

impl KemKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::KeySource),
            2 => Some(Self::KeyRepair),
            3 => Some(Self::CipherSource),
            4 => Some(Self::CipherRepair),
            5 => Some(Self::Have),
            _ => None,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("frame: truncated")]
    Truncated,
    #[error("frame: unknown type 0x{0:02x}")]
    UnknownType(u8),
    #[error("frame: field out of bounds")]
    OutOfBounds,
    #[error("frame: malformed trailing fields")]
    MalformedFields,
    #[error("link: the post-quantum exchange has not finished")]
    NotReady,
    #[error("link: frame under the wrong keys for a post-quantum session")]
    FirstKeys,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeSpec {
    pub size: u16,
    pub count: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NackEntry {
    pub gen: u32,
    pub have: u16,
    pub try_num: u8,
}

/// Receiver report carried inside `FIELD_REPORT` (37 bytes, no type byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckPayload {
    pub path: u8,
    pub ctr: u64,
    pub packets: u64,
    pub bytes: u64,
    pub recv_at_micros: u64,
    pub hold_micros: u32,
}

/// Per-hop status entry carried inside `FIELD_HOPS` (13 bytes each).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HopStatus {
    pub hop: u8,
    pub min_rtt_ms: u16,
    pub loss_q16: u16,
    pub btl_bw_kbps: u32,
    pub win_lo: u16,
    pub win_hi: u16,
}

#[derive(Debug, Clone)]
pub struct ParsedFrame {
    pub frame_type: FrameType,
    pub short: bool,
    pub data: Vec<u8>,
    pub seq: u32,
    pub msg_id: u16,
    pub off: u16,
    pub total: u16,

    // Keepalive moved notification (KEEP_MOVED)
    pub moved_sid: u32,

    // Probe
    pub gen: u32,
    pub probe_size: u16,
    pub specs: Vec<ProbeSpec>,

    // FEC
    pub fec_gen: u32,
    pub fec_idx: u16,
    pub fec_k: u16,
    pub fec_e: u16,
    pub fec_seed: u32,
    pub nacks: Vec<NackEntry>,

    // KEM (TypeKEM = 0x0E)
    pub kem_kind: u8,
    pub kem_n: u8,
    pub kem_idx: u8,
    pub kem_seed: u32,

    // STREAM
    pub token: u32,
}

impl ParsedFrame {
    fn new(frame_type: FrameType) -> Self {
        Self {
            frame_type,
            short: false,
            data: Vec::new(),
            seq: 0,
            msg_id: 0,
            off: 0,
            total: 0,
            moved_sid: 0,
            gen: 0,
            probe_size: 0,
            specs: Vec::new(),
            fec_gen: 0,
            fec_idx: 0,
            fec_k: 0,
            fec_e: 0,
            fec_seed: 0,
            nacks: Vec::new(),
            kem_kind: 0,
            kem_n: 0,
            kem_idx: 0,
            kem_seed: 0,
            token: 0,
        }
    }
}

pub struct FrameCodec;

impl FrameCodec {
    pub const DATA_HDR: usize = 7;
    pub const FRAG_HDR: usize = 13;
    pub const PROBE_REQ_HDR: usize = 6;
    pub const PROBE_HDR: usize = 7;
    pub const FEC_DATA_HDR: usize = 7;
    pub const FEC_REPAIR_HDR: usize = 13;
    pub const NACK_HDR: usize = 2;
    pub const NACK_ENTRY_LEN: usize = 7;
    pub const KEM_HDR: usize = 9;
    pub const STREAM_HDR: usize = 7;

    /// `Cap312` short-form frame headers (no length field, no padding).
    pub const STREAM_SHORT_HDR: usize = 2;
    pub const DATA_SHORT_HDR: usize = 4;
    pub const FEC_DATA_SHORT_HDR: usize = 4;
    pub const FEC_REPAIR_SHORT_HDR: usize = 5;

    /// Length of a `FIELD_REPORT` value (37 bytes: path(1) + ctr(8) + pkts(8) + bytes(8) + recv_at(8) + hold(4)).
    pub const ACK_LEN: usize = 37;
    /// Length of a single `HopStatus` entry inside `FIELD_HOPS`.
    pub const HOP_LEN: usize = 13;
    pub const MAX_PORTS: usize = 64;

    pub const FEC_CFG_HARQ: u8 = 1 << 0;
    pub const FEC_CFG_REST: u8 = 1 << 1;
    pub const FEC_CFG_KEEP: u8 = 1 << 2;
    pub const FEC_CFG_WIDE: u8 = 1 << 3;

    pub const KEEP_MOVED: u8 = 1;
    pub const KEEP_MOVED_LEN: usize = 6;

    /// Splits the leading flags (`FLAG_WANT`, `FLAG_FIELDS`) and any trailing TLV fields
    /// from an outer packet plaintext. Returns `(bare_type, body, fields, want)`.
    /// Note: `body[0]` still contains the original first byte; pass `(bare_type, body)` to
    /// `FrameCodec::parse_body`.
    pub fn split_fields(plain: &[u8]) -> Result<(u8, &[u8], &[u8], bool), FrameError> {
        if plain.is_empty() {
            return Err(FrameError::Truncated);
        }
        let first = plain[0];
        let want = (first & FLAG_WANT) != 0;
        let bare_type = first & TYPE_MASK;
        if (first & FLAG_FIELDS) == 0 {
            return Ok((bare_type, plain, &[], want));
        }
        if plain.len() < 3 {
            return Err(FrameError::MalformedFields);
        }
        let n = read_be16(plain, plain.len() - 2) as usize;
        if n > plain.len() - 3 {
            return Err(FrameError::MalformedFields);
        }
        let body_end = plain.len() - 2 - n;
        Ok((
            bare_type,
            &plain[..body_end],
            &plain[body_end..plain.len() - 2],
            want,
        ))
    }

    /// Attaches TLV `fields` + trailing 2-byte big-endian length to `body` and sets `FLAG_FIELDS`.
    pub fn join_fields(mut body: Vec<u8>, fields: &[u8]) -> Result<Vec<u8>, FrameError> {
        if fields.is_empty() {
            return Ok(body);
        }
        if body.is_empty() || fields.len() > 0xFFFF {
            return Err(FrameError::OutOfBounds);
        }
        body[0] |= FLAG_FIELDS;
        body.reserve(fields.len() + 2);
        body.extend_from_slice(fields);
        body.extend_from_slice(&(fields.len() as u16).to_be_bytes());
        Ok(body)
    }

    /// Appends one TLV field (`tag | len | val`) to `out`.
    pub fn append_field(out: &mut Vec<u8>, tag: u8, val: &[u8]) -> Result<(), FrameError> {
        if val.len() > 0xFF {
            return Err(FrameError::OutOfBounds);
        }
        out.reserve(2 + val.len());
        out.push(tag);
        out.push(val.len() as u8);
        out.extend_from_slice(val);
        Ok(())
    }

    /// Parses the next TLV field from `b`, returning `Ok(Some((tag, val, rest)))`.
    pub fn next_field(b: &[u8]) -> Result<Option<(u8, &[u8], &[u8])>, FrameError> {
        if b.is_empty() {
            return Ok(None);
        }
        if b.len() < 2 {
            return Err(FrameError::MalformedFields);
        }
        let tag = b[0];
        let n = b[1] as usize;
        if 2 + n > b.len() {
            return Err(FrameError::MalformedFields);
        }
        Ok(Some((tag, &b[2..2 + n], &b[2 + n..])))
    }

    pub fn encode_ack(a: AckPayload) -> [u8; Self::ACK_LEN] {
        let mut out = [0u8; Self::ACK_LEN];
        out[0] = a.path;
        out[1..9].copy_from_slice(&a.ctr.to_be_bytes());
        out[9..17].copy_from_slice(&a.packets.to_be_bytes());
        out[17..25].copy_from_slice(&a.bytes.to_be_bytes());
        out[25..33].copy_from_slice(&a.recv_at_micros.to_be_bytes());
        out[33..37].copy_from_slice(&a.hold_micros.to_be_bytes());
        out
    }

    pub fn parse_ack(val: &[u8]) -> Result<AckPayload, FrameError> {
        if val.len() != Self::ACK_LEN {
            return Err(FrameError::MalformedFields);
        }
        Ok(AckPayload {
            path: val[0],
            ctr: read_be64(val, 1),
            packets: read_be64(val, 9),
            bytes: read_be64(val, 17),
            recv_at_micros: read_be64(val, 25),
            hold_micros: read_be32(val, 33),
        })
    }

    pub fn encode_hop(h: HopStatus) -> [u8; Self::HOP_LEN] {
        let mut out = [0u8; Self::HOP_LEN];
        out[0] = h.hop;
        out[1..3].copy_from_slice(&h.min_rtt_ms.to_be_bytes());
        out[3..5].copy_from_slice(&h.loss_q16.to_be_bytes());
        out[5..9].copy_from_slice(&h.btl_bw_kbps.to_be_bytes());
        out[9..11].copy_from_slice(&h.win_lo.to_be_bytes());
        out[11..13].copy_from_slice(&h.win_hi.to_be_bytes());
        out
    }

    pub fn parse_hops(val: &[u8]) -> Result<Vec<HopStatus>, FrameError> {
        if val.len() % Self::HOP_LEN != 0 {
            return Err(FrameError::MalformedFields);
        }
        let n = val.len() / Self::HOP_LEN;
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let o = i * Self::HOP_LEN;
            out.push(HopStatus {
                hop: val[o],
                min_rtt_ms: read_be16(val, o + 1),
                loss_q16: read_be16(val, o + 3),
                btl_bw_kbps: read_be32(val, o + 5),
                win_lo: read_be16(val, o + 9),
                win_hi: read_be16(val, o + 11),
            });
        }
        Ok(out)
    }

    pub fn build_none(pad_to: usize) -> Vec<u8> {
        let mut out = vec![0u8; pad_to.max(1)];
        out[0] = FrameType::None as u8;
        out
    }

    pub fn build_data(data: &[u8], seq: u32, pad_to: usize) -> Result<Vec<u8>, FrameError> {
        if data.len() > 0xFFFF {
            return Err(FrameError::OutOfBounds);
        }
        let need = Self::DATA_HDR + data.len();
        let mut out = vec![0u8; need.max(pad_to)];
        out[0] = FrameType::Data as u8;
        out[1..3].copy_from_slice(&(data.len() as u16).to_be_bytes());
        out[3..7].copy_from_slice(&seq.to_be_bytes());
        out[Self::DATA_HDR..need].copy_from_slice(data);
        Ok(out)
    }

    pub fn build_frag(
        msg_id: u16,
        seq: u32,
        off: u16,
        total: u16,
        data: &[u8],
        pad_to: usize,
    ) -> Result<Vec<u8>, FrameError> {
        if data.len() > 0xFFFF || (off as usize) + data.len() > (total as usize) {
            return Err(FrameError::OutOfBounds);
        }
        let need = Self::FRAG_HDR + data.len();
        let mut out = vec![0u8; need.max(pad_to)];
        out[0] = FrameType::Frag as u8;
        out[1..3].copy_from_slice(&msg_id.to_be_bytes());
        out[3..7].copy_from_slice(&seq.to_be_bytes());
        out[7..9].copy_from_slice(&off.to_be_bytes());
        out[9..11].copy_from_slice(&total.to_be_bytes());
        out[11..13].copy_from_slice(&(data.len() as u16).to_be_bytes());
        out[Self::FRAG_HDR..need].copy_from_slice(data);
        Ok(out)
    }

    pub fn build_keepalive(pad_to: usize) -> Vec<u8> {
        let mut out = vec![0u8; pad_to.max(1)];
        out[0] = FrameType::Keepalive as u8;
        out
    }

    /// Keepalive with `FLAG_WANT` set (`0x43`), asking the peer for an immediate `FIELD_REPORT`.
    pub fn build_keepalive_want(pad_to: usize) -> Vec<u8> {
        let mut out = vec![0u8; pad_to.max(1)];
        out[0] = (FrameType::Keepalive as u8) | FLAG_WANT;
        out
    }

    pub fn build_keep_moved(sid: u32, pad_to: usize) -> Vec<u8> {
        let mut out = vec![0u8; Self::KEEP_MOVED_LEN.max(pad_to)];
        out[0] = FrameType::Keepalive as u8;
        out[1] = Self::KEEP_MOVED;
        out[2..6].copy_from_slice(&sid.to_be_bytes());
        out
    }

    pub fn build_probe_req(
        gen: u32,
        specs: &[ProbeSpec],
        pad_to: usize,
    ) -> Result<Vec<u8>, FrameError> {
        if specs.len() > 255 {
            return Err(FrameError::OutOfBounds);
        }
        let need = Self::PROBE_REQ_HDR + 3 * specs.len();
        let mut out = vec![0u8; need.max(pad_to)];
        out[0] = FrameType::ProbeReq as u8;
        out[1..5].copy_from_slice(&gen.to_be_bytes());
        out[5] = specs.len() as u8;
        for (i, sp) in specs.iter().enumerate() {
            let o = Self::PROBE_REQ_HDR + 3 * i;
            out[o..o + 2].copy_from_slice(&sp.size.to_be_bytes());
            out[o + 2] = sp.count;
        }
        Ok(out)
    }

    pub fn build_probe(gen: u32, size: u16, pad_to: usize) -> Vec<u8> {
        let mut out = vec![0u8; Self::PROBE_HDR.max(pad_to)];
        out[0] = FrameType::Probe as u8;
        out[1..5].copy_from_slice(&gen.to_be_bytes());
        out[5..7].copy_from_slice(&size.to_be_bytes());
        out
    }

    pub fn build_fec_data(gen: u32, idx: u16, inner: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; Self::FEC_DATA_HDR + inner.len()];
        out[0] = FrameType::FecData as u8;
        out[1..5].copy_from_slice(&gen.to_be_bytes());
        out[5..7].copy_from_slice(&idx.to_be_bytes());
        out[Self::FEC_DATA_HDR..].copy_from_slice(inner);
        out
    }

    pub fn build_fec_repair(
        gen: u32,
        k: u16,
        e: u16,
        seed: u32,
        coded: &[u8],
        pad_to: usize,
    ) -> Vec<u8> {
        let need = Self::FEC_REPAIR_HDR + coded.len();
        let mut out = vec![0u8; need.max(pad_to)];
        out[0] = FrameType::FecRepair as u8;
        out[1..5].copy_from_slice(&gen.to_be_bytes());
        out[5..7].copy_from_slice(&k.to_be_bytes());
        out[7..9].copy_from_slice(&e.to_be_bytes());
        out[9..13].copy_from_slice(&seed.to_be_bytes());
        out[Self::FEC_REPAIR_HDR..need].copy_from_slice(coded);
        out
    }

    pub fn build_nack(entries: &[NackEntry], pad_to: usize) -> Result<Vec<u8>, FrameError> {
        if entries.len() > 255 {
            return Err(FrameError::OutOfBounds);
        }
        let need = Self::NACK_HDR + Self::NACK_ENTRY_LEN * entries.len();
        let mut out = vec![0u8; need.max(pad_to)];
        out[0] = FrameType::Nack as u8;
        out[1] = entries.len() as u8;
        for (i, e) in entries.iter().enumerate() {
            let o = Self::NACK_HDR + Self::NACK_ENTRY_LEN * i;
            out[o..o + 4].copy_from_slice(&e.gen.to_be_bytes());
            out[o + 4..o + 6].copy_from_slice(&e.have.to_be_bytes());
            out[o + 6] = e.try_num;
        }
        Ok(out)
    }

    pub fn build_kem(
        kind: u8,
        n: u8,
        idx: u8,
        seed: u32,
        data: &[u8],
        pad_to: usize,
    ) -> Result<Vec<u8>, FrameError> {
        if data.len() > 255 {
            return Err(FrameError::OutOfBounds);
        }
        let need = Self::KEM_HDR + data.len();
        let mut out = vec![0u8; need.max(pad_to)];
        out[0] = FrameType::Kem as u8;
        out[1] = kind;
        out[2] = n;
        out[3] = idx;
        out[4..8].copy_from_slice(&seed.to_be_bytes());
        out[8] = data.len() as u8;
        out[Self::KEM_HDR..need].copy_from_slice(data);
        Ok(out)
    }

    pub fn build_stream(token: u32, data: &[u8], pad_to: usize) -> Result<Vec<u8>, FrameError> {
        if data.len() > 0xFFFF {
            return Err(FrameError::OutOfBounds);
        }
        let need = Self::STREAM_HDR + data.len();
        let mut out = vec![0u8; need.max(pad_to)];
        out[0] = FrameType::Stream as u8;
        out[1..3].copy_from_slice(&(data.len() as u16).to_be_bytes());
        out[3..7].copy_from_slice(&token.to_be_bytes());
        out[Self::STREAM_HDR..need].copy_from_slice(data);
        Ok(out)
    }

    pub fn build_stream_short(token: u32, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::STREAM_SHORT_HDR + data.len());
        out.push(FrameType::StreamShort as u8);
        out.push(token as u8);
        out.extend_from_slice(data);
        out
    }

    pub fn build_data_short(data: &[u8], seq: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::DATA_SHORT_HDR + data.len());
        out.push(FrameType::DataShort as u8);
        out.push((seq >> 16) as u8);
        out.push((seq >> 8) as u8);
        out.push(seq as u8);
        out.extend_from_slice(data);
        out
    }

    pub fn build_fec_data_short(gen: u32, idx: u8, inner: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::FEC_DATA_SHORT_HDR + inner.len());
        out.push(FrameType::FecDataShort as u8);
        out.push((gen >> 8) as u8);
        out.push(gen as u8);
        out.push(idx);
        out.extend_from_slice(inner);
        out
    }

    pub fn build_fec_repair_short(gen: u32, k: u16, idx: u8, coded: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::FEC_REPAIR_SHORT_HDR + coded.len());
        out.push(FrameType::FecRepairShort as u8);
        out.push((gen >> 8) as u8);
        out.push(gen as u8);
        out.push((k.saturating_sub(1)) as u8);
        out.push(idx);
        out.extend_from_slice(coded);
        out
    }

    /// Parses an inner frame whose leading byte has no flags set.
    pub fn parse(plain: &[u8]) -> Result<ParsedFrame, FrameError> {
        if plain.is_empty() {
            return Err(FrameError::Truncated);
        }
        Self::parse_body(plain[0], plain)
    }

    /// Parses a frame body given the already-masked `bare_type` (from `split_fields`).
    pub fn parse_body(bare_type: u8, plain: &[u8]) -> Result<ParsedFrame, FrameError> {
        if plain.is_empty() {
            return Err(FrameError::Truncated);
        }
        let ft = FrameType::from_u8(bare_type).ok_or(FrameError::UnknownType(bare_type))?;
        match ft {
            FrameType::None => Ok(ParsedFrame::new(FrameType::None)),
            FrameType::Data => {
                if plain.len() < Self::DATA_HDR {
                    return Err(FrameError::Truncated);
                }
                let n = read_be16(plain, 1) as usize;
                if Self::DATA_HDR + n > plain.len() {
                    return Err(FrameError::OutOfBounds);
                }
                let mut f = ParsedFrame::new(FrameType::Data);
                f.seq = read_be32(plain, 3);
                f.data = plain[Self::DATA_HDR..Self::DATA_HDR + n].to_vec();
                Ok(f)
            }
            FrameType::Frag => {
                if plain.len() < Self::FRAG_HDR {
                    return Err(FrameError::Truncated);
                }
                let msg_id = read_be16(plain, 1);
                let seq = read_be32(plain, 3);
                let off = read_be16(plain, 7);
                let total = read_be16(plain, 9);
                let n = read_be16(plain, 11) as usize;
                if Self::FRAG_HDR + n > plain.len() || (off as usize) + n > (total as usize) {
                    return Err(FrameError::OutOfBounds);
                }
                let mut f = ParsedFrame::new(FrameType::Frag);
                f.msg_id = msg_id;
                f.seq = seq;
                f.off = off;
                f.total = total;
                f.data = plain[Self::FRAG_HDR..Self::FRAG_HDR + n].to_vec();
                Ok(f)
            }
            FrameType::Keepalive => {
                let mut f = ParsedFrame::new(FrameType::Keepalive);
                if plain.len() >= Self::KEEP_MOVED_LEN && plain[1] == Self::KEEP_MOVED {
                    f.moved_sid = read_be32(plain, 2);
                }
                Ok(f)
            }
            FrameType::ProbeReq => {
                if plain.len() < Self::PROBE_REQ_HDR {
                    return Err(FrameError::Truncated);
                }
                let gen = read_be32(plain, 1);
                let n = plain[5] as usize;
                if Self::PROBE_REQ_HDR + 3 * n > plain.len() {
                    return Err(FrameError::OutOfBounds);
                }
                let mut specs = Vec::with_capacity(n);
                for i in 0..n {
                    let o = Self::PROBE_REQ_HDR + 3 * i;
                    specs.push(ProbeSpec {
                        size: read_be16(plain, o),
                        count: plain[o + 2],
                    });
                }
                let mut f = ParsedFrame::new(FrameType::ProbeReq);
                f.gen = gen;
                f.specs = specs;
                Ok(f)
            }
            FrameType::Probe => {
                if plain.len() < Self::PROBE_HDR {
                    return Err(FrameError::Truncated);
                }
                let mut f = ParsedFrame::new(FrameType::Probe);
                f.gen = read_be32(plain, 1);
                f.probe_size = read_be16(plain, 5);
                Ok(f)
            }
            FrameType::FecData => {
                if plain.len() < Self::FEC_DATA_HDR {
                    return Err(FrameError::Truncated);
                }
                let mut f = ParsedFrame::new(FrameType::FecData);
                f.fec_gen = read_be32(plain, 1);
                f.fec_idx = read_be16(plain, 5);
                f.data = plain[Self::FEC_DATA_HDR..].to_vec();
                Ok(f)
            }
            FrameType::FecRepair => {
                if plain.len() < Self::FEC_REPAIR_HDR {
                    return Err(FrameError::Truncated);
                }
                let e = read_be16(plain, 7) as usize;
                if Self::FEC_REPAIR_HDR + e > plain.len() {
                    return Err(FrameError::OutOfBounds);
                }
                let mut f = ParsedFrame::new(FrameType::FecRepair);
                f.fec_gen = read_be32(plain, 1);
                f.fec_k = read_be16(plain, 5);
                f.fec_e = e as u16;
                f.fec_seed = read_be32(plain, 9);
                f.data = plain[Self::FEC_REPAIR_HDR..Self::FEC_REPAIR_HDR + e].to_vec();
                Ok(f)
            }
            FrameType::Nack => {
                if plain.len() < Self::NACK_HDR {
                    return Err(FrameError::Truncated);
                }
                let n = plain[1] as usize;
                if Self::NACK_HDR + Self::NACK_ENTRY_LEN * n > plain.len() {
                    return Err(FrameError::OutOfBounds);
                }
                let mut nacks = Vec::with_capacity(n);
                for i in 0..n {
                    let o = Self::NACK_HDR + Self::NACK_ENTRY_LEN * i;
                    nacks.push(NackEntry {
                        gen: read_be32(plain, o),
                        have: read_be16(plain, o + 4),
                        try_num: plain[o + 6],
                    });
                }
                let mut f = ParsedFrame::new(FrameType::Nack);
                f.nacks = nacks;
                Ok(f)
            }
            FrameType::Kem => {
                if plain.len() < Self::KEM_HDR {
                    return Err(FrameError::Truncated);
                }
                let n = plain[8] as usize;
                if Self::KEM_HDR + n > plain.len() {
                    return Err(FrameError::OutOfBounds);
                }
                let mut f = ParsedFrame::new(FrameType::Kem);
                f.kem_kind = plain[1];
                f.kem_n = plain[2];
                f.kem_idx = plain[3];
                f.kem_seed = read_be32(plain, 4);
                f.data = plain[Self::KEM_HDR..Self::KEM_HDR + n].to_vec();
                Ok(f)
            }
            FrameType::Stream => {
                if plain.len() < Self::STREAM_HDR {
                    return Err(FrameError::Truncated);
                }
                let n = read_be16(plain, 1) as usize;
                if Self::STREAM_HDR + n > plain.len() {
                    return Err(FrameError::OutOfBounds);
                }
                let mut f = ParsedFrame::new(FrameType::Stream);
                f.token = read_be32(plain, 3);
                f.data = plain[Self::STREAM_HDR..Self::STREAM_HDR + n].to_vec();
                Ok(f)
            }
            FrameType::StreamShort => {
                if plain.len() < Self::STREAM_SHORT_HDR {
                    return Err(FrameError::Truncated);
                }
                let mut f = ParsedFrame::new(FrameType::Stream);
                f.short = true;
                f.token = plain[1] as u32;
                f.data = plain[Self::STREAM_SHORT_HDR..].to_vec();
                Ok(f)
            }
            FrameType::DataShort => {
                if plain.len() < Self::DATA_SHORT_HDR {
                    return Err(FrameError::Truncated);
                }
                let mut f = ParsedFrame::new(FrameType::Data);
                f.short = true;
                f.seq = ((plain[1] as u32) << 16) | ((plain[2] as u32) << 8) | (plain[3] as u32);
                f.data = plain[Self::DATA_SHORT_HDR..].to_vec();
                Ok(f)
            }
            FrameType::FecDataShort => {
                if plain.len() < Self::FEC_DATA_SHORT_HDR {
                    return Err(FrameError::Truncated);
                }
                let mut f = ParsedFrame::new(FrameType::FecData);
                f.short = true;
                f.fec_gen = read_be16(plain, 1) as u32;
                f.fec_idx = plain[3] as u16;
                f.data = plain[Self::FEC_DATA_SHORT_HDR..].to_vec();
                Ok(f)
            }
            FrameType::FecRepairShort => {
                if plain.len() < Self::FEC_REPAIR_SHORT_HDR {
                    return Err(FrameError::Truncated);
                }
                let mut f = ParsedFrame::new(FrameType::FecRepair);
                f.short = true;
                f.fec_gen = read_be16(plain, 1) as u32;
                f.fec_k = (plain[3] as u16) + 1;
                f.fec_idx = plain[4] as u16;
                f.fec_e = (plain.len() - Self::FEC_REPAIR_SHORT_HDR) as u16;
                f.data = plain[Self::FEC_REPAIR_SHORT_HDR..].to_vec();
                Ok(f)
            }
        }
    }
}

#[inline]
fn read_be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

#[inline]
fn read_be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn read_be64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

// MARK: - Reassembler

struct PartialMsg {
    seq: u32,
    buf: Vec<u8>,
    covered: Vec<bool>,
    got: usize,
}

pub struct Reassembler {
    msgs: HashMap<u16, PartialMsg>,
    order: VecDeque<u16>,
    cap: usize,
}

impl Reassembler {
    pub fn new(max_in_flight: usize) -> Self {
        Self {
            msgs: HashMap::new(),
            order: VecDeque::new(),
            cap: max_in_flight.max(1),
        }
    }

    pub fn push(&mut self, f: &ParsedFrame) -> Option<Vec<u8>> {
        if f.frame_type != FrameType::Frag {
            return None;
        }
        if f.total == 0 {
            self.msgs.remove(&f.msg_id);
            return Some(Vec::new());
        }
        let total = f.total as usize;
        let need_new = match self.msgs.get(&f.msg_id) {
            Some(p) => p.seq != f.seq || p.buf.len() != total,
            None => true,
        };
        if need_new {
            self.msgs.insert(
                f.msg_id,
                PartialMsg {
                    seq: f.seq,
                    buf: vec![0u8; total],
                    covered: vec![false; total],
                    got: 0,
                },
            );
            self.order.push_back(f.msg_id);
            while self.msgs.len() > self.cap {
                if let Some(ev) = self.order.pop_front() {
                    self.msgs.remove(&ev);
                } else {
                    break;
                }
            }
        }

        let start = f.off as usize;
        let p = self.msgs.get_mut(&f.msg_id)?;
        if start + f.data.len() > p.buf.len() {
            return None;
        }
        for (i, &b) in f.data.iter().enumerate() {
            let pos = start + i;
            if !p.covered[pos] {
                p.buf[pos] = b;
                p.covered[pos] = true;
                p.got += 1;
            }
        }
        if p.got >= total {
            let done = self.msgs.remove(&f.msg_id)?;
            return Some(done.buf);
        }
        None
    }
}

// MARK: - Sizing

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SizingError {
    #[error("sizing: MaxWire {0} exceeds max IPv4 UDP payload")]
    MaxWireTooLarge(usize),
    #[error("sizing: MaxWire {max_wire} too small for overhead {overhead} + fragHdr {frag_hdr}")]
    MaxWireTooSmall {
        max_wire: usize,
        overhead: usize,
        frag_hdr: usize,
    },
    #[error("sizing: window [{lo},{hi}] swallows every legal size up to {max_wire}")]
    WindowSwallowsAll {
        lo: usize,
        hi: usize,
        max_wire: usize,
    },
    #[error("sizing: pad-up impossible, window [{lo},{hi}] reaches MaxWire {max_wire}")]
    PadUpImpossible {
        lo: usize,
        hi: usize,
        max_wire: usize,
    },
    #[error("sizing: no legal chunk size (target={target} overhead={overhead} fragHdr={frag_hdr})")]
    NoLegalChunkSize {
        target: usize,
        overhead: usize,
        frag_hdr: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizingPolicy {
    Auto,
    PadUp,
    Split,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DropWindow {
    pub lo: usize,
    pub hi: usize,
}

impl DropWindow {
    pub fn new(lo: usize, hi: usize) -> Self {
        Self { lo, hi }
    }

    pub fn is_active(self) -> bool {
        self.hi >= self.lo && self.hi > 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SizingChunk {
    pub offset: usize,
    pub length: usize,
    pub is_frag: bool,
    pub pad_to: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SizingParams {
    pub overhead: usize,
    pub data_hdr: usize,
    pub frag_hdr: usize,
    pub max_wire: usize,
    pub win: DropWindow,
    pub policy: SizingPolicy,
}

impl SizingParams {
    pub const MAX_UDP_PAYLOAD: usize = 65507;

    pub fn new(
        overhead: usize,
        data_hdr: usize,
        frag_hdr: usize,
        max_wire: usize,
        win: DropWindow,
        policy: SizingPolicy,
    ) -> Self {
        Self {
            overhead,
            data_hdr,
            frag_hdr,
            max_wire,
            win,
            policy,
        }
    }

    #[inline]
    pub fn wire_length(&self, plaintext: usize) -> usize {
        self.overhead + plaintext
    }

    #[inline]
    pub fn in_window(&self, wire: usize) -> bool {
        self.win.is_active() && wire >= self.win.lo && wire <= self.win.hi
    }

    pub fn validate(&self) -> Result<(), SizingError> {
        if self.max_wire > Self::MAX_UDP_PAYLOAD {
            return Err(SizingError::MaxWireTooLarge(self.max_wire));
        }
        if self.max_wire <= self.overhead + self.frag_hdr {
            return Err(SizingError::MaxWireTooSmall {
                max_wire: self.max_wire,
                overhead: self.overhead,
                frag_hdr: self.frag_hdr,
            });
        }
        if self.win.is_active()
            && self.win.lo <= self.overhead + self.frag_hdr
            && self.win.hi >= self.max_wire
        {
            return Err(SizingError::WindowSwallowsAll {
                lo: self.win.lo,
                hi: self.win.hi,
                max_wire: self.max_wire,
            });
        }
        Ok(())
    }

    pub fn plan(&self, app_len: usize) -> Result<Vec<SizingChunk>, SizingError> {
        let plain = self.data_hdr + app_len;
        let wire = self.wire_length(plain);
        if wire <= self.max_wire && !self.in_window(wire) {
            return Ok(vec![SizingChunk {
                offset: 0,
                length: app_len,
                is_frag: false,
                pad_to: plain,
            }]);
        }

        let pad_target_wire = self.win.hi + 1;
        let can_pad_up = self.win.is_active() && pad_target_wire <= self.max_wire;

        if self.in_window(wire) && wire <= self.max_wire {
            match self.policy {
                SizingPolicy::Split => return self.split(app_len),
                SizingPolicy::PadUp => {
                    if !can_pad_up {
                        return Err(SizingError::PadUpImpossible {
                            lo: self.win.lo,
                            hi: self.win.hi,
                            max_wire: self.max_wire,
                        });
                    }
                    let pad_plain = plain.max(pad_target_wire.saturating_sub(self.overhead));
                    return Ok(vec![SizingChunk {
                        offset: 0,
                        length: app_len,
                        is_frag: false,
                        pad_to: pad_plain,
                    }]);
                }
                SizingPolicy::Auto => {
                    if can_pad_up {
                        let pad_plain = plain.max(pad_target_wire.saturating_sub(self.overhead));
                        return Ok(vec![SizingChunk {
                            offset: 0,
                            length: app_len,
                            is_frag: false,
                            pad_to: pad_plain,
                        }]);
                    }
                    return self.split(app_len);
                }
            }
        }

        self.split(app_len)
    }

    fn split(&self, app_len: usize) -> Result<Vec<SizingChunk>, SizingError> {
        let target = if self.win.is_active() && self.win.hi < self.max_wire {
            self.max_wire
        } else if self.win.is_active() {
            self.win.lo.saturating_sub(1)
        } else {
            self.max_wire
        };
        if target <= self.overhead + self.frag_hdr {
            return Err(SizingError::NoLegalChunkSize {
                target,
                overhead: self.overhead,
                frag_hdr: self.frag_hdr,
            });
        }
        let per_chunk = target - self.overhead - self.frag_hdr;
        let mut chunks = Vec::new();
        let mut off = 0usize;
        while off < app_len {
            let n = per_chunk.min(app_len - off);
            let plain = self.frag_hdr + n;
            chunks.push(SizingChunk {
                offset: off,
                length: n,
                is_frag: true,
                pad_to: self.frag_pad_to(plain),
            });
            off += per_chunk;
        }
        if chunks.is_empty() {
            chunks.push(SizingChunk {
                offset: 0,
                length: 0,
                is_frag: true,
                pad_to: self.frag_pad_to(self.frag_hdr),
            });
        }
        Ok(chunks)
    }

    fn frag_pad_to(&self, plain: usize) -> usize {
        if self.in_window(self.wire_length(plain)) && self.win.hi + 1 <= self.max_wire {
            let up = (self.win.hi + 1).saturating_sub(self.overhead);
            if up > plain {
                return up;
            }
        }
        plain
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_v2_flags_and_tlv_fields_roundtrip() {
        // Legacy v1 frame types must be rejected as unknown.
        for legacy in [0x06u8, 0x09, 0x0A, 0x0B, 0x0C, 0x10] {
            assert_eq!(FrameType::from_u8(legacy), None);
            assert!(matches!(
                FrameCodec::parse(&[legacy, 0, 0, 0, 0, 0, 0, 0]),
                Err(FrameError::UnknownType(_))
            ));
        }

        let mut body = FrameCodec::build_keepalive_want(1);
        assert_eq!(body[0], 0x43);
        let mut fields = Vec::new();
        let ack = AckPayload {
            path: 2,
            ctr: 12345,
            packets: 99,
            bytes: 88888,
            recv_at_micros: 1_700_000_000_000,
            hold_micros: 420,
        };
        FrameCodec::append_field(&mut fields, FIELD_REPORT, &FrameCodec::encode_ack(ack)).unwrap();
        FrameCodec::append_field(&mut fields, FIELD_WANT_HOPS, &[]).unwrap();
        body = FrameCodec::join_fields(body, &fields).unwrap();
        assert_eq!(body[0], 0x03 | FLAG_WANT | FLAG_FIELDS);

        let (bare, split_body, split_fields, want) = FrameCodec::split_fields(&body).unwrap();
        assert_eq!(bare, FrameType::Keepalive as u8);
        assert!(want);
        assert_eq!(split_body.len(), 1);
        let parsed = FrameCodec::parse_body(bare, split_body).unwrap();
        assert_eq!(parsed.frame_type, FrameType::Keepalive);

        let (t1, v1, rest) = FrameCodec::next_field(split_fields).unwrap().unwrap();
        assert_eq!(t1, FIELD_REPORT);
        assert_eq!(FrameCodec::parse_ack(v1).unwrap(), ack);
        let (t2, v2, rest) = FrameCodec::next_field(rest).unwrap().unwrap();
        assert_eq!(t2, FIELD_WANT_HOPS);
        assert!(v2.is_empty());
        assert!(FrameCodec::next_field(rest).unwrap().is_none());

        // Malformed trailing length > len - 3 rejected.
        assert_eq!(
            FrameCodec::split_fields(&[FLAG_FIELDS, 0x00, 0x01]),
            Err(FrameError::MalformedFields)
        );
        assert_eq!(
            FrameCodec::split_fields(&[FLAG_FIELDS, 0x00]),
            Err(FrameError::MalformedFields)
        );
    }
}
