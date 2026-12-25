// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use crate::fec::FECEncoder;
use crate::stream::stripe::{MEMBER_ROOM, REPAIR_HEADER, STRIPE_MAX};
use crate::stream::tally::{HeldStripe, Tally, STRIPES_ALL};
use std::collections::VecDeque;

// MARK: - Wire v2 / v312 Stream Framing (`tsubasa/internal/stream/wire.go`)
//
// Packet layout:
//   packet = [ 0x00 | n uv | report[n] ] [ pn uv | below uv | frame... ]
//   report = TALLY (0x0D) | GONE (0x0F) | AGAIN (0x12) | WAYS (0x13) | COPY (0x15)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamFrameType {
    Stream = 0x01,
    MaxData = 0x03,
    Reset = 0x04,
    Open = 0x05,
    Ping = 0x06,
    Repair = 0x07,
    AckFreq = 0x09,
    Datagram = 0x0A,
    Member = 0x0B,
    Tally = 0x0D,
    Windows = 0x0E,
    Gone = 0x0F,
    // v312 (`Cap312`) frames:
    BriefMember = 0x10,
    BriefRepair = 0x11,
    Again = 0x12,
    Ways = 0x13,
    WholeRepair = 0x14,
    Copy = 0x15,
    Last = 0x18,
    LastRepair = 0x1C,
}

impl StreamFrameType {
    #[inline]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Stream),
            0x03 => Some(Self::MaxData),
            0x04 => Some(Self::Reset),
            0x05 => Some(Self::Open),
            0x06 => Some(Self::Ping),
            0x07 => Some(Self::Repair),
            0x09 => Some(Self::AckFreq),
            0x0A => Some(Self::Datagram),
            0x0B => Some(Self::Member),
            0x0D => Some(Self::Tally),
            0x0E => Some(Self::Windows),
            0x0F => Some(Self::Gone),
            0x10 => Some(Self::BriefMember),
            0x11 => Some(Self::BriefRepair),
            0x12 => Some(Self::Again),
            0x13 => Some(Self::Ways),
            0x14 => Some(Self::WholeRepair),
            0x15 => Some(Self::Copy),
            0x18..=0x1B => Some(Self::Last),
            0x1C..=0x1F => Some(Self::LastRepair),
            _ => None,
        }
    }

    #[inline]
    pub fn is_report(self) -> bool {
        matches!(
            self,
            Self::Tally | Self::Gone | Self::Again | Self::Ways | Self::Copy
        )
    }
}

pub const FLAG_FIN: u8 = 0x01;
pub const FLAG_UNCUT: u8 = 0x01;
pub const FLAG_BRIEF: u8 = 0x02;
pub const LAST_TAIL: usize = 3; // index u8 | off u16
pub const LAST_MORE: usize = 1 + 2 + MEMBER_ROOM - LAST_TAIL;
pub const STREAM_FRAME_OVERHEAD: usize = 1 + 1 + 10 + 10 + 10; // 32 bytes worst-case
pub const STREAM_REPAIR_HEADER: usize = REPAIR_HEADER;
pub const STREAM_MEMBER_ROOM: usize = MEMBER_ROOM;

#[derive(Debug, Clone)]
pub struct StreamWireFrame {
    pub frame_type: StreamFrameType,
    pub brief: bool,
    pub uncut: bool,
    pub id: u64,
    pub off: u64,
    pub fin: bool,
    pub data: Vec<u8>,
    pub max: u64,
    pub code: u8,
    pub addr: String,
    pub seed: u32,
    pub tally: Option<Tally>,
}

impl StreamWireFrame {
    pub fn new(frame_type: StreamFrameType) -> Self {
        Self {
            frame_type,
            brief: false,
            uncut: false,
            id: 0,
            off: 0,
            fin: false,
            data: Vec::new(),
            max: 0,
            code: 0,
            addr: String::new(),
            seed: 0,
            tally: None,
        }
    }
}

pub struct StreamWireCodec;

impl StreamWireCodec {
    #[inline]
    pub fn uv_len(mut v: u64) -> usize {
        let mut n = 1usize;
        while v >= 0x80 {
            v >>= 7;
            n += 1;
        }
        n
    }

    #[inline]
    pub fn append_uvarint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push(((v & 0x7F) as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    #[inline]
    pub fn append_be32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_be_bytes());
    }

    pub fn append_stream_header(out: &mut Vec<u8>, id: u64, off: u64, length: u64, fin: bool) {
        out.push(StreamFrameType::Stream as u8);
        out.push(if fin { FLAG_FIN } else { 0 });
        Self::append_uvarint(out, id);
        Self::append_uvarint(out, off);
        Self::append_uvarint(out, length);
    }

    pub fn append_stream(out: &mut Vec<u8>, id: u64, off: u64, data: &[u8], fin: bool) {
        Self::append_stream_header(out, id, off, data.len() as u64, fin);
        out.extend_from_slice(data);
    }

    pub fn append_open(out: &mut Vec<u8>, id: u64, addr: &str) {
        let utf8 = addr.as_bytes();
        let n = utf8.len().min(255);
        out.push(StreamFrameType::Open as u8);
        Self::append_uvarint(out, id);
        out.push(n as u8);
        if n > 0 {
            out.extend_from_slice(&utf8[..n]);
        }
    }

    pub fn append_windows(out: &mut Vec<u8>, stream_win: u64, conn_win: u64) {
        out.push(StreamFrameType::Windows as u8);
        Self::append_uvarint(out, stream_win);
        Self::append_uvarint(out, conn_win);
    }

    pub fn append_max_data(out: &mut Vec<u8>, id: u64, max: u64) {
        out.push(StreamFrameType::MaxData as u8);
        Self::append_uvarint(out, id);
        Self::append_uvarint(out, max);
    }

    pub fn append_reset(out: &mut Vec<u8>, id: u64, code: u8) {
        out.push(StreamFrameType::Reset as u8);
        Self::append_uvarint(out, id);
        out.push(code);
    }

    #[inline]
    pub fn append_ping(out: &mut Vec<u8>) {
        out.push(StreamFrameType::Ping as u8);
    }

    #[inline]
    pub fn append_gone(out: &mut Vec<u8>) {
        out.push(StreamFrameType::Gone as u8);
    }

    pub fn append_ack_freq(out: &mut Vec<u8>, seq: u64, every: u64, delay_us: u64) {
        out.push(StreamFrameType::AckFreq as u8);
        Self::append_uvarint(out, seq);
        Self::append_uvarint(out, every);
        Self::append_uvarint(out, delay_us);
    }

    pub fn append_datagram(out: &mut Vec<u8>, id: u64, payload: &[u8]) {
        out.push(StreamFrameType::Datagram as u8);
        Self::append_uvarint(out, id);
        Self::append_uvarint(out, payload.len() as u64);
        out.extend_from_slice(payload);
    }

    pub fn append_member(out: &mut Vec<u8>, index: usize, off: u64) {
        Self::append_member_ex(out, index, false, off);
    }

    pub fn append_member_ex(out: &mut Vec<u8>, index: usize, brief: bool, off: u64) {
        let typ = if brief {
            StreamFrameType::BriefMember as u8
        } else {
            StreamFrameType::Member as u8
        };
        out.push(typ);
        Self::append_uvarint(out, index as u64);
        Self::append_uvarint(out, off);
    }

    /// Starts a compact `fLast` (`0x18..=0x1B`) STREAM+MEMBER frame; returns its byte offset in `out` for `end_last`.
    pub fn append_last(out: &mut Vec<u8>, id: u64, off: u64, fin: bool) -> usize {
        let at = out.len();
        let mut typ = StreamFrameType::Last as u8;
        if fin {
            typ |= FLAG_FIN;
        }
        out.push(typ);
        Self::append_uvarint(out, id);
        Self::append_uvarint(out, off);
        at
    }

    /// Finishes an `fLast` frame started at `at` by appending the 3-byte member tail (`index u8 | off u16`).
    pub fn end_last(out: &mut Vec<u8>, at: usize, index: usize, brief: bool, off: u64) {
        if brief {
            out[at] |= FLAG_BRIEF;
        }
        out.push(index as u8);
        out.extend_from_slice(&(off as u16).to_be_bytes());
    }

    #[inline]
    pub fn append_again(out: &mut Vec<u8>, thousandths: u64) {
        out.push(StreamFrameType::Again as u8);
        Self::append_uvarint(out, thousandths);
    }

    #[inline]
    pub fn append_copy(out: &mut Vec<u8>) {
        out.push(StreamFrameType::Copy as u8);
    }

    #[inline]
    pub fn stream_head(id: u64, off: u64, n: usize) -> usize {
        2 + Self::uv_len(id) + Self::uv_len(off) + Self::uv_len(n as u64)
    }

    #[inline]
    pub fn repair_head(first: u64, shorts: bool) -> usize {
        if shorts {
            1 + 3 + 2 + 1 + 2 + 2
        } else {
            1 + Self::uv_len(first) + 2 + 2 + 4 + 2 + 2
        }
    }

    /// Appends a compact `fLastRepair` (`0x1C..=0x1F`) frame (`back u24 | span u16 | k-1 u8 | r u16 | coded`).
    #[allow(clippy::too_many_arguments)]
    pub fn append_last_repair(
        out: &mut Vec<u8>,
        back: u64,
        span: u64,
        k: usize,
        brief: bool,
        uncut: bool,
        r: usize,
        coded: &[u8],
    ) {
        let mut typ = StreamFrameType::LastRepair as u8;
        if brief {
            typ |= FLAG_BRIEF;
        }
        if uncut {
            typ |= FLAG_UNCUT;
        }
        out.push(typ);
        out.push((back >> 16) as u8);
        out.push((back >> 8) as u8);
        out.push(back as u8);
        out.extend_from_slice(&(span as u16).to_be_bytes());
        out.push((k.saturating_sub(1)) as u8);
        out.extend_from_slice(&(r as u16).to_be_bytes());
        out.extend_from_slice(coded);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_repair_ex(
        out: &mut Vec<u8>,
        first: u64,
        span: u64,
        k: usize,
        brief: bool,
        uncut: bool,
        r: usize,
        coded: &[u8],
    ) {
        let (typ, n) = if brief {
            (
                StreamFrameType::BriefRepair as u8,
                ((k as u64) << 1) | u64::from(uncut),
            )
        } else if uncut {
            (StreamFrameType::WholeRepair as u8, k as u64)
        } else {
            (StreamFrameType::Repair as u8, k as u64)
        };
        out.push(typ);
        Self::append_uvarint(out, first);
        Self::append_uvarint(out, span);
        Self::append_uvarint(out, n);
        Self::append_be32(out, FECEncoder::repair_seed(0, r));
        Self::append_uvarint(out, coded.len() as u64);
        out.extend_from_slice(coded);
    }

    pub fn append_repair(
        out: &mut Vec<u8>,
        first: u64,
        span: u64,
        k: usize,
        seed: u32,
        coded: &[u8],
    ) {
        out.push(StreamFrameType::Repair as u8);
        Self::append_uvarint(out, first);
        Self::append_uvarint(out, span);
        Self::append_uvarint(out, k as u64);
        Self::append_be32(out, seed);
        Self::append_uvarint(out, coded.len() as u64);
        out.extend_from_slice(coded);
    }

    /// Wire v2 shrunk `fTally` (`0x0D`): 3 leading uvarints (`largest`, `largest+1-settled`, `largest+1-next`) + `(2n+more)` + `n` stripes.
    pub fn append_tally(out: &mut Vec<u8>, t: &Tally) {
        out.push(StreamFrameType::Tally as u8);
        Self::append_uvarint(out, t.largest);
        Self::append_uvarint(out, t.largest + 1 - t.settled);
        Self::append_uvarint(out, t.largest + 1 - t.next);
        let mut n = (t.stripes.len() as u64) << 1;
        if t.more {
            n |= 1;
        }
        Self::append_uvarint(out, n);
        let mut prev = t.largest;
        for (i, s) in t.stripes.iter().enumerate() {
            if i == 0 {
                Self::append_uvarint(out, prev - s.first);
            } else {
                Self::append_uvarint(out, s.first - prev);
            }
            prev = s.first;
            if s.whole {
                out.push(0);
            } else {
                Self::append_uvarint(out, (s.packets as u64) + 1);
                Self::append_uvarint(out, s.repairs as u64);
            }
        }
    }

    /// Writes `[0x00 | len(reports) uv | reports...]` if `reports` is non-empty.
    pub fn report_part(out: &mut Vec<u8>, reports: &[u8]) {
        if !reports.is_empty() {
            out.push(0);
            Self::append_uvarint(out, reports.len() as u64);
            out.extend_from_slice(reports);
        }
    }

    /// Strips any leading `0x00` report prefix, returning the numbered `ownPart` slice
    /// (`&[]` if the packet carried reports alone, or `None` if malformed).
    pub fn own_part(pkt: &[u8]) -> Option<&[u8]> {
        if pkt.is_empty() || pkt[0] != 0 {
            return Some(pkt);
        }
        let mut idx = 1usize;
        let n_u64 = read_uvarint(pkt, &mut idx)?;
        let n = usize::try_from(n_u64).ok()?;
        if idx.checked_add(n)? > pkt.len() {
            return None;
        }
        Some(&pkt[idx + n..])
    }

    /// Parses an `rc.3` stream packet into `(pn, below, frames)`.
    /// Report-only packets return `pn == 0, below == 0`.
    pub fn parse_packet(pkt: &[u8]) -> Option<(u64, u64, Vec<StreamWireFrame>)> {
        let mut out = Vec::with_capacity(4);
        let (pn, below) = Self::parse_packet_into(pkt, &mut out)?;
        Some((pn, below, out))
    }

    /// Parses an `rc.3` stream packet into a caller-reused `out` frame buffer
    /// (zero heap allocation per packet once warmed up; matching upstream `v301.01` `parsePacketInto`).
    pub fn parse_packet_into(pkt: &[u8], out: &mut Vec<StreamWireFrame>) -> Option<(u64, u64)> {
        out.clear();
        if pkt.is_empty() {
            return None;
        }
        let mut idx = 0usize;
        if pkt[0] == 0 {
            idx += 1;
            let n_u64 = read_uvarint(pkt, &mut idx)?;
            let n = usize::try_from(n_u64).ok()?;
            let end = idx.checked_add(n)?;
            if end > pkt.len() {
                return None;
            }
            parse_frames(&pkt[idx..end], 0, out, true)?;
            idx = end;
            if idx == pkt.len() {
                return Some((0, 0));
            }
        }
        let pn = read_uvarint(pkt, &mut idx)?;
        let below = read_uvarint(pkt, &mut idx)?;
        if pn == 0 {
            return None;
        }
        parse_frames(&pkt[idx..], pn, out, false)?;
        Some((pn, below))
    }
}

fn parse_frames(buf: &[u8], pn: u64, out: &mut Vec<StreamWireFrame>, reports: bool) -> Option<()> {
    let mut idx = 0usize;
    while idx < buf.len() {
        let typ_byte = read_byte(buf, &mut idx)?;
        let typ = StreamFrameType::from_u8(typ_byte)?;
        if typ.is_report() != reports {
            return None;
        }
        let mut f = StreamWireFrame::new(typ);
        match typ {
            StreamFrameType::Stream => {
                let flags = read_byte(buf, &mut idx)?;
                f.fin = (flags & FLAG_FIN) != 0;
                f.id = read_uvarint(buf, &mut idx)?;
                f.off = read_uvarint(buf, &mut idx)?;
                let n = usize::try_from(read_uvarint(buf, &mut idx)?).ok()?;
                f.data = read_bytes(buf, &mut idx, n)?;
            }
            StreamFrameType::MaxData | StreamFrameType::Windows => {
                f.id = read_uvarint(buf, &mut idx)?;
                f.max = read_uvarint(buf, &mut idx)?;
            }
            StreamFrameType::Reset => {
                f.id = read_uvarint(buf, &mut idx)?;
                f.code = read_byte(buf, &mut idx)?;
            }
            StreamFrameType::Open => {
                f.id = read_uvarint(buf, &mut idx)?;
                let n = read_byte(buf, &mut idx)? as usize;
                let raw = read_bytes(buf, &mut idx, n)?;
                f.addr = String::from_utf8(raw).ok()?;
            }
            StreamFrameType::Ping | StreamFrameType::Gone | StreamFrameType::Copy => {}
            StreamFrameType::Again => {
                f.id = read_uvarint(buf, &mut idx)?;
            }
            StreamFrameType::Ways => {
                let start = idx;
                let count = read_uvarint(buf, &mut idx)?;
                for _ in 0..count {
                    let _path = read_byte(buf, &mut idx)?;
                    let _short = read_uvarint(buf, &mut idx)?;
                }
                f.data = buf[start..idx].to_vec();
            }
            StreamFrameType::Tally => {
                f.tally = Some(read_tally(buf, &mut idx)?);
            }
            StreamFrameType::AckFreq => {
                f.id = read_uvarint(buf, &mut idx)?;
                f.max = read_uvarint(buf, &mut idx)?;
                f.off = read_uvarint(buf, &mut idx)?;
            }
            StreamFrameType::Datagram => {
                f.id = read_uvarint(buf, &mut idx)?;
                let n = usize::try_from(read_uvarint(buf, &mut idx)?).ok()?;
                f.data = read_bytes(buf, &mut idx, n)?;
            }
            StreamFrameType::Member | StreamFrameType::BriefMember => {
                f.frame_type = StreamFrameType::Member;
                f.brief = typ == StreamFrameType::BriefMember;
                f.id = read_uvarint(buf, &mut idx)?;
                f.off = read_uvarint(buf, &mut idx)?;
            }
            StreamFrameType::Repair
            | StreamFrameType::BriefRepair
            | StreamFrameType::WholeRepair => {
                f.frame_type = StreamFrameType::Repair;
                f.brief = typ == StreamFrameType::BriefRepair;
                f.uncut = typ == StreamFrameType::WholeRepair;
                f.off = read_uvarint(buf, &mut idx)?;
                f.max = read_uvarint(buf, &mut idx)?;
                let n_or_k = read_uvarint(buf, &mut idx)?;
                if f.brief {
                    f.uncut = (n_or_k & 1) != 0;
                    f.id = n_or_k >> 1;
                } else {
                    f.id = n_or_k;
                }
                f.seed = read_be32(buf, &mut idx)?;
                let raw_len = read_uvarint(buf, &mut idx)?;
                let clamped = raw_len.min(1 << 16) as usize;
                f.data = read_bytes(buf, &mut idx, clamped)?;
            }
            StreamFrameType::Last => {
                let brief = (typ_byte & FLAG_BRIEF) != 0;
                f.frame_type = StreamFrameType::Stream;
                f.fin = (typ_byte & FLAG_FIN) != 0;
                f.id = read_uvarint(buf, &mut idx)?;
                f.off = read_uvarint(buf, &mut idx)?;
                let rem = buf.len().checked_sub(idx)?;
                if rem < LAST_TAIL {
                    return None;
                }
                let data_len = rem - LAST_TAIL;
                f.data = read_bytes(buf, &mut idx, data_len)?;
                let tail = read_bytes(buf, &mut idx, LAST_TAIL)?;
                out.push(f);
                let mut m = StreamWireFrame::new(StreamFrameType::Member);
                m.brief = brief;
                m.id = tail[0] as u64;
                m.off = u16::from_be_bytes([tail[1], tail[2]]) as u64;
                f = m;
            }
            StreamFrameType::LastRepair => {
                f.brief = (typ_byte & FLAG_BRIEF) != 0;
                f.uncut = (typ_byte & FLAG_UNCUT) != 0;
                f.frame_type = StreamFrameType::Repair;
                let h = read_bytes(buf, &mut idx, 8)?;
                let back = ((h[0] as u64) << 16) | ((h[1] as u64) << 8) | (h[2] as u64);
                f.off = pn.saturating_sub(back);
                f.max = u16::from_be_bytes([h[3], h[4]]) as u64;
                f.id = (h[5] as u64) + 1;
                let r = u16::from_be_bytes([h[6], h[7]]) as usize;
                f.seed = FECEncoder::repair_seed(0, r);
                let rem = buf.len() - idx;
                f.data = read_bytes(buf, &mut idx, rem)?;
            }
        }
        out.push(f);
    }
    Some(())
}

fn read_tally(buf: &[u8], idx: &mut usize) -> Option<Tally> {
    let largest = read_uvarint(buf, idx)?;
    let settled_off = read_uvarint(buf, idx)?;
    let next_off = read_uvarint(buf, idx)?;
    let n = read_uvarint(buf, idx)?;
    let largest_plus_one = largest.checked_add(1)?;
    if settled_off > largest_plus_one
        || next_off > largest_plus_one
        || (n >> 1) > (STRIPES_ALL as u64)
    {
        return None;
    }
    let settled = largest_plus_one - settled_off;
    let next = largest_plus_one - next_off;
    let more = (n & 1) != 0;
    let count = (n >> 1) as usize;
    let mut stripes = Vec::with_capacity(count);
    let mut prev = largest;
    for i in 0..count {
        let gap = read_uvarint(buf, idx)?;
        let first = if i == 0 {
            if gap > prev {
                return None;
            }
            prev - gap
        } else {
            if gap == 0 || gap > largest.saturating_sub(prev) {
                return None;
            }
            prev + gap
        };
        if first == 0 {
            return None;
        }
        prev = first;
        let st = read_uvarint(buf, idx)?;
        let hs = if st == 0 {
            HeldStripe {
                first,
                whole: true,
                packets: 0,
                repairs: 0,
            }
        } else {
            let rep = read_uvarint(buf, idx)?;
            if st - 1 > (STRIPE_MAX as u64) || rep > 4 * (STRIPE_MAX as u64) {
                return None;
            }
            HeldStripe {
                first,
                whole: false,
                packets: (st - 1) as usize,
                repairs: rep as usize,
            }
        };
        stripes.push(hs);
    }
    Some(Tally {
        largest,
        settled,
        next,
        stripes,
        more,
    })
}

#[inline]
pub fn read_uvarint(buf: &[u8], idx: &mut usize) -> Option<u64> {
    let mut x = 0u64;
    let mut s = 0u32;
    for i in 0..10 {
        if *idx >= buf.len() {
            return None;
        }
        let b = buf[*idx];
        *idx += 1;
        if b < 0x80 {
            if i == 9 && b > 1 {
                return None;
            }
            return Some(x | ((b as u64) << s));
        }
        x |= ((b & 0x7F) as u64) << s;
        s += 7;
    }
    None
}

#[inline]
fn read_byte(buf: &[u8], idx: &mut usize) -> Option<u8> {
    if *idx >= buf.len() {
        return None;
    }
    let b = buf[*idx];
    *idx += 1;
    Some(b)
}

#[inline]
fn read_be32(buf: &[u8], idx: &mut usize) -> Option<u32> {
    if idx.checked_add(4)? > buf.len() {
        return None;
    }
    let v = u32::from_be_bytes([buf[*idx], buf[*idx + 1], buf[*idx + 2], buf[*idx + 3]]);
    *idx += 4;
    Some(v)
}

#[inline]
fn read_bytes(buf: &[u8], idx: &mut usize, n: usize) -> Option<Vec<u8>> {
    let end = idx.checked_add(n)?;
    if end > buf.len() {
        return None;
    }
    let out = buf[*idx..end].to_vec();
    *idx = end;
    Some(out)
}

// MARK: - Chunked FIFO Byte Queue (O(1) Front Drain, Zero O(N) Shifts)

#[derive(Debug, Default)]
pub struct StreamByteQueue {
    chunks: VecDeque<Vec<u8>>,
    head_offset: usize,
    count: usize,
}

impl StreamByteQueue {
    pub fn new() -> Self {
        Self {
            chunks: VecDeque::new(),
            head_offset: 0,
            count: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn push(&mut self, data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        self.count += data.len();
        self.chunks.push_back(data);
    }

    pub fn push_front(&mut self, data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        if self.head_offset > 0 {
            if let Some(front) = self.chunks.front_mut() {
                let tail = front.split_off(self.head_offset);
                *front = tail;
            }
            self.head_offset = 0;
        }
        self.count += data.len();
        self.chunks.push_front(data);
    }

    pub fn read(&mut self, max_bytes: usize) -> Vec<u8> {
        if self.count == 0 || max_bytes == 0 {
            return Vec::new();
        }
        let take = self.count.min(max_bytes);
        if let Some(first) = self.chunks.front() {
            let avail = first.len() - self.head_offset;
            if take <= avail {
                if self.head_offset == 0 && take == first.len() {
                    self.count -= take;
                    return self.chunks.pop_front().unwrap();
                }
                let out = first[self.head_offset..self.head_offset + take].to_vec();
                self.head_offset += take;
                self.count -= take;
                if self.head_offset >= first.len() {
                    self.chunks.pop_front();
                    self.head_offset = 0;
                }
                return out;
            }
        }
        let mut out = Vec::with_capacity(take);
        let mut rem = take;
        while rem > 0 {
            let Some(front) = self.chunks.front() else {
                break;
            };
            let avail = front.len() - self.head_offset;
            let n = rem.min(avail);
            out.extend_from_slice(&front[self.head_offset..self.head_offset + n]);
            self.head_offset += n;
            rem -= n;
            self.count -= n;
            if self.head_offset >= front.len() {
                self.chunks.pop_front();
                self.head_offset = 0;
            }
        }
        out
    }

    pub fn discard(&mut self, n_raw: usize) {
        let mut rem = n_raw.min(self.count);
        while rem > 0 {
            let Some(front) = self.chunks.front() else {
                break;
            };
            let avail = front.len() - self.head_offset;
            if rem >= avail {
                rem -= avail;
                self.count -= avail;
                self.chunks.pop_front();
                self.head_offset = 0;
            } else {
                self.head_offset += rem;
                self.count -= rem;
                rem = 0;
            }
        }
    }

    pub fn append_at(&self, out: &mut Vec<u8>, offset: usize, length: usize) {
        if length == 0 || offset + length > self.count {
            return;
        }
        let mut skip = offset;
        let mut idx = 0usize;
        let mut off = self.head_offset;
        while idx < self.chunks.len() {
            let avail = self.chunks[idx].len() - off;
            if skip < avail {
                off += skip;
                break;
            }
            skip -= avail;
            idx += 1;
            off = 0;
        }
        let mut rem = length;
        while rem > 0 && idx < self.chunks.len() {
            let c = &self.chunks[idx];
            let avail = c.len() - off;
            let n = rem.min(avail);
            out.extend_from_slice(&c[off..off + n]);
            rem -= n;
            idx += 1;
            off = 0;
        }
    }

    pub fn reset(&mut self) {
        self.chunks.clear();
        self.chunks.shrink_to_fit();
        self.head_offset = 0;
        self.count = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_v2_packet_split_shrunk_tally_and_no_fseen() {
        // Legacy fSeen (0x0C) must be rejected as unknown.
        assert_eq!(StreamFrameType::from_u8(0x0C), None);
        let mut legacy_seen = Vec::new();
        StreamWireCodec::report_part(&mut legacy_seen, &[0x0C, 0x01, 0x02]);
        assert!(StreamWireCodec::parse_packet(&legacy_seen).is_none());

        let tally = Tally {
            largest: 300,
            settled: 295,
            next: 240,
            stripes: vec![
                HeldStripe {
                    first: 193,
                    whole: false,
                    packets: 60,
                    repairs: 5,
                },
                HeldStripe {
                    first: 257,
                    whole: true,
                    packets: 0,
                    repairs: 0,
                },
            ],
            more: true,
        };

        let mut reports = Vec::new();
        StreamWireCodec::append_tally(&mut reports, &tally);

        // 1. Report-only packet
        let mut rep_only = Vec::new();
        StreamWireCodec::report_part(&mut rep_only, &reports);
        assert_eq!(StreamWireCodec::own_part(&rep_only), Some(&[][..]));
        let (pn, below, frames) = StreamWireCodec::parse_packet(&rep_only).expect("parse report");
        assert_eq!(pn, 0);
        assert_eq!(below, 0);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].tally.as_ref(), Some(&tally));

        // 2. Combined report + numbered stripe member packet
        let mut pkt = Vec::new();
        StreamWireCodec::report_part(&mut pkt, &reports);
        let own_start = pkt.len();
        StreamWireCodec::append_uvarint(&mut pkt, 42);
        StreamWireCodec::append_uvarint(&mut pkt, 10);
        StreamWireCodec::append_windows(&mut pkt, 4 << 20, 16 << 20);
        StreamWireCodec::append_open(&mut pkt, 1, "example.com:443");
        StreamWireCodec::append_stream(&mut pkt, 1, 0, b"hello v2", true);
        StreamWireCodec::append_member(&mut pkt, 10, 10);

        let own = StreamWireCodec::own_part(&pkt).expect("own_part");
        assert_eq!(own, &pkt[own_start..]);

        let (pn2, below2, frames2) = StreamWireCodec::parse_packet(&pkt).expect("parse combined");
        assert_eq!(pn2, 42);
        assert_eq!(below2, 10);
        assert_eq!(frames2.len(), 5);
        assert_eq!(frames2[1].frame_type, StreamFrameType::Windows);
        assert_eq!(frames2[2].addr, "example.com:443");
        assert_eq!(frames2[3].data, b"hello v2");
        assert!(frames2[3].fin);
        assert_eq!(frames2[4].frame_type, StreamFrameType::Member);

        let (pn3, below3, frames3) = StreamWireCodec::parse_packet(own).expect("parse own");
        assert_eq!(pn3, 42);
        assert_eq!(below3, 10);
        assert_eq!(frames3.len(), 4);
    }

    #[test]
    fn rc3_rejects_frame_in_wrong_half() {
        // Report frame placed inside numbered body must be rejected.
        let mut bad_body = Vec::new();
        StreamWireCodec::append_uvarint(&mut bad_body, 1);
        StreamWireCodec::append_uvarint(&mut bad_body, 0);
        StreamWireCodec::append_gone(&mut bad_body);
        assert!(StreamWireCodec::parse_packet(&bad_body).is_none());

        // Non-report frame placed inside 0x00 report prefix must be rejected.
        let mut bad_rep = Vec::new();
        StreamWireCodec::report_part(&mut bad_rep, &[StreamFrameType::Ping as u8]);
        assert!(StreamWireCodec::parse_packet(&bad_rep).is_none());
    }

    #[test]
    fn v312_frames_last_repair_brief_again_ways_copy_and_400_stripes() {
        // 1. Report-half v312 frames: Tally (with >32 stripes up to 400) + Again + Ways + Copy
        let mut stripes = Vec::new();
        for i in 0..40usize {
            stripes.push(HeldStripe {
                first: 100 + (i as u64) * 4,
                whole: i % 2 == 0,
                packets: 3,
                repairs: 1,
            });
        }
        let tally = Tally {
            largest: 500,
            settled: 490,
            next: 100,
            stripes,
            more: false,
        };
        let mut rep = Vec::new();
        StreamWireCodec::append_tally(&mut rep, &tally);
        StreamWireCodec::append_again(&mut rep, 375);
        // fWays with 2 paths
        rep.push(StreamFrameType::Ways as u8);
        StreamWireCodec::append_uvarint(&mut rep, 2);
        rep.push(0);
        StreamWireCodec::append_uvarint(&mut rep, 5);
        rep.push(1);
        StreamWireCodec::append_uvarint(&mut rep, 12);
        StreamWireCodec::append_copy(&mut rep);

        // 2. Body-half fLast (FIN + brief)
        let mut pkt = Vec::new();
        StreamWireCodec::report_part(&mut pkt, &rep);
        StreamWireCodec::append_uvarint(&mut pkt, 505);
        StreamWireCodec::append_uvarint(&mut pkt, 5);
        let at = StreamWireCodec::append_last(&mut pkt, 7, 1024, true);
        pkt.extend_from_slice(b"compact-last-stream-payload");
        StreamWireCodec::end_last(&mut pkt, at, 3, true, 12);

        let (pn, below, frames) = StreamWireCodec::parse_packet(&pkt).expect("parse v312 last");
        assert_eq!(pn, 505);
        assert_eq!(below, 5);
        assert_eq!(frames.len(), 6);
        assert_eq!(frames[0].tally.as_ref().unwrap().stripes.len(), 40);
        assert_eq!(frames[1].frame_type, StreamFrameType::Again);
        assert_eq!(frames[1].id, 375);
        assert_eq!(frames[2].frame_type, StreamFrameType::Ways);
        assert_eq!(frames[3].frame_type, StreamFrameType::Copy);
        assert_eq!(frames[4].frame_type, StreamFrameType::Stream);
        assert!(frames[4].fin);
        assert_eq!(frames[4].id, 7);
        assert_eq!(frames[4].off, 1024);
        assert_eq!(frames[4].data, b"compact-last-stream-payload");
        assert_eq!(frames[5].frame_type, StreamFrameType::Member);
        assert!(frames[5].brief);
        assert_eq!(frames[5].id, 3);
        assert_eq!(frames[5].off, 12);

        // 3. Body-half fLastRepair (uncut + brief)
        let mut pkt2 = Vec::new();
        StreamWireCodec::append_uvarint(&mut pkt2, 520);
        StreamWireCodec::append_uvarint(&mut pkt2, 20);
        StreamWireCodec::append_last_repair(&mut pkt2, 15, 9, 6, true, true, 4, b"coded-sym");
        let (pn2, _, f2) = StreamWireCodec::parse_packet(&pkt2).expect("parse last_repair");
        assert_eq!(pn2, 520);
        assert_eq!(f2.len(), 1);
        assert_eq!(f2[0].frame_type, StreamFrameType::Repair);
        assert!(f2[0].brief);
        assert!(f2[0].uncut);
        assert_eq!(f2[0].off, 505); // 520 - 15
        assert_eq!(f2[0].max, 9);
        assert_eq!(f2[0].id, 6);
        assert_eq!(f2[0].seed, FECEncoder::repair_seed(0, 4));
        assert_eq!(f2[0].data, b"coded-sym");

        // 4. Body-half fWholeRepair, fBriefRepair, fBriefMember
        let mut pkt3 = Vec::new();
        StreamWireCodec::append_uvarint(&mut pkt3, 600);
        StreamWireCodec::append_uvarint(&mut pkt3, 10);
        StreamWireCodec::append_repair_ex(&mut pkt3, 590, 5, 4, false, true, 1, b"whole");
        StreamWireCodec::append_repair_ex(&mut pkt3, 592, 3, 2, true, true, 2, b"brief-u");
        StreamWireCodec::append_member_ex(&mut pkt3, 1, true, 8);
        let (_, _, f3) = StreamWireCodec::parse_packet(&pkt3).expect("parse ex repairs");
        assert_eq!(f3.len(), 3);
        assert!(f3[0].uncut && !f3[0].brief && f3[0].id == 4 && f3[0].data == b"whole");
        assert!(f3[1].uncut && f3[1].brief && f3[1].id == 2 && f3[1].data == b"brief-u");
        assert_eq!(f3[2].frame_type, StreamFrameType::Member);
        assert!(f3[2].brief && f3[2].id == 1 && f3[2].off == 8);

        // 5. Wrong-half check for v312 report frames (Again/Ways/Copy cannot be in body).
        let mut bad = Vec::new();
        StreamWireCodec::append_uvarint(&mut bad, 1);
        StreamWireCodec::append_uvarint(&mut bad, 0);
        StreamWireCodec::append_again(&mut bad, 100);
        assert!(StreamWireCodec::parse_packet(&bad).is_none());
    }
}
