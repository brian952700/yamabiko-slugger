use std::collections::VecDeque;
use std::time::Instant;

// MARK: - Stream Wire Framing & Data Structures (bit-exact with `tsubasa/internal/stream/wire.go`)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamFrameType {
    Stream = 0x01,
    Ack = 0x02,
    MaxData = 0x03,
    Reset = 0x04,
    Open = 0x05,
    Ping = 0x06,
    Repair = 0x07,
    Rebuilt = 0x08,
    AckFreq = 0x09,
    Datagram = 0x0A,
}

impl StreamFrameType {
    #[inline]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Stream),
            0x02 => Some(Self::Ack),
            0x03 => Some(Self::MaxData),
            0x04 => Some(Self::Reset),
            0x05 => Some(Self::Open),
            0x06 => Some(Self::Ping),
            0x07 => Some(Self::Repair),
            0x08 => Some(Self::Rebuilt),
            0x09 => Some(Self::AckFreq),
            0x0A => Some(Self::Datagram),
            _ => None,
        }
    }
}

pub const FLAG_FIN: u8 = 0x01;
pub const STREAM_FRAME_OVERHEAD: usize = 1 + 1 + 10 + 10 + 10; // 32 bytes worst-case
pub const REPAIR_HEADER: usize = 10 + 1 + 10 + 8 + 4 + 3; // 36 bytes worst-case

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamAckRange {
    pub lo: u64,
    pub hi: u64,
}

#[derive(Debug, Clone)]
pub struct StreamWireFrame {
    pub frame_type: StreamFrameType,
    pub id: u64,
    pub off: u64,
    pub fin: bool,
    pub data: Vec<u8>,
    pub max: u64,
    pub code: u8,
    pub addr: String,
    pub ranges: Vec<StreamAckRange>,
    pub ack_delay: u64,
    pub seed: u32,
}

impl StreamWireFrame {
    fn new(frame_type: StreamFrameType) -> Self {
        Self {
            frame_type,
            id: 0,
            off: 0,
            fin: false,
            data: Vec::new(),
            max: 0,
            code: 0,
            addr: String::new(),
            ranges: Vec::new(),
            ack_delay: 0,
            seed: 0,
        }
    }
}

pub struct StreamWireCodec;

impl StreamWireCodec {
    #[inline]
    pub fn append_uvarint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push(((v & 0x7F) as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    #[inline]
    pub fn append_be64(out: &mut Vec<u8>, v: u64) {
        out.extend_from_slice(&v.to_be_bytes());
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

    pub fn append_ack_freq(out: &mut Vec<u8>, seq: u64, every: u64, delay_us: u64) {
        out.push(StreamFrameType::AckFreq as u8);
        Self::append_uvarint(out, seq);
        Self::append_uvarint(out, every);
        Self::append_uvarint(out, delay_us);
    }

    pub fn append_repair(out: &mut Vec<u8>, first: u64, covered: u64, seed: u32, coded: &[u8]) {
        out.push(StreamFrameType::Repair as u8);
        Self::append_uvarint(out, first);
        Self::append_be64(out, covered);
        Self::append_be32(out, seed);
        Self::append_uvarint(out, coded.len() as u64);
        out.extend_from_slice(coded);
    }

    pub fn append_rebuilt(out: &mut Vec<u8>, first: u64, bitmap: u64) {
        out.push(StreamFrameType::Rebuilt as u8);
        Self::append_uvarint(out, first);
        Self::append_uvarint(out, bitmap);
    }

    /// Encodes `ranges` (highest-first, disjoint, non-adjacent) matching Go's `appendAck`.
    pub fn append_ack(out: &mut Vec<u8>, ranges: &[StreamAckRange], delay_us: u64) {
        let Some(&first) = ranges.first() else {
            return;
        };
        out.push(StreamFrameType::Ack as u8);
        Self::append_uvarint(out, first.hi);
        Self::append_uvarint(out, delay_us);
        Self::append_uvarint(out, (ranges.len() - 1) as u64);
        Self::append_uvarint(out, first.hi - first.lo);
        let mut prev_lo = first.lo;
        for &r in &ranges[1..] {
            Self::append_uvarint(out, prev_lo - r.hi - 2);
            Self::append_uvarint(out, r.hi - r.lo);
            prev_lo = r.lo;
        }
    }

    pub fn parse_packet(packet: &[u8]) -> Option<(u64, Vec<StreamWireFrame>)> {
        let mut idx = 0usize;
        let pn = read_uv(packet, &mut idx)?;
        let mut frames = Vec::with_capacity(4);

        while idx < packet.len() {
            let raw_type = read_byte(packet, &mut idx)?;
            let ft = StreamFrameType::from_u8(raw_type)?;
            let mut f = StreamWireFrame::new(ft);
            match ft {
                StreamFrameType::Stream => {
                    let flags = read_byte(packet, &mut idx)?;
                    let id = read_uv(packet, &mut idx)?;
                    let off = read_uv(packet, &mut idx)?;
                    let n = read_uv(packet, &mut idx)?;
                    if n > (packet.len() - idx) as u64 {
                        return None;
                    }
                    let payload = read_bytes(packet, &mut idx, n as usize)?;
                    f.fin = (flags & FLAG_FIN) != 0;
                    f.id = id;
                    f.off = off;
                    f.data = payload;
                }
                StreamFrameType::Ack => {
                    let largest = read_uv(packet, &mut idx)?;
                    let ack_delay = read_uv(packet, &mut idx)?;
                    let n = read_uv(packet, &mut idx)?;
                    let first = read_uv(packet, &mut idx)?;
                    if first > largest || n > 256 {
                        return None;
                    }
                    f.ack_delay = ack_delay;
                    let mut lo = largest - first;
                    f.ranges.reserve((n as usize) + 1);
                    f.ranges.push(StreamAckRange { lo, hi: largest });
                    for _ in 0..n {
                        let gap = read_uv(packet, &mut idx)?;
                        let ln = read_uv(packet, &mut idx)?;
                        let gap2 = gap.checked_add(2)?;
                        let hi = lo.checked_sub(gap2)?;
                        lo = hi.checked_sub(ln)?;
                        f.ranges.push(StreamAckRange { lo, hi });
                    }
                }
                StreamFrameType::MaxData => {
                    let id = read_uv(packet, &mut idx)?;
                    let max_v = read_uv(packet, &mut idx)?;
                    f.id = id;
                    f.max = max_v;
                }
                StreamFrameType::Reset => {
                    let id = read_uv(packet, &mut idx)?;
                    let code = read_byte(packet, &mut idx)?;
                    f.id = id;
                    f.code = code;
                }
                StreamFrameType::Open => {
                    let id = read_uv(packet, &mut idx)?;
                    let n = read_byte(packet, &mut idx)? as usize;
                    let raw_addr = read_bytes(packet, &mut idx, n)?;
                    f.id = id;
                    f.addr = String::from_utf8_lossy(&raw_addr).into_owned();
                }
                StreamFrameType::Ping => {}
                StreamFrameType::Rebuilt => {
                    let first = read_uv(packet, &mut idx)?;
                    let bitmap = read_uv(packet, &mut idx)?;
                    f.off = first;
                    f.max = bitmap;
                }
                StreamFrameType::AckFreq => {
                    let seq = read_uv(packet, &mut idx)?;
                    let every = read_uv(packet, &mut idx)?;
                    let delay_us = read_uv(packet, &mut idx)?;
                    f.id = seq;
                    f.max = every;
                    f.off = delay_us;
                }
                StreamFrameType::Datagram => {
                    let id = read_uv(packet, &mut idx)?;
                    let n = read_uv(packet, &mut idx)?;
                    if n > (packet.len() - idx) as u64 {
                        return None;
                    }
                    let payload = read_bytes(packet, &mut idx, n as usize)?;
                    f.id = id;
                    f.data = payload;
                }
                StreamFrameType::Repair => {
                    let first = read_uv(packet, &mut idx)?;
                    if idx + 12 > packet.len() {
                        return None;
                    }
                    let covered = u64::from_be_bytes([
                        packet[idx],
                        packet[idx + 1],
                        packet[idx + 2],
                        packet[idx + 3],
                        packet[idx + 4],
                        packet[idx + 5],
                        packet[idx + 6],
                        packet[idx + 7],
                    ]);
                    idx += 8;
                    let seed = u32::from_be_bytes([
                        packet[idx],
                        packet[idx + 1],
                        packet[idx + 2],
                        packet[idx + 3],
                    ]);
                    idx += 4;
                    let raw_len = read_uv(packet, &mut idx)?;
                    let n = raw_len.min(1 << 16) as usize;
                    let coded = read_bytes(packet, &mut idx, n)?;
                    f.off = first;
                    f.max = covered;
                    f.seed = seed;
                    f.data = coded;
                }
            }
            frames.push(f);
        }
        Some((pn, frames))
    }

    #[inline]
    pub fn in_ranges(ranges: &[StreamAckRange], pn: u64) -> bool {
        for r in ranges {
            if pn >= r.lo && pn <= r.hi {
                return true;
            }
        }
        false
    }
}

#[inline]
fn read_uv(buf: &[u8], idx: &mut usize) -> Option<u64> {
    let mut x: u64 = 0;
    let mut s: u32 = 0;
    let mut i: usize = 0;
    while *idx < buf.len() {
        let b = buf[*idx];
        *idx += 1;
        if i == 9 && b > 1 {
            return None;
        }
        if b < 0x80 {
            return Some(x | ((b as u64) << s));
        }
        x |= ((b & 0x7F) as u64) << s;
        s += 7;
        i += 1;
        if i > 9 {
            return None;
        }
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
fn read_bytes(buf: &[u8], idx: &mut usize, n: usize) -> Option<Vec<u8>> {
    if *idx + n > buf.len() {
        return None;
    }
    let out = buf[*idx..*idx + n].to_vec();
    *idx += n;
    Some(out)
}

// MARK: - Sorted Disjoint Half-Open Interval Set `[start, end)`

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Default, Clone)]
pub struct StreamRangeSet {
    ranges: Vec<StreamRange>,
}

impl StreamRangeSet {
    pub fn new() -> Self {
        Self { ranges: Vec::new() }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    #[inline]
    pub fn first(&self) -> Option<StreamRange> {
        self.ranges.first().copied()
    }

    pub fn total_size(&self) -> u64 {
        let mut total = 0u64;
        for r in &self.ranges {
            total = total.wrapping_add(r.end - r.start);
        }
        total
    }

    pub fn add(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let mut lo = 0usize;
        let mut hi = self.ranges.len();
        while lo < hi {
            let mid = (lo + hi) >> 1;
            if self.ranges[mid].end < start {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut ns = start;
        let mut ne = end;
        let mut i = lo;
        while i < self.ranges.len() && self.ranges[i].start <= ne {
            if self.ranges[i].start < ns {
                ns = self.ranges[i].start;
            }
            if self.ranges[i].end > ne {
                ne = self.ranges[i].end;
            }
            i += 1;
        }
        let merged = StreamRange { start: ns, end: ne };
        if lo == i {
            self.ranges.insert(lo, merged);
        } else {
            self.ranges[lo] = merged;
            if i > lo + 1 {
                self.ranges.drain((lo + 1)..i);
            }
        }
    }

    pub fn remove(&mut self, start: u64, end: u64) {
        if start >= end || self.ranges.is_empty() {
            return;
        }
        let mut lo = 0usize;
        let mut hi = self.ranges.len();
        while lo < hi {
            let mid = (lo + hi) >> 1;
            if self.ranges[mid].end <= start {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut idx = lo;
        while idx < self.ranges.len() && self.ranges[idx].start < end {
            let r = self.ranges[idx];
            if r.start < start && r.end > end {
                self.ranges[idx] = StreamRange {
                    start: r.start,
                    end: start,
                };
                self.ranges.insert(
                    idx + 1,
                    StreamRange {
                        start: end,
                        end: r.end,
                    },
                );
                return;
            } else if r.start < start {
                self.ranges[idx] = StreamRange {
                    start: r.start,
                    end: start,
                };
                idx += 1;
            } else if r.end > end {
                self.ranges[idx] = StreamRange {
                    start: end,
                    end: r.end,
                };
                return;
            } else {
                self.ranges.remove(idx);
            }
        }
    }

    pub fn contains(&self, x: u64) -> bool {
        let mut lo = 0usize;
        let mut hi = self.ranges.len();
        while lo < hi {
            let mid = (lo + hi) >> 1;
            if self.ranges[mid].end <= x {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo < self.ranges.len() && self.ranges[lo].start <= x && x < self.ranges[lo].end
    }

    pub fn covers(&self, start: u64, end: u64) -> bool {
        if start >= end {
            return true;
        }
        let mut lo = 0usize;
        let mut hi = self.ranges.len();
        while lo < hi {
            let mid = (lo + hi) >> 1;
            if self.ranges[mid].end <= start {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo < self.ranges.len() && self.ranges[lo].start <= start && self.ranges[lo].end >= end
    }

    pub fn prefix_end(&self, from: u64) -> u64 {
        let mut lo = 0usize;
        let mut hi = self.ranges.len();
        while lo < hi {
            let mid = (lo + hi) >> 1;
            if self.ranges[mid].end <= from {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo < self.ranges.len() && self.ranges[lo].start <= from {
            self.ranges[lo].end
        } else {
            from
        }
    }

    pub fn trim_below(&mut self, cutoff: u64) {
        if cutoff > 0 {
            self.remove(0, cutoff);
        }
    }

    pub fn keep_newest(&mut self, max_count: usize) {
        if self.ranges.len() > max_count {
            let excess = self.ranges.len() - max_count;
            self.ranges.drain(0..excess);
        }
    }

    pub fn overlapping(&self, start: u64, end: u64) -> Vec<StreamRange> {
        if start >= end || self.ranges.is_empty() {
            return Vec::new();
        }
        let mut lo = 0usize;
        let mut hi = self.ranges.len();
        while lo < hi {
            let mid = (lo + hi) >> 1;
            if self.ranges[mid].end <= start {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut out = Vec::new();
        let mut i = lo;
        while i < self.ranges.len() && self.ranges[i].start < end {
            out.push(self.ranges[i]);
            i += 1;
        }
        out
    }

    pub fn ack_ranges(&self, max_count: usize) -> Vec<StreamAckRange> {
        if self.ranges.is_empty() || max_count == 0 {
            return Vec::new();
        }
        let n = max_count.min(self.ranges.len());
        let mut out = Vec::with_capacity(n);
        for r in self.ranges.iter().rev().take(n) {
            out.push(StreamAckRange {
                lo: r.start,
                hi: r.end - 1,
            });
        }
        out
    }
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
        // Fast path: single front chunk covers the request cleanly.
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

// MARK: - Adaptive Reordering Tolerance (mirrors `internal/stream/reorder.go`)

#[derive(Clone, Copy, Default)]
struct ReorderSlot {
    pn_plus_one: u64, // 0 = empty slot
    phase: u8,
    size: usize,
    copied: bool,
}

pub struct StreamReorderTracker {
    widen: usize,
    recent: [ReorderSlot; 64],
    next_idx: usize,
    quiet_from: Instant,
}

impl StreamReorderTracker {
    const MAX_WIDEN: usize = 4;
    const QUIET_RTTS: f64 = 64.0;

    pub fn new(now: Instant) -> Self {
        Self {
            widen: 0,
            recent: [ReorderSlot::default(); 64],
            next_idx: 0,
            quiet_from: now,
        }
    }

    #[inline]
    pub fn count_rule(&self) -> bool {
        self.widen == 0
    }

    #[inline]
    pub fn extra_seconds(&self, min_rtt: f64) -> f64 {
        (min_rtt / 4.0) * (self.widen as f64)
    }

    pub fn declared(&mut self, pn: u64, repairable: bool) {
        self.declared_meta(pn, repairable, 3, 0, false);
    }

    pub fn declared_meta(
        &mut self,
        pn: u64,
        repairable: bool,
        phase: u8,
        size: usize,
        copied: bool,
    ) {
        if repairable {
            return;
        }
        self.recent[self.next_idx] = ReorderSlot {
            pn_plus_one: pn.wrapping_add(1),
            phase,
            size,
            copied,
        };
        self.next_idx = (self.next_idx + 1) % self.recent.len();
    }

    pub fn covered(&mut self, pn: u64) {
        let target = pn.wrapping_add(1);
        for slot in self.recent.iter_mut() {
            if slot.pn_plus_one == target {
                *slot = ReorderSlot::default();
            }
        }
    }

    pub fn acked(&mut self, ranges: &[StreamAckRange], now: Instant) -> usize {
        self.acked_with(ranges, now, |_, _, _| {})
    }

    pub fn acked_with<F>(&mut self, ranges: &[StreamAckRange], now: Instant, mut on_spurious: F) -> usize
    where
        F: FnMut(u8, usize, bool),
    {
        let mut n = 0usize;
        for slot in self.recent.iter_mut() {
            let v = slot.pn_plus_one;
            if v == 0 || !StreamWireCodec::in_ranges(ranges, v - 1) {
                continue;
            }
            let phase = slot.phase;
            let size = slot.size;
            let copied = slot.copied;
            *slot = ReorderSlot::default();
            n += 1;
            self.widen = (self.widen + 1).min(Self::MAX_WIDEN);
            self.quiet_from = now;
            if size > 0 {
                on_spurious(phase, size, copied);
            }
        }
        n
    }

    pub fn decay(&mut self, now: Instant, srtt: f64) {
        if self.widen == 0 || srtt <= 0.0 {
            return;
        }
        if now.saturating_duration_since(self.quiet_from).as_secs_f64() >= Self::QUIET_RTTS * srtt {
            self.quiet_from = now;
            self.widen -= 1;
        }
    }
}
