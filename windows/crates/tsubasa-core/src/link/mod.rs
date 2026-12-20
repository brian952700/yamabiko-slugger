use crate::crypto::{TsubasaPacketHeader, TsubasaSession, MAX_PATHS, OVERHEAD as CRYPTO_OVERHEAD};
use crate::fec::{FECDecoder, FECEncoder, FECMath, RepairMeta, MAX_GEN_K, SYM_OVERHEAD};
use crate::wire::{
    AckPayload, DropWindow, FrameCodec, FrameError, FrameType, NackEntry, ParsedFrame, ProbeSpec,
    Reassembler, SizingParams, SizingPolicy,
};
use parking_lot::Mutex;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// `rc.3` ±30% uniform interval jitter (`relay/jitter.go: jitterSpread = 0.3`).
pub fn jittered_duration(d: Duration) -> Duration {
    if d.is_zero() {
        return d;
    }
    let spread = 0.3f64;
    let f = 1.0 - spread + 2.0 * spread * rand::thread_rng().gen::<f64>();
    Duration::from_secs_f64(d.as_secs_f64() * f)
}

// MARK: - ReorderBuffer

struct PendingPkt {
    payload: Vec<u8>,
    at: Instant,
}

pub struct ReorderBuffer {
    start: u32,
    next: u32,
    max_depth: usize,
    hold: Duration,
    buf: HashMap<u32, PendingPkt>,
    oldest: Option<Instant>,
    late_window: Duration,
    skipped: HashMap<u32, Instant>,
    skip_order: VecDeque<u32>,
}

impl ReorderBuffer {
    pub fn new(start: u32, max_depth: usize, hold: Duration) -> Self {
        Self {
            start,
            next: start,
            max_depth: max_depth.max(8),
            hold: hold.max(Duration::from_millis(1)),
            buf: HashMap::new(),
            oldest: None,
            late_window: Duration::ZERO,
            skipped: HashMap::new(),
            skip_order: VecDeque::new(),
        }
    }

    #[inline]
    fn seq_less(a: u32, b: u32) -> bool {
        (a.wrapping_sub(b) as i32) < 0
    }

    pub fn accept_late(&mut self, window: Duration) {
        self.late_window = window;
        if window.is_zero() {
            self.skipped.clear();
            self.skip_order.clear();
        }
    }

    pub fn reset(&mut self) {
        self.next = self.start;
        self.oldest = None;
        self.buf.clear();
        self.skipped.clear();
        self.skip_order.clear();
    }

    pub fn push(&mut self, seq: u32, payload: Vec<u8>, now: Instant) -> Vec<Vec<u8>> {
        if seq == self.next {
            let mut out = vec![payload];
            self.next = self.next.wrapping_add(1);
            out.extend(self.drain());
            return out;
        }
        if Self::seq_less(seq, self.next) {
            if let Some(at) = self.skipped.remove(&seq) {
                if now.saturating_duration_since(at) <= self.late_window {
                    return vec![payload];
                }
            }
            return Vec::new();
        }
        self.buf.entry(seq).or_insert_with(|| {
            if self.oldest.is_none() {
                self.oldest = Some(now);
            }
            PendingPkt { payload, at: now }
        });
        if self.buf.len() >= self.max_depth {
            return self.skip_to_first(now);
        }
        Vec::new()
    }

    pub fn flush(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let Some(oldest) = self.oldest else {
            return Vec::new();
        };
        if self.buf.is_empty() || now.saturating_duration_since(oldest) < self.hold {
            return Vec::new();
        }
        self.skip_to_first(now)
    }

    fn skip_to_first(&mut self, now: Instant) -> Vec<Vec<u8>> {
        if self.buf.is_empty() {
            return Vec::new();
        }
        let mut first = 0u32;
        let mut has = false;
        for &s in self.buf.keys() {
            if !has || Self::seq_less(s, first) {
                first = s;
                has = true;
            }
        }
        self.note_skipped(self.next, first, now);
        self.next = first;
        self.drain()
    }

    fn note_skipped(&mut self, raw_from: u32, to: u32, now: Instant) {
        if self.late_window.is_zero() {
            return;
        }
        let limit = (4 * self.max_depth) as u32;
        let mut from = raw_from;
        if to.wrapping_sub(from) > limit {
            from = to.wrapping_sub(limit);
        }
        let mut s = from;
        while s != to {
            self.skipped.insert(s, now);
            self.skip_order.push_back(s);
            s = s.wrapping_add(1);
        }
        while let Some(&key) = self.skip_order.front() {
            let keep = self.skipped.get(&key).is_some_and(|&at| {
                self.skip_order.len() <= limit as usize
                    && now.saturating_duration_since(at) <= self.late_window
            });
            if keep {
                break;
            }
            self.skip_order.pop_front();
            self.skipped.remove(&key);
        }
    }

    fn drain(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(p) = self.buf.remove(&self.next) {
            out.push(p.payload);
            self.next = self.next.wrapping_add(1);
        }
        self.oldest = self.buf.values().map(|p| p.at).min();
        out
    }
}

// MARK: - PathEstimator

#[derive(Clone, Copy)]
struct AckReport {
    ctr: u64,
    number: u64,
    packets: u64,
    bytes: u64,
    recv_at_micros: u64,
    hold_micros: u32,
}

#[derive(Clone, Copy, Default)]
struct SendInfo {
    ctr: u64,
    at: Duration, // since epoch
    #[allow(dead_code)]
    bytes: i32,
    set: bool,
}

struct WindowedMin {
    window: Duration,
    cur: f64,
    prev: f64,
    cur_at: Option<Instant>,
    have_cur: bool,
    have_prev: bool,
}

impl WindowedMin {
    fn new(window: Duration) -> Self {
        Self {
            window,
            cur: 0.0,
            prev: 0.0,
            cur_at: None,
            have_cur: false,
            have_prev: false,
        }
    }

    fn add(&mut self, v: f64, now: Instant) -> f64 {
        if !self.have_cur {
            self.cur = v;
            self.cur_at = Some(now);
            self.have_cur = true;
        } else if self
            .cur_at
            .is_some_and(|t| now.saturating_duration_since(t) > self.window)
        {
            self.prev = self.cur;
            self.have_prev = true;
            self.cur = v;
            self.cur_at = Some(now);
        } else if v < self.cur {
            self.cur = v;
        }
        if self.have_prev && self.prev < self.cur {
            self.prev
        } else {
            self.cur
        }
    }
}

struct EstimatorState {
    sent: Vec<SendInfo>,
    min_rtt_s: f64,
    min_rtt_at: Option<Instant>,
    last_rtt_s: f64,
    btl_bw_bps: f64,
    btl_bw_at: Option<Instant>,
    epoch: Option<Instant>,
    owd: WindowedMin,
    last_ack: Option<AckReport>,
    loss_sent: f64,
    loss_recv: f64,
    loss_at: Option<Instant>,
}

pub struct PathEstimator {
    state: Mutex<EstimatorState>,
}

impl PathEstimator {
    const LOSS_TAU_S: f64 = 15.0;
    const MIN_LOSS_PACKETS: f64 = 50.0;
    pub const SEND_RING: usize = 1 << 14; // 16384
    const RTT_WINDOW: Duration = Duration::from_secs(10);
    const BW_WINDOW: Duration = Duration::from_secs(10);

    pub fn new() -> Self {
        Self {
            state: Mutex::new(EstimatorState {
                sent: Vec::new(),
                min_rtt_s: 0.0,
                min_rtt_at: None,
                last_rtt_s: 0.0,
                btl_bw_bps: 0.0,
                btl_bw_at: None,
                epoch: None,
                owd: WindowedMin::new(Duration::from_secs(10)),
                last_ack: None,
                loss_sent: 0.0,
                loss_recv: 0.0,
                loss_at: None,
            }),
        }
    }

    pub fn on_send(&self, ctr: u64, bytes: usize, now: Instant) {
        let idx = (ctr as usize) & (Self::SEND_RING - 1);
        let mut st = self.state.lock();
        let epoch = *st.epoch.get_or_insert(now);
        if st.sent.is_empty() {
            st.sent.resize(Self::SEND_RING, SendInfo::default());
        }
        st.sent[idx] = SendInfo {
            ctr,
            at: now.saturating_duration_since(epoch),
            bytes: bytes as i32,
            set: true,
        };
    }

    fn on_ack(&self, a: AckReport, now: Instant) -> Option<f64> {
        let idx = (a.ctr as usize) & (Self::SEND_RING - 1);
        let mut st = self.state.lock();
        let mut rtt_sample = None;
        if !st.sent.is_empty() && st.sent[idx].set && st.sent[idx].ctr == a.ctr {
            let si = st.sent[idx];
            st.sent[idx].set = false;
            if let Some(epoch) = st.epoch {
                if let Some(now_off) = now.checked_duration_since(epoch) {
                    if let Some(elapsed_dur) = now_off.checked_sub(si.at) {
                        let elapsed = elapsed_dur.as_secs_f64();
                        let hold = (a.hold_micros as f64) / 1_000_000.0;
                        let rtt = (elapsed - hold).max(0.000_001);
                        rtt_sample = Some(rtt);
                        st.last_rtt_s = rtt;
                        if st.min_rtt_s == 0.0
                            || rtt < st.min_rtt_s
                            || st
                                .min_rtt_at
                                .is_some_and(|t| now.saturating_duration_since(t) > Self::RTT_WINDOW)
                        {
                            st.min_rtt_s = rtt;
                            st.min_rtt_at = Some(now);
                        }
                        let recv_at_s = (a.recv_at_micros as f64) / 1_000_000.0;
                        let send_off_s = si.at.as_secs_f64();
                        let owd = recv_at_s - send_off_s;
                        let _ = st.owd.add(owd, now);
                    }
                }
            }
        }

        if let Some(last) = st.last_ack {
            if a.bytes < last.bytes || a.packets < last.packets || a.number < last.number {
                return rtt_sample;
            }
            let dt = (a.recv_at_micros.wrapping_sub(last.recv_at_micros) as f64) / 1_000_000.0;
            let db = (a.bytes - last.bytes) as f64;
            if dt > 0.0 && db > 0.0 {
                let rate = db / dt;
                if rate > st.btl_bw_bps
                    || st
                        .btl_bw_at
                        .is_some_and(|t| now.saturating_duration_since(t) > Self::BW_WINDOW)
                {
                    st.btl_bw_bps = rate;
                    st.btl_bw_at = Some(now);
                }
            }
            if a.number > last.number {
                let sent_delta = (a.number - last.number) as f64;
                Self::decay_loss(&mut st, now);
                st.loss_sent += sent_delta;
                st.loss_recv += (a.packets - last.packets) as f64;
            }
        } else {
            Self::decay_loss(&mut st, now);
        }
        st.last_ack = Some(a);
        rtt_sample
    }

    fn decay_loss(st: &mut EstimatorState, now: Instant) {
        if let Some(prev) = st.loss_at {
            let dt = now.saturating_duration_since(prev).as_secs_f64();
            let decay = (-dt / Self::LOSS_TAU_S).exp();
            st.loss_sent *= decay;
            st.loss_recv *= decay;
        }
        st.loss_at = Some(now);
    }

    pub fn skip_outage(&self) {
        self.state.lock().last_ack = None;
    }

    pub fn loss(&self) -> (f64, bool) {
        let st = self.state.lock();
        if st.loss_sent < Self::MIN_LOSS_PACKETS {
            return (0.0, false);
        }
        let l = (1.0 - st.loss_recv / st.loss_sent).clamp(0.0, 1.0);
        (l, true)
    }

    pub fn loss_samples(&self) -> f64 {
        self.state.lock().loss_sent
    }

    pub fn min_rtt_s(&self) -> f64 {
        self.state.lock().min_rtt_s
    }

    pub fn last_rtt_s(&self) -> f64 {
        self.state.lock().last_rtt_s
    }

    pub fn btl_bw_bps(&self) -> f64 {
        self.state.lock().btl_bw_bps
    }
}

// MARK: - PathSet

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PathStat {
    pub id: u8,
    pub active: bool,
    pub dead: bool,
    pub loss: Option<f64>,
    #[serde(rename = "rttMs")]
    pub rtt_ms: i32,
    pub sent: u64,
    pub received: u64,
}

/// Reports whether a loss of `la` measured on `na` packets is statistically lower than
/// `lb` on `nb` packets beyond half the absolute margin and two standard errors (`link/paths.go:314`).
pub fn less_loss(la: f64, na: f64, lb: f64, nb: f64) -> bool {
    lb - la
        > PathSet::LOSS_MARGIN_ABS / 2.0
            + 2.0 * (la * (1.0 - la) / na + lb * (1.0 - lb) / nb).sqrt()
}

#[derive(Clone, Default)]
struct PathSend {
    open: bool,
    judged: bool,
    probe_not_before: Option<Instant>,
    last_probe: Option<Instant>,
    acked_sent: u64,
    sent: u64,
    last_send: Option<Instant>,
    unacked_since: Option<Instant>,
}

struct PathSetState {
    send: Vec<PathSend>,
    active: Vec<u8>,
    steady: u8,
    turn: u32,
    multi: bool,
    carry: usize,
    heard: [bool; MAX_PATHS],
    last_eval: Option<Instant>,
    last_data: Option<Instant>,
}

struct PathSet {
    state: Mutex<PathSetState>,
}

impl PathSet {
    const LOSS_MARGIN_ABS: f64 = 0.02;
    const LOSS_MARGIN_REL: f64 = 0.25;
    const RTT_JOIN_S: f64 = 0.015;
    const RTT_STAY_S: f64 = 0.025;
    const DEAD_PACKETS: u64 = 30;
    const DEAD_AFTER_S: f64 = 2.0;
    const PROBE_BUSY_S: f64 = 0.100;
    const PROBE_IDLE_S: f64 = 30.0;
    const PROBE_DEAD_S: f64 = 1.0;
    const PROBE_NEW_S: f64 = 0.050;
    const PROBE_SLACK_S: f64 = 0.003;
    const PROBE_STAGGER_MS: u64 = 50;
    const JOIN_SAMPLES: f64 = 60.0;
    const JUDGE_SAMPLES: f64 = 800.0;
    const JOIN_DOUBT: f64 = 1.5;
    const BUSY_FOR_S: f64 = 2.0;
    const EVAL_EVERY_S: f64 = 0.250;

    fn new() -> Self {
        let mut send = vec![PathSend::default(); MAX_PATHS];
        send[0].open = true;
        Self {
            state: Mutex::new(PathSetState {
                send,
                active: vec![0],
                steady: 0,
                turn: 0,
                multi: false,
                carry: 0,
                heard: [false; MAX_PATHS],
                last_eval: None,
                last_data: None,
            }),
        }
    }

    fn several_locked(st: &mut PathSetState) {
        if st.multi {
            return;
        }
        for s in &mut st.send {
            s.acked_sent = s.sent;
            s.unacked_since = None;
        }
        st.multi = true;
    }

    fn open_paths(&self, count: usize, now: Instant) {
        let n = count.min(MAX_PATHS);
        let mut st = self.state.lock();
        if n > 1 {
            for i in 1..n {
                st.send[i].open = true;
                st.send[i].probe_not_before =
                    Some(now + Duration::from_millis((i as u64) * Self::PROBE_STAGGER_MS));
            }
            Self::several_locked(&mut st);
        }
    }

    fn set_carry(&self, n: usize) {
        self.state.lock().carry = n;
    }

    fn all_paths_dead(&self, now: Instant) -> bool {
        let st = self.state.lock();
        let mut any_open = false;
        for s in &st.send {
            if s.open {
                any_open = true;
                if !Self::dead_locked(s, now) {
                    return false;
                }
            }
        }
        any_open
    }

    fn is_multipath(&self) -> bool {
        self.state.lock().multi
    }

    fn pick(&self) -> u8 {
        let mut st = self.state.lock();
        if st.active.len() == 1 {
            return st.active[0];
        }
        st.turn = st.turn.wrapping_add(1);
        st.active[(st.turn as usize) % st.active.len()]
    }

    /// Single lowest-loss / lowest-RTT active path dedicated to `StreamConn` (`link/paths.go:231`).
    fn pick_steady(&self) -> u8 {
        self.state.lock().steady
    }

    fn active_ids(&self) -> Vec<u8> {
        self.state.lock().active.clone()
    }

    fn note_data_activity(&self, now: Instant) {
        let mut st = self.state.lock();
        st.last_data = Some(now);
    }

    fn note_send(&self, path: u8, now: Instant) {
        let mut st = self.state.lock();
        let s = &mut st.send[path as usize];
        let after_pause = s
            .last_send
            .is_some_and(|prev| now.saturating_duration_since(prev).as_secs_f64() > Self::BUSY_FOR_S);
        s.sent = s.sent.wrapping_add(1);
        s.last_send = Some(now);
        if s.unacked_since.is_none() || after_pause {
            s.unacked_since = Some(now);
        }
    }

    fn path_heard(&self, path: u8) -> bool {
        if path == 0 || (path as usize) >= MAX_PATHS {
            return false;
        }
        let mut st = self.state.lock();
        if st.heard[path as usize] {
            return false;
        }
        st.heard[path as usize] = true;
        st.send[path as usize].open = true;
        Self::several_locked(&mut st);
        true
    }

    fn was_dead(&self, path: u8, now: Instant) -> bool {
        let st = self.state.lock();
        Self::dead_locked(&st.send[path as usize], now)
    }

    fn path_acked(&self, path: u8, estimators: &[PathEstimator], now: Instant) {
        let mut st = self.state.lock();
        let idx = path as usize;
        st.send[idx].acked_sent = st.send[idx].sent;
        st.send[idx].unacked_since = None;
        Self::evaluate_locked(&mut st, estimators, now);
    }

    fn due_probes(&self, estimators: &[PathEstimator], now: Instant) -> Vec<u8> {
        let mut st = self.state.lock();
        if !st.multi {
            return Vec::new();
        }
        Self::evaluate_locked(&mut st, estimators, now);
        let busy = st
            .last_data
            .is_some_and(|t| now.saturating_duration_since(t).as_secs_f64() < Self::BUSY_FOR_S);

        let mut due = Vec::new();
        for i in 0..st.send.len() {
            if !st.send[i].open {
                continue;
            }
            if st.send[i].probe_not_before.is_some_and(|t| now < t) {
                continue;
            }
            let id = i as u8;
            let on = st.active.contains(&id);
            let every = if Self::dead_locked(&st.send[i], now) {
                Self::PROBE_DEAD_S
            } else if busy
                && !on
                && (estimators[i].loss_samples() < Self::JOIN_SAMPLES
                    || (st.carry > 0 && !st.send[i].judged))
            {
                Self::PROBE_NEW_S
            } else if busy {
                Self::PROBE_BUSY_S
            } else {
                Self::PROBE_IDLE_S
            };

            let mut last = st.send[i].last_probe;
            if on {
                if let Some(ls) = st.send[i].last_send {
                    if last.is_none_or(|lp| ls > lp) {
                        last = Some(ls);
                    }
                }
            }
            if last.is_none_or(|t| {
                now.saturating_duration_since(t).as_secs_f64() >= every - Self::PROBE_SLACK_S
            }) {
                st.send[i].last_probe = Some(now);
                due.push(id);
            }
        }
        due
    }

    fn snapshot(&self, estimators: &[PathEstimator], recv_counts: &[u64], now: Instant) -> Vec<PathStat> {
        let st = self.state.lock();
        let mut out = Vec::new();
        for (i, s) in st.send.iter().enumerate() {
            if !s.open {
                continue;
            }
            let id = i as u8;
            let (loss, known) = estimators[i].loss();
            let rtt_ms = (estimators[i].min_rtt_s() * 1000.0).round() as i32;
            out.push(PathStat {
                id,
                active: st.active.contains(&id),
                dead: Self::dead_locked(s, now),
                loss: if known { Some(loss) } else { None },
                rtt_ms,
                sent: s.sent,
                received: recv_counts[i],
            });
        }
        out
    }

    fn dead_locked(s: &PathSend, now: Instant) -> bool {
        let Some(since) = s.unacked_since else {
            return false;
        };
        s.sent.wrapping_sub(s.acked_sent) >= Self::DEAD_PACKETS
            && now.saturating_duration_since(since).as_secs_f64() > Self::DEAD_AFTER_S
    }

    fn clearly_better(a: &Cand, b: &Cand) -> bool {
        if a.n < Self::JOIN_SAMPLES || b.n < Self::JOIN_SAMPLES {
            return false;
        }
        if less_loss(a.loss, a.n, b.loss, b.n) {
            return true;
        }
        a.loss <= b.loss + Self::LOSS_MARGIN_ABS / 2.0 && a.rtt + Self::RTT_JOIN_S < b.rtt
    }

    /// Upstream `choose` (`link/paths.go:341-407`).
    fn choose(cands: &[Cand], current: &[u8], carry: usize) -> Vec<u8> {
        let mut measured: Vec<Cand> = cands
            .iter()
            .copied()
            .filter(|c| c.known && !c.dead)
            .collect();
        if measured.is_empty() {
            let keep: Vec<u8> = cands
                .iter()
                .filter(|c| !c.dead && current.contains(&c.id))
                .map(|c| c.id)
                .collect();
            if !keep.is_empty() {
                return keep;
            }
            if let Some(first) = cands.iter().find(|c| !c.dead) {
                return vec![first.id];
            }
            return current.to_vec();
        }
        measured.sort_by(|a, b| {
            a.loss
                .total_cmp(&b.loss)
                .then_with(|| a.rtt.total_cmp(&b.rtt))
                .then_with(|| a.id.cmp(&b.id))
        });
        let best = measured[0];
        let margin = Self::LOSS_MARGIN_ABS.max(Self::LOSS_MARGIN_REL * best.loss);
        if carry > 0 {
            let mut held = Vec::new();
            for c in cands {
                if !c.known && !c.dead && current.contains(&c.id) && held.len() < carry {
                    held.push(c.id);
                }
            }
            return Self::choose_few(&measured, &held, current, margin, carry);
        }
        let mut out = vec![best.id];
        for c in &measured[1..] {
            let is_cur = current.contains(&c.id);
            let loss_limit = if is_cur { 2.0 * margin } else { margin };
            let rtt_limit = if is_cur {
                Self::RTT_STAY_S
            } else {
                Self::RTT_JOIN_S
            };
            if c.at_best() <= best.loss + loss_limit && c.rtt <= best.rtt + rtt_limit {
                out.push(c.id);
            }
        }
        out.sort();
        out
    }

    /// Upstream `chooseFew` (`link/paths.go:416-457`).
    fn choose_few(
        measured: &[Cand],
        held: &[u8],
        current: &[u8],
        margin: f64,
        carry: usize,
    ) -> Vec<u8> {
        let slots = carry.saturating_sub(held.len());
        let mut kept: Vec<Cand> = Vec::new();
        let mut rest: Vec<Cand> = Vec::new();
        for &c in measured {
            if current.contains(&c.id) {
                kept.push(c);
            } else {
                rest.push(c);
            }
        }
        if kept.len() > slots {
            kept.truncate(slots);
        }
        for c in rest {
            if kept.len() < slots {
                if kept.is_empty()
                    || (c.at_best() <= kept[0].loss + margin
                        && c.rtt <= kept[0].rtt + Self::RTT_JOIN_S)
                {
                    kept.push(c);
                }
                continue;
            }
            if !c.judged || kept.is_empty() {
                continue;
            }
            let mut out_idx: Option<usize> = None;
            for (i, k) in kept.iter().enumerate() {
                if Self::clearly_better(&c, k)
                    && out_idx.is_none_or(|oi| {
                        k.loss > kept[oi].loss
                            || (k.loss == kept[oi].loss && k.rtt > kept[oi].rtt)
                    })
                {
                    out_idx = Some(i);
                }
            }
            if let Some(oi) = out_idx {
                kept[oi] = c;
            }
        }
        let mut out = held.to_vec();
        for c in kept {
            out.push(c.id);
        }
        out.sort();
        out
    }

    fn evaluate_locked(st: &mut PathSetState, estimators: &[PathEstimator], now: Instant) {
        if !st.multi {
            return;
        }
        if !st
            .last_data
            .is_some_and(|t| now.saturating_duration_since(t).as_secs_f64() < Self::BUSY_FOR_S)
        {
            return;
        }
        if st
            .last_eval
            .is_some_and(|t| now.saturating_duration_since(t).as_secs_f64() < Self::EVAL_EVERY_S)
        {
            return;
        }
        st.last_eval = Some(now);

        let mut cands = Vec::new();
        for (i, s) in st.send.iter_mut().enumerate() {
            if !s.open {
                continue;
            }
            let (loss, loss_known) = estimators[i].loss();
            let samples = estimators[i].loss_samples();
            if samples >= Self::JUDGE_SAMPLES {
                s.judged = true;
            }
            cands.push(Cand {
                id: i as u8,
                loss,
                n: samples,
                known: loss_known && samples >= Self::JOIN_SAMPLES,
                rtt: estimators[i].min_rtt_s(),
                dead: Self::dead_locked(s, now),
                judged: s.judged,
            });
        }

        let next = Self::choose(&cands, &st.active, st.carry);
        st.active = next;
        Self::steady_locked(st, &cands);
    }

    /// Upstream `steadyLocked` (`link/paths.go:238-253`): keep current steady path while active,
    /// else pick active known candidate with lowest loss, then shortest RTT.
    fn steady_locked(st: &mut PathSetState, cands: &[Cand]) {
        if st.active.contains(&st.steady) {
            return;
        }
        let mut best = st.active[0];
        let mut best_cand: Option<&Cand> = None;
        for c in cands {
            if !st.active.contains(&c.id) || !c.known {
                continue;
            }
            let is_better = match best_cand {
                None => true,
                Some(bc) => c.loss < bc.loss || (c.loss == bc.loss && c.rtt < bc.rtt),
            };
            if is_better {
                best = c.id;
                best_cand = Some(c);
            }
        }
        st.steady = best;
    }
}

#[derive(Clone, Copy)]
struct Cand {
    id: u8,
    loss: f64,
    n: f64,
    known: bool,
    rtt: f64,
    dead: bool,
    judged: bool,
}

impl Cand {
    fn at_best(&self) -> f64 {
        if self.n <= 0.0 {
            return self.loss;
        }
        self.loss - PathSet::JOIN_DOUBT * (self.loss * (1.0 - self.loss) / self.n).sqrt()
    }
}

// MARK: - TsubasaLink

#[derive(Debug, Clone)]
pub enum LinkEvent {
    Data {
        payload: Vec<u8>,
        seq: u32,
        ordered: bool,
    },
    Stream {
        token: u32,
        data: Vec<u8>,
    },
    ProbeReq {
        gen: u32,
        specs: Vec<ProbeSpec>,
    },
    Probe {
        gen: u32,
        size: usize,
    },
    ShapeCfg {
        win: DropWindow,
        max_wire: usize,
    },
    FecCfg {
        redundancy: usize,
        loss_ppm: usize,
    },
    Nack {
        entries: Vec<NackEntry>,
    },
    Ack {
        path: u8,
    },
    Keepalive,
}

#[derive(Debug, Clone, Copy)]
pub struct HARQConfig {
    pub deadline: Duration,
    pub settle: Duration,
    pub tries: usize,
    pub keep_bytes: usize,
    pub decode_max_bytes: usize,
    pub share: f64,
}

impl Default for HARQConfig {
    fn default() -> Self {
        Self {
            deadline: Duration::from_millis(400),
            settle: Duration::from_millis(50),
            tries: 3,
            keep_bytes: 6 * 1024 * 1024,
            decode_max_bytes: 12 * 1024 * 1024,
            share: 0.5,
        }
    }
}

struct RepairItem {
    gen: u32,
    k: u16,
    e: u16,
    seed: u32,
    coded: Vec<u8>,
}

struct NackState {
    try_num: usize,
    sent: usize,
    last: Instant,
}

#[derive(Clone, Copy)]
struct PathRecv {
    high: u64,
    high_at: Instant,
    data_at: Option<Instant>,
    pkts: u64,
    bytes: u64,
    owed: bool,
}

#[derive(Clone, Copy)]
struct ParamsState {
    params: SizingParams,
    base_max_wire: usize,
    fec_on: bool,
    obfs_overhead: usize,
}

struct SendState {
    next_msg_id: u16,
    send_seq: u32,
    enc: Option<FECEncoder>,
    max_gen: usize,
    redundancy: usize,
    pending_repairs: VecDeque<RepairItem>,
    embed_fec: bool,
    egress_ppm: usize,
    harq_on: bool,
    harq: HARQConfig,
    answered: HashMap<u32, usize>,
    harq_tokens: f64,
    n_gens_sealed: u64,
    n_sources_sealed: u64,
    n_repairs_made: u64,
    n_answered: u64,
    since_flush: usize,
    per_flush: f64,
}

struct DecodeState {
    reassembler: Reassembler,
    dec: Option<FECDecoder>,
    nacks: HashMap<u32, NackState>,
}

#[derive(Default)]
struct Counters {
    acks_on: bool,
    peer_harq: bool,
    peer_rest: bool,
    peer_wide: bool,
    n_delivered: u64,
    n_recovered: u64,
    n_rebuilt: u64,
    n_nacks: u64,
    symbols_in: u64,
    use_got: u64,
    use_of: u64,
}

pub struct TsubasaLink {
    pub session: TsubasaSession,
    epoch: Instant,
    estimators: Vec<PathEstimator>,
    path_set: PathSet,
    params: Mutex<ParamsState>,
    send: Mutex<SendState>,
    decode: Mutex<DecodeState>,
    recv: Mutex<Vec<PathRecv>>,
    counters: Mutex<Counters>,
}

impl TsubasaLink {
    const FEC_MTU_RESERVE: usize = (FrameCodec::FEC_REPAIR_HDR - FrameCodec::FEC_DATA_HDR) + SYM_OVERHEAD; // 8
    const EMBED_LOSS_THRESHOLD_PPM: usize = 3000;
    const HARQ_KEEP_GENS: usize = 1024;
    const HARQ_BURST: f64 = 256.0;
    const HARQ_SPARE_PPM: usize = 30000;
    const HARQ_COPY_GAP: Duration = Duration::from_millis(20);
    const HARQ_MIN_WAIT: Duration = Duration::from_millis(60);
    const NACK_SCAN_MAX: usize = 64;
    const NACK_PER_FRAME: usize = 32;
    const WIDE_GEN: usize = 128;
    const BUSY_AT: f64 = 16.0;

    pub fn new(
        session: TsubasaSession,
        win: DropWindow,
        max_wire: usize,
        policy: SizingPolicy,
    ) -> Result<Self, crate::wire::SizingError> {
        let p = SizingParams::new(
            CRYPTO_OVERHEAD,
            FrameCodec::DATA_HDR,
            FrameCodec::FRAG_HDR,
            max_wire,
            win,
            policy,
        );
        p.validate()?;
        let now = Instant::now();
        Ok(Self {
            session,
            epoch: now,
            estimators: (0..MAX_PATHS).map(|_| PathEstimator::new()).collect(),
            path_set: PathSet::new(),
            params: Mutex::new(ParamsState {
                params: p,
                base_max_wire: max_wire,
                fec_on: false,
                obfs_overhead: 0,
            }),
            send: Mutex::new(SendState {
                next_msg_id: 0,
                send_seq: 0,
                enc: None,
                max_gen: 16,
                redundancy: 1,
                pending_repairs: VecDeque::new(),
                embed_fec: false,
                egress_ppm: 0,
                harq_on: false,
                harq: HARQConfig::default(),
                answered: HashMap::new(),
                harq_tokens: 0.0,
                n_gens_sealed: 0,
                n_sources_sealed: 0,
                n_repairs_made: 0,
                n_answered: 0,
                since_flush: 0,
                per_flush: 0.0,
            }),
            decode: Mutex::new(DecodeState {
                reassembler: Reassembler::new(512),
                dec: None,
                nacks: HashMap::new(),
            }),
            recv: Mutex::new(vec![
                PathRecv {
                    high: 0,
                    high_at: now,
                    data_at: None,
                    pkts: 0,
                    bytes: 0,
                    owed: false,
                };
                MAX_PATHS
            ]),
            counters: Mutex::new(Counters::default()),
        })
    }

    pub fn id(&self) -> u32 {
        self.session.id
    }

    pub fn is_multipath(&self) -> bool {
        self.path_set.is_multipath()
    }

    pub fn has_capability(&self, cap: u64) -> bool {
        self.session.has_capability(cap)
    }

    pub fn peer_announced(&self, cap: u64) -> bool {
        self.session.peer_announced(cap)
    }

    pub fn set_carry(&self, n: usize) {
        self.path_set.set_carry(n);
    }

    pub fn arrived(&self) -> (u64, u64) {
        if self.is_multipath() {
            let ct = self.counters.lock();
            if ct.use_of > 0 {
                return (ct.use_got, ct.use_of);
            }
        }
        self.session.arrived()
    }

    pub fn symbols_arrived(&self) -> u64 {
        self.counters.lock().symbols_in
    }

    pub fn rebuilt_count(&self) -> u64 {
        self.counters.lock().n_rebuilt
    }

    pub fn resting(&self) -> bool {
        self.counters.lock().peer_rest
    }

    fn stream_params(&self) -> SizingParams {
        let ps = *self.params.lock();
        let mut p = ps.params;
        p.max_wire = ps.base_max_wire;
        p.overhead = CRYPTO_OVERHEAD + ps.obfs_overhead;
        p.data_hdr = FrameCodec::STREAM_HDR;
        p
    }

    pub fn max_stream_payload(&self) -> usize {
        let p = self.stream_params();
        let mut top = p.max_wire;
        if p.win.is_active() && p.win.hi >= top {
            top = p.win.lo.saturating_sub(1);
        }
        top.saturating_sub(p.overhead + FrameCodec::STREAM_HDR)
    }

    /// Seals a stream-layer packet onto the steady single path (`link/link.go:733`),
    /// bypassing FEC/reordering while respecting the calibrated forbidden drop-window.
    pub fn encode_stream(&self, token: u32, pkt: &[u8]) -> Result<Vec<u8>, FrameError> {
        let p = self.stream_params();
        let chunks = p.plan(pkt.len()).map_err(|_| FrameError::OutOfBounds)?;
        if chunks.len() != 1 || chunks[0].is_frag {
            return Err(FrameError::OutOfBounds);
        }
        let plain = FrameCodec::build_stream(token, pkt, chunks[0].pad_to)?;
        self.path_set.note_data_activity(Instant::now());
        Ok(self.seal_on(self.path_set.pick_steady(), &plain))
    }

    pub fn all_paths_dead(&self) -> bool {
        self.path_set.all_paths_dead(Instant::now())
    }

    pub fn current_params(&self) -> SizingParams {
        self.params.lock().params
    }

    pub fn enable_fec(&self, raw_max_gen: usize, raw_redundancy: usize) {
        let mg = if raw_max_gen < 1 {
            8
        } else {
            raw_max_gen.min(MAX_GEN_K)
        };
        let red = raw_redundancy.min(mg);
        {
            let mut ps = self.params.lock();
            ps.fec_on = true;
            ps.params.overhead = CRYPTO_OVERHEAD + FrameCodec::FEC_DATA_HDR + ps.obfs_overhead;
            ps.params.max_wire = ps.base_max_wire.saturating_sub(Self::FEC_MTU_RESERVE);
        }
        {
            let mut st = self.send.lock();
            st.enc = Some(FECEncoder::new());
            st.max_gen = mg;
            st.redundancy = red;
        }
        {
            let mut dst = self.decode.lock();
            dst.dec = Some(FECDecoder::new(64, 12 * 1024 * 1024));
        }
    }

    pub fn enable_harq(&self, cfg: HARQConfig) {
        let has_enc = {
            let mut st = self.send.lock();
            if let Some(enc) = st.enc.as_mut() {
                enc.set_retention(Self::HARQ_KEEP_GENS, cfg.keep_bytes, cfg.deadline * 2);
                st.harq_on = true;
                st.harq = cfg;
                st.answered.clear();
                st.harq_tokens = Self::HARQ_BURST;
                true
            } else {
                false
            }
        };
        if has_enc {
            let mut dst = self.decode.lock();
            if let Some(dec) = dst.dec.as_mut() {
                dec.set_retention(Self::HARQ_KEEP_GENS, cfg.deadline, Some(cfg.decode_max_bytes));
            }
            dst.nacks.clear();
        }
    }

    pub fn enable_obfs(&self, overhead: usize) {
        let mut ps = self.params.lock();
        ps.obfs_overhead = overhead;
        ps.params.overhead += overhead;
    }

    pub fn open_paths(&self, n: usize) {
        self.path_set.open_paths(n, Instant::now());
        if n > 1 {
            self.enable_acks();
        }
    }

    pub fn enable_acks(&self) {
        self.counters.lock().acks_on = true;
    }

    pub fn set_window(&self, win: DropWindow, max_wire: usize) -> Result<(), crate::wire::SizingError> {
        let mut ps = self.params.lock();
        let base = if max_wire > 0 { max_wire } else { ps.base_max_wire };
        let mut np = ps.params;
        np.win = win;
        np.max_wire = if ps.fec_on {
            base.saturating_sub(Self::FEC_MTU_RESERVE)
        } else {
            base
        };
        np.validate()?;
        ps.base_max_wire = base;
        ps.params = np;
        Ok(())
    }

    pub fn set_redundancy(&self, n: usize) {
        let mut st = self.send.lock();
        st.redundancy = n.min(st.max_gen);
    }

    pub fn set_egress_loss(&self, ppm: usize) {
        let mut st = self.send.lock();
        st.embed_fec = ppm > Self::EMBED_LOSS_THRESHOLD_PPM;
        st.egress_ppm = ppm;
    }

    fn seal(&self, payload: &[u8]) -> Vec<u8> {
        self.seal_on(self.path_set.pick(), payload)
    }

    fn seal_on(&self, path: u8, payload: &[u8]) -> Vec<u8> {
        let wire = self.session.seal(path, payload);
        let now = Instant::now();
        let ctr = u64::from_be_bytes([
            wire[4], wire[5], wire[6], wire[7], wire[8], wire[9], wire[10], wire[11],
        ]);
        self.estimators[path as usize].on_send(ctr, wire.len(), now);
        if let Some(&first) = payload.first() {
            if first != FrameType::Ack as u8 {
                self.path_set.note_send(path, now);
            }
        }
        wire
    }

    pub fn has_received(&self) -> bool {
        self.recv.lock().iter().any(|p| p.pkts > 0)
    }

    pub fn min_rtt_s(&self) -> f64 {
        let mut m = 0.0;
        for id in self.path_set.active_ids() {
            let r = self.estimators[id as usize].min_rtt_s();
            if r > 0.0 && (m == 0.0 || r < m) {
                m = r;
            }
        }
        m
    }

    pub fn last_rtt_s(&self) -> f64 {
        self.path_set
            .active_ids()
            .first()
            .map(|&id| self.estimators[id as usize].last_rtt_s())
            .unwrap_or(0.0)
    }

    pub fn btl_bw_bps(&self) -> f64 {
        self.path_set
            .active_ids()
            .into_iter()
            .map(|id| self.estimators[id as usize].btl_bw_bps())
            .sum()
    }

    fn slowest_rtt_s(&self) -> f64 {
        self.path_set
            .active_ids()
            .into_iter()
            .map(|id| self.estimators[id as usize].min_rtt_s())
            .fold(0.0, f64::max)
    }

    pub fn inbound_loss(&self) -> f64 {
        self.decode.lock().dec.as_ref().map_or(0.0, |d| d.loss())
    }

    pub fn inbound_loss_sample(&self) -> (f64, usize) {
        self.decode
            .lock()
            .dec
            .as_ref()
            .map_or((0.0, 0), |d| d.loss_sample())
    }

    pub fn peer_generation_size(&self) -> f64 {
        self.decode.lock().dec.as_ref().map_or(0.0, |d| d.source_k())
    }

    pub fn delivery_stats(&self) -> (u64, u64) {
        let c = self.counters.lock();
        (c.n_delivered, c.n_recovered)
    }

    pub fn repair_stats(&self) -> (u64, u64, u64, usize, u64) {
        let st = self.send.lock();
        (
            st.n_gens_sealed,
            st.n_sources_sealed,
            st.n_repairs_made,
            st.redundancy,
            st.n_answered,
        )
    }

    pub fn nack_count(&self) -> u64 {
        self.counters.lock().n_nacks
    }

    pub fn paths_snapshot(&self) -> Vec<PathStat> {
        let recv_counts: Vec<u64> = self.recv.lock().iter().map(|p| p.pkts).collect();
        self.path_set
            .snapshot(&self.estimators, &recv_counts, Instant::now())
    }

    pub fn encode(&self, app: &[u8]) -> Result<Vec<Vec<u8>>, FrameError> {
        if app.len() > 0xFFFF {
            return Err(FrameError::OutOfBounds);
        }
        self.path_set.note_data_activity(Instant::now());
        let ps = *self.params.lock();
        let chunks = ps.params.plan(app.len()).map_err(|_| FrameError::OutOfBounds)?;

        let (seq, msg_id) = {
            let mut st = self.send.lock();
            let s = st.send_seq;
            st.send_seq = st.send_seq.wrapping_add(1);
            let m = if chunks.len() > 1 || (chunks.len() == 1 && chunks[0].is_frag) {
                let cur = st.next_msg_id;
                st.next_msg_id = st.next_msg_id.wrapping_add(1);
                cur
            } else {
                0
            };
            (s, m)
        };

        let mut inners = Vec::with_capacity(chunks.len());
        if chunks.len() == 1 && !chunks[0].is_frag {
            inners.push(FrameCodec::build_data(app, seq, chunks[0].pad_to)?);
        } else {
            let total = app.len() as u16;
            for c in chunks {
                let slice = &app[c.offset..c.offset + c.length];
                inners.push(FrameCodec::build_frag(
                    msg_id,
                    seq,
                    c.offset as u16,
                    total,
                    slice,
                    c.pad_to,
                )?);
            }
        }

        if !ps.fec_on {
            return Ok(inners.iter().map(|f| self.seal(f)).collect());
        }

        let (peer_rest, peer_wide) = {
            let ct = self.counters.lock();
            (ct.peer_rest, ct.peer_wide)
        };

        let mut use_fec = true;
        let mut gen_limit = 0usize;
        {
            let mut st = self.send.lock();
            st.since_flush += inners.len();
            if peer_wide {
                if st.per_flush >= Self::BUSY_AT {
                    gen_limit = Self::WIDE_GEN.max(st.max_gen);
                } else if peer_rest {
                    use_fec = st.enc.as_ref().is_some_and(|e| e.pending() > 0);
                }
            }
        }
        if !use_fec {
            return Ok(inners.iter().map(|f| self.seal(f)).collect());
        }

        let plains = {
            let mut st = self.send.lock();
            let limit = if gen_limit == 0 { st.max_gen } else { gen_limit };
            let mut out = Vec::with_capacity(inners.len() + 1);
            for f in inners {
                let Some(enc) = st.enc.as_mut() else {
                    out.push(f);
                    continue;
                };
                let (gen, idx) = enc.add_source(f.clone());
                if let Some(emb) = Self::try_embed_plain_locked(&mut st, gen, idx as u16, &f, ps) {
                    out.push(emb);
                } else {
                    out.push(FrameCodec::build_fec_data(gen, idx as u16, &f));
                }
                let pending = st.enc.as_ref().map_or(0, |e| e.pending());
                if pending >= limit {
                    let items = Self::close_gen_locked(&mut st);
                    out.extend(Self::dispatch_repair_plains_locked(&mut st, items, ps));
                }
            }
            out
        };
        Ok(plains.iter().map(|p| self.seal(p)).collect())
    }

    pub fn flush(&self) -> Vec<Vec<u8>> {
        let ps = *self.params.lock();
        if !ps.fec_on {
            return Vec::new();
        }
        let plains = {
            let mut st = self.send.lock();
            st.per_flush += ((st.since_flush as f64) - st.per_flush) / 4.0;
            st.since_flush = 0;
            if st.enc.is_none() {
                return Vec::new();
            }
            if st.harq_on {
                if let Some(enc) = st.enc.as_mut() {
                    enc.expire();
                }
            }
            let mut out = Vec::new();
            if st.enc.as_ref().is_some_and(|e| e.pending() > 0) {
                let items = Self::close_gen_locked(&mut st);
                out.extend(Self::dispatch_repair_plains_locked(&mut st, items, ps));
            }
            while let Some(it) = st.pending_repairs.pop_front() {
                out.push(Self::build_repair_plain(&it, ps));
            }
            out
        };
        plains.iter().map(|p| self.seal(p)).collect()
    }

    pub fn keepalive(&self) -> Vec<u8> {
        self.seal(&FrameCodec::build_keepalive(1))
    }

    pub fn encode_acks(&self) -> Vec<Vec<u8>> {
        if !self.counters.lock().acks_on {
            return Vec::new();
        }
        let now = Instant::now();
        let acks: Vec<AckPayload> = {
            let mut paths = self.recv.lock();
            let mut list = Vec::new();
            for (i, p) in paths.iter_mut().enumerate() {
                if !p.owed {
                    continue;
                }
                p.owed = false;
                let recv_at = p.high_at.saturating_duration_since(self.epoch).as_micros() as u64;
                let hold = now
                    .saturating_duration_since(p.high_at)
                    .as_micros()
                    .min(u32::MAX as u128) as u32;
                list.push(AckPayload {
                    path: i as u8,
                    ctr: p.high,
                    packets: p.pkts,
                    bytes: p.bytes,
                    recv_at_micros: recv_at,
                    hold_micros: hold,
                });
            }
            list
        };
        acks.into_iter()
            .map(|a| self.seal_on(a.path, &FrameCodec::build_ack(a, 0)))
            .collect()
    }

    pub fn path_probes(&self) -> Vec<Vec<u8>> {
        let due = self.path_set.due_probes(&self.estimators, Instant::now());
        if due.is_empty() {
            return Vec::new();
        }
        let ka = FrameCodec::build_keepalive(1);
        due.into_iter().map(|p| self.seal_on(p, &ka)).collect()
    }

    pub fn encode_fec_cfg(&self, redundancy: usize, loss_ppm: usize) -> Vec<u8> {
        let harq_on = self.send.lock().harq_on;
        let flags = if harq_on { FrameCodec::FEC_CFG_HARQ } else { 0 };
        let red = redundancy.min(0xFFFF) as u16;
        let q16 = Self::loss_ppm_to_q16(loss_ppm);
        self.seal(&FrameCodec::build_fec_cfg(red, q16, flags, 0))
    }

    pub fn encode_fec_wide(&self, redundancy: usize, loss_ppm: usize) -> Vec<u8> {
        let harq_on = self.send.lock().harq_on;
        let mut flags = FrameCodec::FEC_CFG_WIDE;
        if harq_on {
            flags |= FrameCodec::FEC_CFG_HARQ;
        }
        let red = redundancy.min(0xFFFF) as u16;
        let q16 = Self::loss_ppm_to_q16(loss_ppm);
        self.seal(&FrameCodec::build_fec_cfg(red, q16, flags, 0))
    }

    pub fn encode_fec_rest(&self, redundancy: usize) -> Vec<u8> {
        let harq_on = self.send.lock().harq_on;
        let mut flags = FrameCodec::FEC_CFG_REST;
        if harq_on {
            flags |= FrameCodec::FEC_CFG_HARQ;
        }
        let red = redundancy.min(0xFFFF) as u16;
        self.seal(&FrameCodec::build_fec_cfg(red, 0, flags, 0))
    }

    pub fn encode_fec_keep(&self, least: usize, wide: bool) -> Vec<u8> {
        let harq_on = self.send.lock().harq_on;
        let mut flags = FrameCodec::FEC_CFG_KEEP;
        if wide {
            flags |= FrameCodec::FEC_CFG_WIDE;
        }
        if harq_on {
            flags |= FrameCodec::FEC_CFG_HARQ;
        }
        let red = least.min(0xFFFF) as u16;
        self.seal(&FrameCodec::build_fec_cfg(red, 0, flags, 0))
    }

    pub fn encode_probe_req(&self, gen: u32, specs: &[ProbeSpec]) -> Result<Vec<u8>, FrameError> {
        let plain = FrameCodec::build_probe_req(gen, specs, 0)?;
        Ok(self.seal(&plain))
    }

    pub fn encode_probe(&self, gen: u32, target_wire: usize) -> Option<Vec<u8>> {
        let tw = target_wire.min(0xFFFF);
        let ps = *self.params.lock();
        let ovh = CRYPTO_OVERHEAD + ps.obfs_overhead;
        if tw < ovh {
            return None;
        }
        Some(self.seal(&FrameCodec::build_probe(gen, tw as u16, tw - ovh)))
    }

    pub fn encode_shape_cfg(&self, win: DropWindow, max_wire: usize) -> Vec<u8> {
        self.seal(&FrameCodec::build_shape_cfg(
            win.lo.min(0xFFFF) as u16,
            win.hi.min(0xFFFF) as u16,
            max_wire.min(0xFFFF) as u16,
            0,
        ))
    }

    pub fn answer_nack(&self, entries: &[NackEntry]) -> Vec<Vec<u8>> {
        let ps = *self.params.lock();
        let plains = {
            let mut st = self.send.lock();
            if !st.harq_on || st.enc.is_none() {
                return Vec::new();
            }
            let spare = if st.egress_ppm >= Self::HARQ_SPARE_PPM { 1 } else { 0 };
            let mut out = Vec::new();
            for e in entries {
                if (e.try_num as usize) < *st.answered.get(&e.gen).unwrap_or(&0) {
                    continue;
                }
                let Some(k) = st.enc.as_ref().and_then(|enc| enc.kept_source_count(e.gen)) else {
                    continue;
                };
                let mut n = k.saturating_sub(e.have as usize) + spare;
                if e.try_num > 0 {
                    n += 1;
                }
                if n < 1 {
                    n = 1;
                }
                let budget = st.harq_tokens.max(0.0) as usize;
                n = n.min(budget);
                if n == 0 {
                    break;
                }
                let (metas, coded) = st.enc.as_mut().unwrap().more_repairs(e.gen, n);
                if metas.is_empty() {
                    continue;
                }
                st.answered.insert(e.gen, (e.try_num as usize) + 1);
                st.harq_tokens -= metas.len() as f64;
                st.n_answered = st.n_answered.wrapping_add(metas.len() as u64);
                for (m, c) in metas.into_iter().zip(coded.into_iter()) {
                    let it = RepairItem {
                        gen: m.gen,
                        k: m.k,
                        e: m.e,
                        seed: m.seed,
                        coded: c,
                    };
                    out.push(Self::build_repair_plain(&it, ps));
                }
            }
            if st.answered.len() > Self::HARQ_KEEP_GENS {
                let enc = st.enc.as_ref().unwrap();
                let keep_keys: Vec<u32> = st
                    .answered
                    .keys()
                    .copied()
                    .filter(|&g| enc.kept_source_count(g).is_some())
                    .collect();
                let set: HashSet<u32> = keep_keys.into_iter().collect();
                st.answered.retain(|k, _| set.contains(k));
            }
            out
        };
        plains.iter().map(|p| self.seal(p)).collect()
    }

    pub fn nack_scan(&self) -> Vec<Vec<u8>> {
        let (harq_on, settle_s, tries) = {
            let st = self.send.lock();
            (st.harq_on, st.harq.settle.as_secs_f64(), st.harq.tries)
        };
        if !harq_on || !self.counters.lock().peer_harq {
            return Vec::new();
        }
        let now = Instant::now();
        let wait_s = Self::HARQ_MIN_WAIT.as_secs_f64().max(2.0 * self.slowest_rtt_s());

        let entries: Vec<NackEntry> = {
            let mut dst = self.decode.lock();
            let Some(dec) = dst.dec.as_mut() else {
                return Vec::new();
            };
            dec.expire();
            let short = dec.shortfalls(Self::NACK_SCAN_MAX);
            let (newest, _) = dec.newest_gen();
            let mut live = HashSet::with_capacity(short.len());
            let mut list = Vec::new();

            for s in short {
                live.insert(s.gen);
                if newest.wrapping_sub(s.gen) < 2 && (s.unseen || s.idle < settle_s) {
                    continue;
                }
                let st = dst.nacks.entry(s.gen).or_insert(NackState {
                    try_num: 0,
                    sent: 0,
                    last: now,
                });
                if st.sent == 1 && now.saturating_duration_since(st.last) < Self::HARQ_COPY_GAP {
                    continue;
                } else if st.sent >= 2 && now.saturating_duration_since(st.last).as_secs_f64() < wait_s {
                    continue;
                } else if st.sent >= 2 {
                    st.try_num += 1;
                    st.sent = 0;
                }
                if st.try_num >= tries {
                    continue;
                }
                list.push(NackEntry {
                    gen: s.gen,
                    have: s.have.min(0xFFFF) as u16,
                    try_num: st.try_num as u8,
                });
                st.sent += 1;
                st.last = now;
            }
            dst.nacks.retain(|g, _| live.contains(g));
            list
        };

        if entries.is_empty() {
            return Vec::new();
        }
        {
            let mut c = self.counters.lock();
            c.n_nacks = c.n_nacks.wrapping_add(entries.len() as u64);
        }
        let ps = *self.params.lock();
        let mut out = Vec::new();
        for chunk in entries.chunks(Self::NACK_PER_FRAME) {
            if let Some(s) = self.seal_nack(chunk, ps) {
                out.push(s);
            }
        }
        out
    }

    pub fn decode(&self, wire: &[u8]) -> Result<Vec<LinkEvent>, FrameError> {
        let (plain, pk) = self.session.open_packet(wire).map_err(|_| FrameError::Truncated)?;
        let parsed = FrameCodec::parse(&plain).ok();

        if wire.len() >= 12 {
            let ctr = u64::from_be_bytes([
                wire[4], wire[5], wire[6], wire[7], wire[8], wire[9], wire[10], wire[11],
            ]);
            let now = Instant::now();
            let is_ack = parsed.as_ref().is_some_and(|f| f.frame_type == FrameType::Ack);
            let is_traffic = parsed.as_ref().is_some_and(|f| {
                matches!(
                    f.frame_type,
                    FrameType::Data
                        | FrameType::Frag
                        | FrameType::FecData
                        | FrameType::FecDataR
                        | FrameType::FecRepair
                        | FrameType::Stream
                )
            });
            let multi = self.is_multipath();
            let mut count_traffic_path = false;
            let mut ahead = 0u64;
            {
                let mut paths = self.recv.lock();
                let p = &mut paths[pk.path as usize];
                if p.pkts == 0 || ctr > p.high {
                    ahead = if p.pkts > 0 {
                        TsubasaPacketHeader::parse(ctr)
                            .number
                            .saturating_sub(TsubasaPacketHeader::parse(p.high).number)
                    } else {
                        1
                    };
                    p.high = ctr;
                    p.high_at = now;
                }
                p.pkts = p.pkts.wrapping_add(1);
                p.bytes = p.bytes.wrapping_add(wire.len() as u64);
                if !is_ack {
                    p.owed = true;
                }
                if multi {
                    if is_traffic {
                        p.data_at = Some(now);
                    }
                    if p.data_at
                        .is_some_and(|t| now.saturating_duration_since(t).as_secs_f64() < PathSet::BUSY_FOR_S)
                    {
                        count_traffic_path = true;
                    }
                }
            }
            if count_traffic_path {
                let mut ct = self.counters.lock();
                ct.use_got = ct.use_got.wrapping_add(1);
                ct.use_of = ct.use_of.wrapping_add(ahead);
            }
            if self.path_set.path_heard(pk.path) {
                self.enable_acks();
            }
            if is_traffic {
                self.path_set.note_data_activity(now);
            }
        }

        let frame = parsed.ok_or(FrameError::Truncated)?;
        Ok(self.route(frame))
    }

    fn route(&self, f: ParsedFrame) -> Vec<LinkEvent> {
        match f.frame_type {
            FrameType::Data | FrameType::Frag => {
                let mut dst = self.decode.lock();
                let evs = Self::route_data(&f, &mut dst.reassembler);
                self.tally(&evs, false);
                evs
            }
            FrameType::ProbeReq => vec![LinkEvent::ProbeReq {
                gen: f.gen,
                specs: f.specs,
            }],
            FrameType::Probe => vec![LinkEvent::Probe {
                gen: f.gen,
                size: f.probe_size as usize,
            }],
            FrameType::ShapeCfg => vec![LinkEvent::ShapeCfg {
                win: DropWindow::new(f.win_lo as usize, f.win_hi as usize),
                max_wire: f.max_wire as usize,
            }],
            FrameType::FecCfg => {
                {
                    let mut ct = self.counters.lock();
                    ct.peer_harq = (f.fec_flags & FrameCodec::FEC_CFG_HARQ) != 0;
                    ct.peer_rest = (f.fec_flags & FrameCodec::FEC_CFG_REST) != 0;
                    ct.peer_wide =
                        (f.fec_flags & (FrameCodec::FEC_CFG_REST | FrameCodec::FEC_CFG_WIDE)) != 0;
                }
                if (f.fec_flags & FrameCodec::FEC_CFG_KEEP) != 0 {
                    let mut st = self.send.lock();
                    let least = (f.redundancy as usize).min(st.max_gen);
                    if st.redundancy < least {
                        st.redundancy = least;
                    }
                    return Vec::new();
                }
                vec![LinkEvent::FecCfg {
                    redundancy: f.redundancy as usize,
                    loss_ppm: Self::loss_q16_to_ppm(f.fec_loss_q16),
                }]
            }
            FrameType::Nack => vec![LinkEvent::Nack { entries: f.nacks }],
            FrameType::Keepalive => vec![LinkEvent::Keepalive],
            FrameType::Ack => {
                let Some(ack) = f.ack else {
                    return Vec::new();
                };
                if (ack.path as usize) >= MAX_PATHS {
                    return Vec::new();
                }
                let now = Instant::now();
                if self.path_set.was_dead(ack.path, now) {
                    self.estimators[ack.path as usize].skip_outage();
                }
                let num = TsubasaPacketHeader::parse(ack.ctr).number;
                self.estimators[ack.path as usize].on_ack(
                    AckReport {
                        ctr: ack.ctr,
                        number: num,
                        packets: ack.packets,
                        bytes: ack.bytes,
                        recv_at_micros: ack.recv_at_micros,
                        hold_micros: ack.hold_micros,
                    },
                    now,
                );
                self.path_set.path_acked(ack.path, &self.estimators, now);
                vec![LinkEvent::Ack { path: ack.path }]
            }
            FrameType::FecData => {
                let mut dst = self.decode.lock();
                if dst.dec.is_none() {
                    let evs = Self::route_inner(&f.data, &mut dst.reassembler);
                    self.tally(&evs, false);
                    return evs;
                }
                if (f.fec_idx as usize) >= MAX_GEN_K {
                    return Vec::new();
                }
                self.counters.lock().symbols_in += 1;
                let syms = dst
                    .dec
                    .as_mut()
                    .unwrap()
                    .add_source(f.fec_gen, f.fec_idx as usize, &f.data);
                let mut out = Vec::new();
                let mut rebuilt_n = 0u64;
                for r in syms {
                    if r.reconstructed {
                        rebuilt_n += 1;
                    }
                    let evs = Self::route_inner(&r.payload, &mut dst.reassembler);
                    self.tally(&evs, r.reconstructed);
                    out.extend(evs);
                }
                if rebuilt_n > 0 {
                    self.counters.lock().n_rebuilt += rebuilt_n;
                }
                out
            }
            FrameType::FecRepair => {
                let mut dst = self.decode.lock();
                if dst.dec.is_none() || (f.fec_k as usize) > MAX_GEN_K {
                    return Vec::new();
                }
                self.counters.lock().symbols_in += 1;
                let meta = RepairMeta {
                    gen: f.fec_gen,
                    k: f.fec_k,
                    e: f.fec_e,
                    seed: f.fec_seed,
                    mixed: false,
                };
                let syms = dst.dec.as_mut().unwrap().add_repair(meta, &f.data);
                let mut out = Vec::new();
                let mut rebuilt_n = 0u64;
                for r in syms {
                    if r.reconstructed {
                        rebuilt_n += 1;
                    }
                    let evs = Self::route_inner(&r.payload, &mut dst.reassembler);
                    self.tally(&evs, r.reconstructed);
                    out.extend(evs);
                }
                if rebuilt_n > 0 {
                    self.counters.lock().n_rebuilt += rebuilt_n;
                }
                out
            }
            FrameType::FecDataR => {
                let mut dst = self.decode.lock();
                if dst.dec.is_none() {
                    let evs = Self::route_inner(&f.data, &mut dst.reassembler);
                    self.tally(&evs, false);
                    return evs;
                }
                if (f.fec_idx as usize) >= MAX_GEN_K || (f.fec_k as usize) > MAX_GEN_K {
                    return Vec::new();
                }
                self.counters.lock().symbols_in += 2;
                let mut out = Vec::new();
                let mut rebuilt_n = 0u64;
                let s1 = dst
                    .dec
                    .as_mut()
                    .unwrap()
                    .add_source(f.fec_gen, f.fec_idx as usize, &f.data);
                for r in s1 {
                    if r.reconstructed {
                        rebuilt_n += 1;
                    }
                    let evs = Self::route_inner(&r.payload, &mut dst.reassembler);
                    self.tally(&evs, r.reconstructed);
                    out.extend(evs);
                }
                let meta = RepairMeta {
                    gen: f.fec_r_gen,
                    k: f.fec_k,
                    e: f.fec_e,
                    seed: f.fec_seed,
                    mixed: false,
                };
                let s2 = dst.dec.as_mut().unwrap().add_repair(meta, &f.repair);
                for r in s2 {
                    if r.reconstructed {
                        rebuilt_n += 1;
                    }
                    let evs = Self::route_inner(&r.payload, &mut dst.reassembler);
                    self.tally(&evs, r.reconstructed);
                    out.extend(evs);
                }
                if rebuilt_n > 0 {
                    self.counters.lock().n_rebuilt += rebuilt_n;
                }
                out
            }
            FrameType::Stream => vec![LinkEvent::Stream {
                token: f.token,
                data: f.data,
            }],
            FrameType::Status | FrameType::Kem | FrameType::Ports => Vec::new(),
        }
    }

    fn route_data(f: &ParsedFrame, reassembler: &mut Reassembler) -> Vec<LinkEvent> {
        match f.frame_type {
            FrameType::Data => vec![LinkEvent::Data {
                payload: f.data.clone(),
                seq: f.seq,
                ordered: true,
            }],
            FrameType::Frag => {
                if let Some(msg) = reassembler.push(f) {
                    vec![LinkEvent::Data {
                        payload: msg,
                        seq: f.seq,
                        ordered: true,
                    }]
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }

    fn route_inner(inner: &[u8], reassembler: &mut Reassembler) -> Vec<LinkEvent> {
        match FrameCodec::parse(inner) {
            Ok(f) => Self::route_data(&f, reassembler),
            Err(_) => Vec::new(),
        }
    }

    fn tally(&self, evs: &[LinkEvent], reconstructed: bool) {
        let del = evs
            .iter()
            .filter(|e| matches!(e, LinkEvent::Data { .. }))
            .count() as u64;
        if del == 0 {
            return;
        }
        let mut ct = self.counters.lock();
        ct.n_delivered = ct.n_delivered.wrapping_add(del);
        if reconstructed {
            ct.n_recovered = ct.n_recovered.wrapping_add(del);
        }
    }

    fn try_embed_plain_locked(
        st: &mut SendState,
        gen: u32,
        idx: u16,
        inner: &[u8],
        ps: ParamsState,
    ) -> Option<Vec<u8>> {
        if !st.embed_fec || st.pending_repairs.is_empty() {
            return None;
        }
        let ovh = CRYPTO_OVERHEAD + ps.obfs_overhead;
        let it = st.pending_repairs.front()?;
        let plain = FrameCodec::FEC_DATA_R_HDR + inner.len() + FrameCodec::EMB_REPAIR_HDR + it.coded.len();
        let wire = ovh + plain;
        if wire > ps.base_max_wire {
            return None;
        }
        let mut pad_plain = plain;
        if ps.params.win.is_active() && wire >= ps.params.win.lo && wire <= ps.params.win.hi {
            let pad_wire = ps.params.win.hi + 1;
            if pad_wire > ps.base_max_wire {
                return None;
            }
            pad_plain = pad_wire - ovh;
        }
        let frame = FrameCodec::build_fec_data_r(
            gen,
            idx,
            inner,
            it.gen,
            it.k,
            it.e,
            it.seed,
            &it.coded,
            pad_plain,
        )
        .ok()?;
        st.pending_repairs.pop_front();
        Some(frame)
    }

    fn close_gen_locked(st: &mut SendState) -> Vec<RepairItem> {
        let Some(enc) = st.enc.as_mut() else {
            return Vec::new();
        };
        let k = enc.pending();
        let (metas, coded) = enc.seal(st.redundancy);
        if st.harq_on {
            st.harq_tokens = Self::HARQ_BURST.min(st.harq_tokens + st.harq.share * (k as f64));
        }
        if metas.is_empty() {
            return Vec::new();
        }
        st.n_gens_sealed = st.n_gens_sealed.wrapping_add(1);
        st.n_sources_sealed = st.n_sources_sealed.wrapping_add(k as u64);
        st.n_repairs_made = st.n_repairs_made.wrapping_add(metas.len() as u64);
        metas
            .into_iter()
            .zip(coded.into_iter())
            .map(|(m, c)| RepairItem {
                gen: m.gen,
                k: m.k,
                e: m.e,
                seed: m.seed,
                coded: c,
            })
            .collect()
    }

    fn dispatch_repair_plains_locked(
        st: &mut SendState,
        items: Vec<RepairItem>,
        ps: ParamsState,
    ) -> Vec<Vec<u8>> {
        if items.is_empty() {
            return Vec::new();
        }
        if !st.embed_fec {
            return items
                .iter()
                .map(|it| Self::build_repair_plain(it, ps))
                .collect();
        }
        st.pending_repairs.extend(items);
        let mut out = Vec::new();
        while st.pending_repairs.len() > 64 {
            if let Some(first) = st.pending_repairs.pop_front() {
                out.push(Self::build_repair_plain(&first, ps));
            }
        }
        out
    }

    fn build_repair_plain(it: &RepairItem, ps: ParamsState) -> Vec<u8> {
        let rp = SizingParams::new(
            CRYPTO_OVERHEAD + ps.obfs_overhead,
            FrameCodec::FEC_REPAIR_HDR,
            FrameCodec::FEC_REPAIR_HDR,
            ps.base_max_wire,
            ps.params.win,
            SizingPolicy::PadUp,
        );
        let mut pad_to = FrameCodec::FEC_REPAIR_HDR + it.e as usize;
        if let Ok(plan) = rp.plan(it.e as usize) {
            if plan.len() == 1 {
                pad_to = plan[0].pad_to;
            }
        }
        FrameCodec::build_fec_repair(it.gen, it.k, it.e, it.seed, &it.coded, pad_to)
    }

    fn seal_nack(&self, entries: &[NackEntry], ps: ParamsState) -> Option<Vec<u8>> {
        let payload_len = FrameCodec::NACK_ENTRY_LEN * entries.len();
        let rp = SizingParams::new(
            CRYPTO_OVERHEAD + ps.obfs_overhead,
            FrameCodec::NACK_HDR,
            FrameCodec::NACK_HDR,
            ps.base_max_wire,
            ps.params.win,
            SizingPolicy::PadUp,
        );
        let mut pad_to = FrameCodec::NACK_HDR + payload_len;
        if let Ok(plan) = rp.plan(payload_len) {
            if plan.len() == 1 {
                pad_to = plan[0].pad_to;
            }
        }
        let pl = FrameCodec::build_nack(entries, pad_to).ok()?;
        Some(self.seal(&pl))
    }

    fn loss_ppm_to_q16(ppm: usize) -> u16 {
        if ppm == 0 {
            return 0;
        }
        if ppm >= 1_000_000 {
            return 0xFFFF;
        }
        (((ppm as u64) * 0xFFFF + 500_000) / 1_000_000) as u16
    }

    fn loss_q16_to_ppm(q: u16) -> usize {
        (((q as u64) * 1_000_000 + 0x7FFF) / 0xFFFF) as usize
    }

    pub fn adapt_redundancy(
        &self,
        fec_gen: usize,
        fec_min: usize,
        fec_max: usize,
        fec_target: f64,
    ) -> (usize, f64, usize, usize) {
        let (loss, symbols) = self.inbound_loss_sample();
        let peer_k = (self.peer_generation_size() + 0.5) as usize;
        let k = if peer_k >= 1 {
            peer_k.min(MAX_GEN_K)
        } else {
            fec_gen
        };
        let r = if symbols < 8 {
            fec_min
        } else if symbols < 32 {
            FECMath::repairs_for(loss, k, fec_target, fec_min, fec_max.min(2))
        } else {
            let p = FECMath::wilson_upper(loss, symbols, 1.645);
            FECMath::repairs_for(p, k, fec_target, fec_min, fec_max)
        };
        (r, loss, symbols, k)
    }
}

// MARK: - SizeWindowCalibrator (async cooperative tokio task)

struct CalibState {
    stopped: bool,
    gen: u32,
    pending: HashMap<u32, HashMap<usize, usize>>,
}

pub struct SizeWindowCalibrator {
    sizes: Vec<usize>,
    max_wire: usize,
    round_timeout: Duration,
    state: Arc<Mutex<CalibState>>,
    stop_notify: Arc<tokio::sync::Notify>,
}

impl SizeWindowCalibrator {
    const REPEAT_COUNT: u8 = 3;
    const ROUND_TIMEOUT: Duration = Duration::from_millis(600);
    const INITIAL_DELAY: Duration = Duration::from_millis(300);
    const INTERVAL: Duration = Duration::from_secs(300);
    const RETRY_AFTER: Duration = Duration::from_secs(15);
    const ASK_ATTEMPTS: usize = 8;
    const ASK_ROUNDS: usize = 24;
    const DROP_DOUBT: f64 = 1e-6;
    const MAX_ASK: usize = 16;
    const MIN_WIRE: usize = 48;

    pub fn new(max_wire: usize) -> Self {
        let ceiling = max_wire.clamp(Self::MIN_WIRE, 0xFFFF);
        let raw = [64, 128, 256, 320, 384, 448, 512, 576, 704, 896, 1152, 1360];
        let mut seen = HashSet::new();
        let mut sizes = Vec::new();
        for s in raw {
            let c = s.clamp(Self::MIN_WIRE, ceiling);
            if seen.insert(c) {
                sizes.push(c);
            }
        }
        sizes.sort();
        if sizes.is_empty() {
            sizes.push(Self::MIN_WIRE);
        }
        Self {
            sizes,
            max_wire: ceiling,
            round_timeout: Self::ROUND_TIMEOUT,
            state: Arc::new(Mutex::new(CalibState {
                stopped: false,
                gen: 0,
                pending: HashMap::new(),
            })),
            stop_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    pub fn on_probe(&self, gen: u32, size: usize) {
        let mut st = self.state.lock();
        if st.stopped {
            return;
        }
        if let Some(m) = st.pending.get_mut(&gen) {
            *m.entry(size).or_insert(0) += 1;
        }
    }

    pub fn stop(&self) {
        let mut st = self.state.lock();
        st.stopped = true;
        st.pending.clear();
        self.stop_notify.notify_waiters();
    }

    pub fn spawn(
        self: Arc<Self>,
        rt: &tokio::runtime::Handle,
        send_req: Arc<dyn Fn(u32, Vec<ProbeSpec>) -> bool + Send + Sync>,
        on_result: Arc<dyn Fn(DropWindow, usize) + Send + Sync>,
        log: Arc<dyn Fn(String) + Send + Sync>,
    ) {
        rt.spawn(async move {
            if !self.sleep_or_stop(jittered_duration(Self::INITIAL_DELAY)).await {
                return;
            }
            let mut retry = Self::RETRY_AFTER;
            while !self.state.lock().stopped {
                let mut wait = Self::INTERVAL;
                if let Some(win) = self.calibrate_once(&send_req, &log).await {
                    retry = Self::RETRY_AFTER;
                    on_result(win, self.max_wire);
                } else {
                    if self.state.lock().stopped {
                        return;
                    }
                    wait = retry.min(wait);
                    retry = (retry * 2).min(Self::INTERVAL);
                }
                if !self.sleep_or_stop(jittered_duration(wait)).await {
                    return;
                }
            }
        });
    }

    async fn sleep_or_stop(&self, d: Duration) -> bool {
        if self.state.lock().stopped {
            return false;
        }
        if d.is_zero() {
            return true;
        }
        tokio::select! {
            _ = tokio::time::sleep(d) => !self.state.lock().stopped,
            _ = self.stop_notify.notified() => false,
        }
    }

    async fn request(
        &self,
        specs: Vec<ProbeSpec>,
        send_req: &Arc<dyn Fn(u32, Vec<ProbeSpec>) -> bool + Send + Sync>,
    ) -> Option<HashMap<usize, usize>> {
        let gen = {
            let mut st = self.state.lock();
            if st.stopped {
                return None;
            }
            st.gen = st.gen.wrapping_add(1);
            let g = st.gen;
            st.pending.insert(g, HashMap::new());
            g
        };
        let _ = send_req(gen, specs);
        if !self.sleep_or_stop(self.round_timeout).await {
            self.state.lock().pending.remove(&gen);
            return None;
        }
        let mut st = self.state.lock();
        let res = st.pending.remove(&gen).unwrap_or_default();
        if st.stopped { None } else { Some(res) }
    }

    async fn run_round(
        &self,
        sizes: &[usize],
        canary: usize,
        send_req: &Arc<dyn Fn(u32, Vec<ProbeSpec>) -> bool + Send + Sync>,
    ) -> Option<HashMap<usize, usize>> {
        let mut specs = Vec::with_capacity(sizes.len() + 1);
        let mut asked_canary = false;
        for &sz in sizes {
            specs.push(ProbeSpec {
                size: sz as u16,
                count: Self::REPEAT_COUNT,
            });
            if sz == canary {
                asked_canary = true;
            }
        }
        if canary != 0 && !asked_canary {
            specs.push(ProbeSpec {
                size: canary as u16,
                count: Self::REPEAT_COUNT,
            });
        }
        self.request(specs, send_req).await
    }

    async fn ask(
        &self,
        size: usize,
        canary: usize,
        count: usize,
        send_req: &Arc<dyn Fn(u32, Vec<ProbeSpec>) -> bool + Send + Sync>,
    ) -> Option<HashMap<usize, usize>> {
        let cnt = count.min(0xFF) as u8;
        let mut specs = Vec::with_capacity(2);
        specs.push(ProbeSpec {
            size: size as u16,
            count: cnt,
        });
        if canary != 0 && size != canary {
            specs.push(ProbeSpec {
                size: canary as u16,
                count: cnt,
            });
        }
        self.request(specs, send_req).await
    }

    async fn check_dropped(
        &self,
        size: usize,
        canary: usize,
        send_req: &Arc<dyn Fn(u32, Vec<ProbeSpec>) -> bool + Send + Sync>,
    ) -> Option<bool> {
        let mut lost = 0usize;
        let mut canary_sent = 0usize;
        let mut canary_got = 0usize;
        let mut count = Self::REPEAT_COUNT as usize;
        let mut empty = 0usize;
        let mut rounds = 0usize;
        while empty < Self::ASK_ATTEMPTS && rounds < Self::ASK_ROUNDS {
            rounds += 1;
            let counts = self.ask(size, canary, count, send_req).await?;
            if *counts.get(&size).unwrap_or(&0) > 0 {
                return Some(false);
            }
            let got_canary = *counts.get(&canary).unwrap_or(&0);
            if size != canary && got_canary > 0 {
                empty = 0;
                lost += count;
                canary_sent += count;
                canary_got += got_canary.min(count);
                let loss = ((canary_sent - canary_got + 1) as f64) / ((canary_sent + 2) as f64);
                let need = (Self::DROP_DOUBT.ln() / loss.ln()).ceil() as usize;
                if lost >= need {
                    return Some(true);
                }
                count = need
                    .saturating_sub(lost)
                    .max(Self::REPEAT_COUNT as usize)
                    .min(Self::MAX_ASK);
            } else {
                empty += 1;
            }
        }
        None
    }

    async fn calibrate_once(
        &self,
        send_req: &Arc<dyn Fn(u32, Vec<ProbeSpec>) -> bool + Send + Sync>,
        log: &Arc<dyn Fn(String) + Send + Sync>,
    ) -> Option<DropWindow> {
        let mut passed: HashMap<usize, bool> = HashMap::new();
        let mut any_pass = false;
        for _ in 0..Self::ASK_ATTEMPTS {
            if any_pass {
                break;
            }
            let counts = self.run_round(&self.sizes, 0, send_req).await?;
            for &sz in &self.sizes {
                if *counts.get(&sz).unwrap_or(&0) > 0 {
                    passed.insert(sz, true);
                    any_pass = true;
                }
            }
        }
        if !any_pass {
            log(format!("calibrate: no probe response; keeping maxWire={}", self.max_wire));
            return None;
        }
        let canary = self.sizes.iter().copied().find(|sz| passed.get(sz) == Some(&true)).unwrap_or(0);
        for &sz in &self.sizes {
            if passed.get(&sz) == Some(&true) {
                continue;
            }
            let dropped = self.check_dropped(sz, canary, send_req).await?;
            passed.insert(sz, !dropped);
        }

        let n = self.sizes.len();
        let lo_idx = (0..n.saturating_sub(1)).find(|&i| {
            passed.get(&self.sizes[i]) == Some(&true) && passed.get(&self.sizes[i + 1]) != Some(&true)
        });
        let Some(lo_idx) = lo_idx else {
            log(format!(
                "calibrate: no drop window detected (all probed sizes <= {} pass)",
                self.max_wire
            ));
            return Some(DropWindow::default());
        };
        let hi_idx = ((lo_idx + 1)..n.saturating_sub(1)).find(|&j| {
            passed.get(&self.sizes[j]) != Some(&true) && passed.get(&self.sizes[j + 1]) == Some(&true)
        });

        let mut lo = self.sizes[lo_idx].max(Self::MIN_WIRE);
        let mut hi = self.sizes[lo_idx + 1];
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            if self.check_dropped(mid, canary, send_req).await? {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        let lo_edge = hi;

        let mut hi_edge = self.max_wire;
        if let Some(hi_i) = hi_idx {
            let mut rlo = self.sizes[hi_i];
            let mut rhi = self.sizes[hi_i + 1];
            while rhi - rlo > 1 {
                let mid = (rlo + rhi) / 2;
                if self.check_dropped(mid, canary, send_req).await? {
                    rlo = mid;
                } else {
                    rhi = mid;
                }
            }
            hi_edge = rlo;
        }
        if hi_edge < lo_edge {
            hi_edge = lo_edge;
        }
        log(format!(
            "calibrate: drop window wire [{},{}] maxWire={}",
            lo_edge, hi_edge, self.max_wire
        ));
        Some(DropWindow::new(lo_edge, hi_edge))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn path_estimator_ring_lookup_16384() {
        let est = PathEstimator::new();
        // Lazy allocation: no ring allocated before first send.
        assert!(est.state.lock().sent.is_empty());

        let base = Instant::now();
        let sends = 3 * PathEstimator::SEND_RING as u64;
        for c in 1..=sends {
            est.on_send(c, 1000, base + Duration::from_millis(c));
        }
        assert_eq!(est.state.lock().sent.len(), PathEstimator::SEND_RING);

        // One packet further behind than SEND_RING has been overwritten by `sends`:
        // must NOT match `sends`'s slot and must NOT clear `sends`'s record.
        let evicted = sends - PathEstimator::SEND_RING as u64;
        let evicted_rtt = est.on_ack(
            AckReport {
                ctr: evicted,
                number: evicted,
                packets: 1,
                bytes: 1000,
                recv_at_micros: (evicted + 20) * 1000,
                hold_micros: 0,
            },
            base + Duration::from_millis(evicted + 50),
        );
        assert!(
            evicted_rtt.is_none(),
            "evicted counter must not match newer packet's slot"
        );

        // Every one of the last 16384 packets has its exact send record (50ms RTT).
        let mut found = 0usize;
        let mut pkts = 1u64;
        for c in (sends - PathEstimator::SEND_RING as u64 + 1)..=sends {
            pkts += 1;
            let sample = est.on_ack(
                AckReport {
                    ctr: c,
                    number: c,
                    packets: pkts,
                    bytes: pkts * 1000,
                    recv_at_micros: (c + 20) * 1000,
                    hold_micros: 0,
                },
                base + Duration::from_millis(c + 50),
            );
            let rtt = sample.expect("recent send record must be found");
            assert!(
                (rtt - 0.050).abs() < 1e-6,
                "ctr {c}: expected 50ms RTT, got {rtt}"
            );
            found += 1;
        }
        assert_eq!(found, PathEstimator::SEND_RING);

        // Second report of the same packet must return None (set cleared to false).
        let dup = est.on_ack(
            AckReport {
                ctr: sends,
                number: sends,
                packets: pkts,
                bytes: pkts * 1000,
                recv_at_micros: (sends + 20) * 1000,
                hold_micros: 0,
            },
            base + Duration::from_millis(sends + 50),
        );
        assert!(
            dup.is_none(),
            "duplicate ACK of same counter must not yield a second RTT sample"
        );
    }

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_f64(&mut self) -> f64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            ((z >> 11) as f64) / ((1u64 << 53) as f64)
        }
    }

    #[tokio::test]
    async fn calibrator_high_loss_laplace_check_dropped() {
        let lo = 340usize;
        let hi = 560usize;
        let max_seen_count = Arc::new(AtomicUsize::new(0));

        // 1. 20% and 30% packet loss with a real [340, 560] drop window:
        //    every answered run must report the exact window, and >= 90% must answer.
        for loss in [0.20f64, 0.30f64] {
            let mut wrong = 0usize;
            let mut answered = 0usize;
            let runs = 100usize;
            for seed in 1..=(runs as u64) {
                let mut cal = SizeWindowCalibrator::new(1360);
                cal.round_timeout = Duration::ZERO;
                let cal = Arc::new(cal);
                let rng = Arc::new(Mutex::new(SplitMix64(seed * 0x1234_5678 + (loss * 100.0) as u64)));
                let cal_cb = Arc::clone(&cal);
                let mc_cb = Arc::clone(&max_seen_count);
                let send_req: Arc<dyn Fn(u32, Vec<ProbeSpec>) -> bool + Send + Sync> =
                    Arc::new(move |gen, specs| {
                        let mut r = rng.lock();
                        if r.next_f64() < loss {
                            return true; // request lost
                        }
                        for sp in specs {
                            mc_cb.fetch_max(sp.count as usize, Ordering::Relaxed);
                            for _ in 0..sp.count {
                                let sz = sp.size as usize;
                                if (sz < lo || sz > hi) && r.next_f64() >= loss {
                                    cal_cb.on_probe(gen, sz);
                                }
                            }
                        }
                        true
                    });
                let noop_log: Arc<dyn Fn(String) + Send + Sync> = Arc::new(|_| {});
                if let Some(win) = cal.calibrate_once(&send_req, &noop_log).await {
                    answered += 1;
                    if win.lo != lo || win.hi != hi {
                        wrong += 1;
                    }
                }
            }
            assert_eq!(wrong, 0, "loss {loss}: {wrong}/{answered} answers were wrong");
            assert!(
                answered >= runs * 9 / 10,
                "loss {loss}: only {answered}/{runs} runs answered"
            );
        }

        // Verify dynamic probe scaling above REPEAT_COUNT (3) up to MAX_ASK (16) occurred.
        let peak_ask = max_seen_count.load(Ordering::Relaxed);
        assert!(
            peak_ask > SizeWindowCalibrator::REPEAT_COUNT as usize
                && peak_ask <= SizeWindowCalibrator::MAX_ASK,
            "expected dynamic ask count in (3..=16], got {peak_ask}"
        );

        // 2. 20% packet loss with NO drop window: must never invent a phantom window.
        let mut invented = 0usize;
        let mut answered = 0usize;
        let runs = 100usize;
        for seed in 1..=(runs as u64) {
            let mut cal = SizeWindowCalibrator::new(1360);
            cal.round_timeout = Duration::ZERO;
            let cal = Arc::new(cal);
            let rng = Arc::new(Mutex::new(SplitMix64(seed * 0xDEAD_BEEF)));
            let cal_cb = Arc::clone(&cal);
            let send_req: Arc<dyn Fn(u32, Vec<ProbeSpec>) -> bool + Send + Sync> =
                Arc::new(move |gen, specs| {
                    let mut r = rng.lock();
                    if r.next_f64() < 0.20 {
                        return true;
                    }
                    for sp in specs {
                        for _ in 0..sp.count {
                            if r.next_f64() >= 0.20 {
                                cal_cb.on_probe(gen, sp.size as usize);
                            }
                        }
                    }
                    true
                });
            let noop_log: Arc<dyn Fn(String) + Send + Sync> = Arc::new(|_| {});
            if let Some(win) = cal.calibrate_once(&send_req, &noop_log).await {
                answered += 1;
                if win.is_active() {
                    invented += 1;
                }
            }
        }
        assert_eq!(invented, 0, "invented {invented} phantom windows at 20% loss");
        assert!(answered >= runs * 9 / 10);
    }

    #[test]
    fn choose_active_paths_matches_upstream() {
        let k = |id: u8, loss: f64, rtt_ms: f64| Cand {
            id,
            loss,
            n: 1e9,
            known: true,
            rtt: rtt_ms / 1000.0,
            dead: false,
            judged: true,
        };
        let few = |id: u8, loss: f64, rtt_ms: f64| Cand {
            id,
            loss,
            n: 200.0,
            known: true,
            rtt: rtt_ms / 1000.0,
            dead: false,
            judged: false,
        };
        let unmeas = |id: u8, dead: bool| Cand {
            id,
            loss: 0.0,
            n: 0.0,
            known: false,
            rtt: 0.050,
            dead,
            judged: false,
        };

        assert_eq!(
            PathSet::choose(&[unmeas(0, false), unmeas(1, false), unmeas(2, false)], &[0], 0),
            vec![0]
        );
        assert_eq!(
            PathSet::choose(&[unmeas(0, true), unmeas(1, false), unmeas(2, false)], &[0], 0),
            vec![1]
        );
        assert_eq!(
            PathSet::choose(&[unmeas(0, true), unmeas(1, true)], &[0], 0),
            vec![0]
        );
        assert_eq!(
            PathSet::choose(&[k(0, 0.150, 50.0), k(1, 0.155, 52.0), k(2, 0.160, 49.0)], &[0], 0),
            vec![0, 1, 2]
        );
        assert_eq!(
            PathSet::choose(&[k(0, 0.16, 50.0), k(1, 0.32, 50.0), k(2, 0.15, 50.0)], &[0, 1, 2], 0),
            vec![0, 2]
        );
        assert_eq!(
            PathSet::choose(&[k(0, 0.30, 50.0), k(1, 0.10, 50.0)], &[0], 0),
            vec![1]
        );
        assert_eq!(
            PathSet::choose(&[k(0, 0.10, 50.0), k(1, 0.145, 50.0)], &[0, 1], 0),
            vec![0, 1]
        );
        assert_eq!(
            PathSet::choose(&[k(0, 0.10, 50.0), k(1, 0.145, 50.0)], &[0], 0),
            vec![0]
        );
        assert_eq!(
            PathSet::choose(&[k(0, 0.10, 50.0), k(1, 0.16, 50.0)], &[0, 1], 0),
            vec![0]
        );
        assert_eq!(
            PathSet::choose(&[k(0, 0.10, 50.0), few(1, 0.14, 50.0)], &[0], 0),
            vec![0, 1]
        );
        assert_eq!(
            PathSet::choose(&[k(0, 0.10, 50.0), k(1, 0.14, 50.0)], &[0], 0),
            vec![0]
        );
    }

    #[test]
    fn steady_path_stays_while_active_and_switches_when_dropped() {
        let ps = PathSet::new();
        let mut cands = vec![
            Cand { id: 0, loss: 0.05, n: 1000.0, known: true, rtt: 0.230, dead: false, judged: true },
            Cand { id: 1, loss: 0.02, n: 1000.0, known: true, rtt: 0.235, dead: false, judged: true },
            Cand { id: 2, loss: 0.02, n: 1000.0, known: true, rtt: 0.221, dead: false, judged: true },
            Cand { id: 3, loss: 0.01, n: 10.0, known: false, rtt: 0.200, dead: false, judged: false },
        ];
        {
            let mut st = ps.state.lock();
            st.steady = 9;
            st.active = vec![1, 2];
            PathSet::steady_locked(&mut st, &cands);
        }
        assert_eq!(ps.pick_steady(), 2, "must pick lowest loss then shortest RTT");

        // Path 1 improves slightly, but path 2 is still active -> stays on 2.
        cands[1].loss = 0.015;
        {
            let mut st = ps.state.lock();
            st.active = vec![1, 2];
            PathSet::steady_locked(&mut st, &cands);
        }
        assert_eq!(ps.pick_steady(), 2, "must stay on steady path while active");

        // Path 2 dropped from active -> switches immediately to best active (1), no cooldown.
        {
            let mut st = ps.state.lock();
            st.active = vec![0, 1];
            PathSet::steady_locked(&mut st, &cands);
        }
        assert_eq!(ps.pick_steady(), 1, "must switch immediately once steady leaves active");
    }

    #[test]
    fn clearly_better_with_carry_limit_matches_upstream() {
        let in_use = Cand {
            id: 0,
            loss: 0.24,
            n: 5000.0,
            known: true,
            rtt: 0.100,
            dead: false,
            judged: true,
        };
        let cases = [
            (Cand { id: 1, loss: 0.195, n: 1000.0, known: true, rtt: 0.100, dead: false, judged: true }, 1u8),
            (Cand { id: 1, loss: 0.195, n: 300.0, known: true, rtt: 0.100, dead: false, judged: false }, 0u8),
            (Cand { id: 1, loss: 0.215, n: 900.0, known: true, rtt: 0.100, dead: false, judged: true }, 0u8),
            (Cand { id: 1, loss: 0.24, n: 2000.0, known: true, rtt: 0.080, dead: false, judged: true }, 1u8),
            (Cand { id: 1, loss: 0.24, n: 2000.0, known: true, rtt: 0.090, dead: false, judged: true }, 0u8),
            (Cand { id: 1, loss: 0.27, n: 2000.0, known: true, rtt: 0.060, dead: false, judged: true }, 0u8),
        ];
        for (other, want) in cases {
            assert_eq!(PathSet::choose(&[in_use, other], &[0], 1), vec![want]);
        }
    }

    #[test]
    fn path_set_idle_probes_follow_30s_interval() {
        let ps = PathSet::new();
        let ests: Vec<PathEstimator> = (0..MAX_PATHS).map(|_| PathEstimator::new()).collect();
        let t0 = Instant::now();
        ps.open_paths(2, t0);
        ps.note_data_activity(t0);

        // During busy window (t0 + 200ms), probes fire on path 1 (probe_new = 50ms) and path 0 (probe_busy = 100ms).
        let busy_t = t0 + Duration::from_millis(200);
        let due1 = ps.due_probes(&ests, busy_t);
        assert_eq!(due1, vec![0, 1]);

        // Once idle (> 2s since last data), no probes fire for < 30s (`PROBE_IDLE_S = 30s`).
        let idle_10s = busy_t + Duration::from_secs(10);
        assert!(ps.due_probes(&ests, idle_10s).is_empty());

        let idle_29s = busy_t + Duration::from_secs(29);
        assert!(ps.due_probes(&ests, idle_29s).is_empty());

        // At >= 30s since last probe, idle probes resume.
        let idle_30s = busy_t + Duration::from_secs(30);
        assert_eq!(ps.due_probes(&ests, idle_30s), vec![0, 1]);
    }
}
