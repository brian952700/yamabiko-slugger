use rand::Rng;
use std::time::{Duration, Instant};

/// BBR congestion controller with HyStart++ queue exit and random-loss compensation,
/// matching `tsubasa/internal/stream/bbr.go` and `StreamBBR.swift` bit-for-bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbrMode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RateSample {
    pub rate: f64, // bytes/sec
    pub prior_delivered: u64,
    pub app_limited: bool,
    pub rtt: f64, // seconds
}

#[derive(Debug, Clone, Copy, Default)]
struct PhaseFate {
    delivered: f64,
    lost: f64,
}

#[derive(Debug, Clone, Copy, Default)]
struct MaxFilterSlot {
    round: u64,
    value: f64,
    set: bool,
}

struct MaxFilter {
    slots: [MaxFilterSlot; 10],
    max_value: f64,
}

impl MaxFilter {
    fn new() -> Self {
        Self {
            slots: [MaxFilterSlot::default(); 10],
            max_value: 0.0,
        }
    }

    fn update(&mut self, round: u64, value: f64) {
        let idx = (round % 10) as usize;
        if !self.slots[idx].set || self.slots[idx].round != round {
            self.slots[idx] = MaxFilterSlot {
                round,
                value,
                set: true,
            };
        } else if value > self.slots[idx].value {
            self.slots[idx].value = value;
        }
        let mut m = 0.0;
        for s in &self.slots {
            if s.set && round.wrapping_sub(s.round) < 10 && s.value > m {
                m = s.value;
            }
        }
        self.max_value = m;
    }

    fn reset(&mut self, round: u64, value: f64) {
        self.slots = [MaxFilterSlot::default(); 10];
        self.max_value = 0.0;
        self.update(round, value);
    }
}

pub struct StreamBBR {
    mss: usize,
    init_cwnd: usize,

    pub mode: BbrMode,
    pacing_gain: f64,
    cwnd_gain: f64,

    bw: MaxFilter,
    pub min_rtt: f64,
    min_at: Instant,

    pub round: u64,
    next_round_at: u64,
    full_bw: f64,
    full_bw_rounds: usize,
    pub filled: bool,
    path_sampled: bool,
    cycle_idx: usize,
    cycle_at: Instant,
    probe_start_bw: f64,
    probe_streak: usize,
    probe_lost: f64,
    probe_rtt_until: Option<Instant>,
    probe_rtt_from: u64,

    round_min_rtt: f64,
    last_round_min_rtt: f64,
    inflated_round: usize,
    pub hold: bool,

    fate: [PhaseFate; 3],
    pub loss_down: f64,
    loss_up: f64,
    pub fate_runs: usize,
    cruise_runs: usize,
    congested: bool,

    round_fate: PhaseFate,
    round_at: Option<Instant>,
    last_round: f64,
    prev_round: f64,
    loss_rounds: usize,
}

impl StreamBBR {
    pub const PHASE_UNCOUNTED: u8 = 3;

    const HIGH_GAIN: f64 = 2.885;
    const MAX_RANDOM_LOSS: f64 = 0.40;
    const LOSS_ROUND_PACKETS: usize = 32;
    const LOSS_ROUNDS_OVER: usize = 2;
    const ALIKE_SHARE: f64 = 0.6;
    const STARTUP_QUEUE_RTT: f64 = 1.25;
    const CSS_GAIN: f64 = 1.0 + (2.885 - 1.0) / 4.0;
    const STARTUP_QUEUE_ROUNDS: usize = 3;
    const MIN_RTT_WINDOW_S: f64 = 10.0;
    const PROBE_RTT_MS: u64 = 200;
    const MIN_CWND_PACKETS: usize = 4;
    const INIT_CWND_PACKETS: usize = 32;
    const PROBE_BW_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

    pub fn new(mss: usize, now: Instant) -> Self {
        let clamped_mss = mss.max(256);
        let init_cwnd = Self::INIT_CWND_PACKETS * clamped_mss;
        Self {
            mss: clamped_mss,
            init_cwnd,
            mode: BbrMode::Startup,
            pacing_gain: Self::HIGH_GAIN,
            cwnd_gain: Self::HIGH_GAIN,
            bw: MaxFilter::new(),
            min_rtt: 0.0,
            min_at: now,
            round: 0,
            next_round_at: 0,
            full_bw: 0.0,
            full_bw_rounds: 0,
            filled: false,
            path_sampled: false,
            cycle_idx: 2,
            cycle_at: now,
            probe_start_bw: 0.0,
            probe_streak: 0,
            probe_lost: 0.0,
            probe_rtt_until: None,
            probe_rtt_from: 0,
            round_min_rtt: 0.0,
            last_round_min_rtt: 0.0,
            inflated_round: 0,
            hold: false,
            fate: [PhaseFate::default(); 3],
            loss_down: 0.0,
            loss_up: 0.0,
            fate_runs: 0,
            cruise_runs: 0,
            congested: false,
            round_fate: PhaseFate::default(),
            round_at: None,
            last_round: 0.0,
            prev_round: 0.0,
            loss_rounds: 0,
        }
    }

    #[inline]
    pub fn bandwidth(&self) -> f64 {
        self.bw.max_value
    }

    fn enter_startup(&mut self) {
        self.mode = BbrMode::Startup;
        self.pacing_gain = Self::HIGH_GAIN;
        self.cwnd_gain = Self::HIGH_GAIN;
    }

    pub fn on_ack(&mut self, now: Instant, delivered: u64, rs: RateSample, inflight: usize) {
        if rs.rtt > 0.0 && (self.round_min_rtt == 0.0 || rs.rtt < self.round_min_rtt) {
            self.round_min_rtt = rs.rtt;
        }
        if rs.prior_delivered >= self.next_round_at {
            self.round = self.round.wrapping_add(1);
            self.next_round_at = delivered;
            self.check_full_pipe(rs);
            self.check_startup_queue(rs, self.round_fate.delivered);
            self.last_round_min_rtt = self.round_min_rtt;
            self.round_min_rtt = 0.0;
            let f = self.round_fate;
            self.prev_round = self.last_round;
            self.last_round = 0.0;
            if let Some(round_at) = self.round_at {
                let d = now.saturating_duration_since(round_at).as_secs_f64();
                if d > 0.0 {
                    self.last_round = f.delivered / d;
                }
            }
            if f.delivered + f.lost >= (Self::LOSS_ROUND_PACKETS * self.mss) as f64
                && f.lost > f.delivered
            {
                self.loss_rounds += 1;
            } else {
                self.loss_rounds = 0;
            }
            self.round_fate = PhaseFate::default();
            self.round_at = Some(now);
            self.overrun();
        }
        if rs.rate > 0.0 && (!rs.app_limited || rs.rate > self.bw.max_value) {
            self.bw.update(self.round, rs.rate);
            self.path_sampled = self.path_sampled || !rs.app_limited;
        }
        let prev_min_rtt = self.min_rtt;
        let min_rtt_expired = self.min_rtt > 0.0
            && now.saturating_duration_since(self.min_at).as_secs_f64() > Self::MIN_RTT_WINDOW_S;
        if rs.rtt > 0.0 && (self.min_rtt == 0.0 || rs.rtt <= self.min_rtt || min_rtt_expired) {
            self.min_rtt = rs.rtt;
            self.min_at = now;
        }

        let was_probe_rtt = self.mode == BbrMode::ProbeRtt;
        match self.mode {
            BbrMode::Startup => {
                if self.filled {
                    self.mode = BbrMode::Drain;
                    self.pacing_gain = 1.0 / Self::HIGH_GAIN;
                    self.cwnd_gain = Self::HIGH_GAIN;
                }
            }
            BbrMode::Drain => {
                if inflight <= self.bdp(1.0) {
                    self.enter_probe_bw(now);
                }
            }
            BbrMode::ProbeBw => {
                self.advance_cycle(now, inflight);
            }
            BbrMode::ProbeRtt => {
                if self.probe_rtt_until.is_none() && inflight <= self.cwnd() {
                    self.probe_rtt_until = Some(now + Duration::from_millis(Self::PROBE_RTT_MS));
                    self.probe_rtt_from = self.round;
                } else if let Some(until) = self.probe_rtt_until {
                    if self.round > self.probe_rtt_from && now >= until {
                        self.min_at = now;
                        if self.filled {
                            self.enter_probe_bw(now);
                        } else {
                            self.enter_startup();
                        }
                    }
                }
            }
        }

        if !was_probe_rtt
            && self.mode != BbrMode::ProbeRtt
            && min_rtt_expired
            && (rs.rtt == 0.0 || rs.rtt > prev_min_rtt)
        {
            self.mode = BbrMode::ProbeRtt;
            self.pacing_gain = 1.0;
            self.cwnd_gain = 1.0;
            self.probe_rtt_until = None;
        }
    }

    fn check_startup_queue(&mut self, rs: RateSample, round_delivered: f64) {
        if self.mode != BbrMode::Startup
            || self.filled
            || self.hold
            || self.min_rtt <= 0.0
            || self.round_min_rtt <= 0.0
        {
            return;
        }
        if rs.app_limited || round_delivered < (Self::MIN_CWND_PACKETS * self.mss) as f64 {
            self.inflated_round = 0;
            self.pacing_gain = Self::HIGH_GAIN;
            return;
        }
        let limit = self.min_rtt * Self::STARTUP_QUEUE_RTT + 0.002;
        if self.round_min_rtt > limit {
            self.inflated_round += 1;
        } else {
            self.inflated_round = 0;
        }
        if self.inflated_round >= Self::STARTUP_QUEUE_ROUNDS {
            self.filled = true;
        } else if self.inflated_round > 0 {
            self.pacing_gain = Self::CSS_GAIN;
        } else {
            self.pacing_gain = Self::HIGH_GAIN;
        }
    }

    pub fn phase(&self, app_limited: bool) -> u8 {
        if app_limited {
            return 0;
        }
        if self.mode == BbrMode::Drain {
            return 0;
        }
        if self.mode != BbrMode::ProbeBw {
            return Self::PHASE_UNCOUNTED;
        }
        if self.pacing_gain < 1.0 {
            return 0;
        }
        if self.pacing_gain > 1.0 {
            return 2;
        }
        1
    }

    pub fn fate_of(&mut self, phase: u8, bytes: usize, lost: bool) {
        if lost {
            self.round_fate.lost += bytes as f64;
            self.probe_lost += bytes as f64;
        } else {
            self.round_fate.delivered += bytes as f64;
        }
        if phase > 2 {
            return;
        }
        let idx = phase as usize;
        if lost {
            self.fate[idx].lost += bytes as f64;
        } else {
            self.fate[idx].delivered += bytes as f64;
        }
        self.fold_fate();
    }

    /// Rolls back a spurious loss declaration once a delayed packet arrives out-of-order,
    /// preventing jitter-induced false losses from locking `congested = true` or aborting probes.
    pub fn undo_lost(&mut self, phase: u8, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let b = bytes as f64;
        let round_undo = self.round_fate.lost.min(b);
        self.round_fate.lost -= round_undo;
        self.round_fate.delivered += round_undo;
        self.probe_lost = (self.probe_lost - b).max(0.0);
        if phase > 2 {
            return;
        }
        let idx = phase as usize;
        let bucket_undo = self.fate[idx].lost.min(b);
        self.fate[idx].lost -= bucket_undo;
        self.fate[idx].delivered += bucket_undo;
        let rem = b - bucket_undo;
        if rem > 0.0 {
            let min_bytes = (self.bdp(1.0) / 2).clamp(65536, 512 * 1024) as f64;
            if phase == 0 && self.fate_runs > 0 {
                let scale = if self.fate_runs == 1 { 1.0 } else { 0.25 };
                self.loss_down = (self.loss_down - (rem / min_bytes) * scale).max(0.0);
            } else if phase == 1 && self.cruise_runs > 0 {
                let scale = if self.cruise_runs == 1 { 1.0 } else { 0.25 };
                self.loss_up = (self.loss_up - (rem / min_bytes) * scale).max(0.0);
            }
        }
        self.congested = self.cruise_runs > 0
            && self.fate_runs > 0
            && self.loss_up > self.loss_down + (0.02_f64).max(self.loss_down / 2.0);
    }

    fn fold_fate(&mut self) {
        let min_bytes = (self.bdp(1.0) / 2).clamp(65536, 512 * 1024) as f64;
        let d = self.fate[0];
        if d.delivered + d.lost >= min_bytes {
            let ld = d.lost / (d.delivered + d.lost);
            if self.fate_runs == 0 {
                self.loss_down = ld;
            } else {
                self.loss_down += (ld - self.loss_down) / 4.0;
            }
            self.fate_runs += 1;
            self.fate[0] = PhaseFate::default();
        }
        let u = self.fate[1];
        if u.delivered + u.lost >= min_bytes {
            let lu = u.lost / (u.delivered + u.lost);
            if self.cruise_runs == 0 {
                self.loss_up = lu;
            } else {
                self.loss_up += (lu - self.loss_up) / 4.0;
            }
            self.cruise_runs += 1;
            self.fate[1] = PhaseFate::default();
        }
        self.fate[2] = PhaseFate::default();
        self.congested = self.cruise_runs > 0
            && self.fate_runs > 0
            && self.loss_up > self.loss_down + (0.02_f64).max(self.loss_down / 2.0);
    }

    fn overrun(&mut self) {
        if self.mode != BbrMode::Startup
            || self.hold
            || self.loss_rounds < Self::LOSS_ROUNDS_OVER
        {
            return;
        }
        let hi = self.last_round.max(self.prev_round);
        let lo = self.last_round.min(self.prev_round);
        if lo <= 0.0 || lo < Self::ALIKE_SHARE * hi {
            return;
        }
        if hi < self.bw.max_value {
            self.bw.reset(self.round, hi);
        }
        self.filled = true;
    }

    pub fn loss_factor(&self) -> f64 {
        if self.fate_runs < 1 || self.congested {
            return 1.0;
        }
        let p = self.loss_down.min(Self::MAX_RANDOM_LOSS);
        1.0 / (1.0 - p)
    }

    fn check_full_pipe(&mut self, rs: RateSample) {
        if self.filled || self.hold || rs.app_limited {
            return;
        }
        let cur = self.bw.max_value;
        if cur >= self.full_bw * 1.25 {
            self.full_bw = cur;
            self.full_bw_rounds = 0;
            return;
        }
        self.full_bw_rounds += 1;
        if self.full_bw_rounds >= 3 {
            self.filled = true;
        }
    }

    fn enter_probe_bw(&mut self, now: Instant) {
        self.mode = BbrMode::ProbeBw;
        self.cwnd_gain = 2.0;
        self.cycle_idx = rand::thread_rng().gen_range(5..Self::PROBE_BW_GAINS.len());
        self.pacing_gain = Self::PROBE_BW_GAINS[self.cycle_idx];
        self.probe_start_bw = 0.0;
        self.probe_streak = 0;
        self.probe_lost = 0.0;
        self.cycle_at = now;
    }

    fn advance_cycle(&mut self, now: Instant, inflight: usize) {
        let elapsed = now.saturating_duration_since(self.cycle_at).as_secs_f64() > self.min_rtt;
        if self.pacing_gain > 1.0 {
            if !elapsed || inflight < self.bdp(self.pacing_gain) {
                return;
            }
            let eff_round_min_rtt = if self.round_min_rtt > 0.0 {
                self.round_min_rtt
            } else {
                self.last_round_min_rtt
            };
            let queue_ok = self.min_rtt <= 0.0
                || eff_round_min_rtt <= 0.0
                || eff_round_min_rtt <= self.min_rtt * Self::STARTUP_QUEUE_RTT + 0.002;
            let loss_ok = self.probe_lost <= 0.0 && self.round_fate.lost <= 0.0;
            if !self.congested
                && queue_ok
                && loss_ok
                && self.probe_start_bw > 0.0
                && self.bw.max_value >= self.probe_start_bw * 1.15
                && self.probe_streak < 3
            {
                self.probe_streak += 1;
                self.probe_start_bw = self.bw.max_value;
                self.probe_lost = 0.0;
                self.pacing_gain = 1.25;
                self.cwnd_gain = 2.0;
                self.cycle_at = now;
                return;
            }
            self.probe_streak = 0;
            self.probe_start_bw = 0.0;
            self.probe_lost = 0.0;
            self.cwnd_gain = 2.0;
        } else if self.pacing_gain < 1.0 {
            if !elapsed && inflight > self.bdp(1.0) {
                return;
            }
        } else if !elapsed {
            return;
        }
        self.cycle_idx = (self.cycle_idx + 1) % Self::PROBE_BW_GAINS.len();
        self.pacing_gain = Self::PROBE_BW_GAINS[self.cycle_idx];
        self.cwnd_gain = 2.0;
        if self.cycle_idx == 0 {
            self.probe_start_bw = self.bw.max_value;
            self.probe_streak = 0;
            self.probe_lost = 0.0;
        }
        self.cycle_at = now;
    }

    pub fn bdp(&self, gain: f64) -> usize {
        let cur_bw = self.bw.max_value;
        if cur_bw <= 0.0 || self.min_rtt <= 0.0 {
            return self.init_cwnd;
        }
        (gain * cur_bw * self.min_rtt).max(0.0) as usize
    }

    pub fn cwnd(&self) -> usize {
        if self.mode == BbrMode::ProbeRtt {
            return (Self::MIN_CWND_PACKETS * self.mss).max(self.bdp(0.5));
        }
        let mut w = ((self.bdp(self.cwnd_gain) as f64) * self.loss_factor()).max(0.0) as usize
            + 3 * self.mss;
        if self.bw.max_value <= 0.0 || (!self.path_sampled && w < self.init_cwnd) {
            w = self.init_cwnd;
        }
        w.max(Self::MIN_CWND_PACKETS * self.mss)
    }

    pub fn pacing_rate(&self, srtt: f64) -> f64 {
        let rtt = if srtt > 0.0 { srtt } else { 0.100 };
        let mut floor = ((Self::MIN_CWND_PACKETS * self.mss) as f64) / rtt;
        let initial = self.pacing_gain * (self.init_cwnd as f64) / rtt;
        let cur_bw = self.bw.max_value;
        if cur_bw > 0.0 {
            if !self.filled {
                floor = floor.max(initial);
            }
            return (self.pacing_gain * cur_bw * self.loss_factor()).max(floor);
        }
        initial.max(floor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn near(got: f64, want: f64) -> bool {
        got > 0.99 * want && got < 1.01 * want
    }

    fn feed_rounds(
        b: &mut StreamBBR,
        now: &mut Instant,
        delivered: &mut u64,
        n: usize,
        rate: f64,
        lost_pct: usize,
    ) {
        let pkt = 1200usize;
        for _ in 0..n {
            let prior = *delivered;
            let acked = ((rate / 10.0) / (pkt as f64)) as usize;
            let gone = acked * lost_pct / (100 - lost_pct).max(1);
            let step = Duration::from_nanos((100_000_000u64) / (acked.max(1) as u64));
            for i in 0..acked {
                b.fate_of(StreamBBR::PHASE_UNCOUNTED, pkt, false);
                *delivered += pkt as u64;
                *now += step;
                b.on_ack(
                    *now,
                    *delivered,
                    RateSample {
                        rate,
                        prior_delivered: prior,
                        app_limited: false,
                        rtt: 0.100,
                    },
                    50 * pkt,
                );
                if i == 0 {
                    for _ in 0..gone {
                        b.fate_of(StreamBBR::PHASE_UNCOUNTED, pkt, true);
                    }
                }
            }
        }
    }

    #[test]
    fn probe_rtt_exits_for_sender_with_data() {
        let t0 = Instant::now();
        let mut b = StreamBBR::new(1200, t0);
        b.filled = true;
        b.enter_probe_bw(t0);
        b.min_rtt = 0.200;
        b.bw.update(b.round, 5e6);

        // Advance > 10s without refreshing min_rtt so BBR enters ProbeRtt.
        let mut now = t0 + Duration::from_secs(11);
        let mut delivered = 1u64 << 20;
        let bdp = b.bdp(1.0);
        b.on_ack(
            now,
            delivered,
            RateSample {
                rate: 5e6,
                prior_delivered: delivered - 1200,
                app_limited: false,
                rtt: 0.0,
            },
            bdp,
        );
        assert_eq!(b.mode, BbrMode::ProbeRtt);
        let half = b.cwnd();
        assert_eq!(half, (0.5 * 5e6 * 0.200) as usize);
        assert!(half > StreamBBR::MIN_CWND_PACKETS * 1200);

        // Keep ProbeRTT's full window (half BDP) in flight for up to 600ms.
        for _ in 0..60 {
            if b.mode != BbrMode::ProbeRtt {
                break;
            }
            now += Duration::from_millis(10);
            let prior = delivered;
            delivered += 25_000;
            b.on_ack(
                now,
                delivered,
                RateSample {
                    rate: 2.5e6,
                    prior_delivered: prior,
                    app_limited: false,
                    rtt: 0.200,
                },
                half,
            );
        }
        assert_eq!(
            b.mode,
            BbrMode::ProbeBw,
            "ProbeRTT must exit back to ProbeBw when inflight == cwnd()"
        );
    }

    #[test]
    fn probe_rtt_enters_and_exits_with_positive_rtt_after_window_expiry() {
        let t0 = Instant::now();
        let mut b = StreamBBR::new(1200, t0);
        b.filled = true;
        b.enter_probe_bw(t0);
        b.min_rtt = 0.200;
        b.bw.update(b.round, 5e6);

        // Advance > 10s with a positive inflated RTT (0.240s > 0.200s):
        // min_rtt_expired must be captured before min_at refresh so ProbeRtt triggers.
        let mut now = t0 + Duration::from_secs(11);
        let mut delivered = 1u64 << 20;
        let bdp = b.bdp(1.0);
        b.on_ack(
            now,
            delivered,
            RateSample {
                rate: 5e6,
                prior_delivered: delivered - 1200,
                app_limited: false,
                rtt: 0.240,
            },
            bdp,
        );
        assert_eq!(
            b.mode,
            BbrMode::ProbeRtt,
            "ProbeRtt must trigger after >10s even when rs.rtt > 0"
        );

        // Track live b.cwnd() because discovering the lower 0.200s RTT shrinks half-BDP from 600KB -> 500KB.
        for _ in 0..60 {
            if b.mode != BbrMode::ProbeRtt {
                break;
            }
            now += Duration::from_millis(10);
            let prior = delivered;
            delivered += 25_000;
            let live_cwnd = b.cwnd();
            b.on_ack(
                now,
                delivered,
                RateSample {
                    rate: 2.5e6,
                    prior_delivered: prior,
                    app_limited: false,
                    rtt: 0.200,
                },
                live_cwnd,
            );
        }
        assert_eq!(
            b.mode,
            BbrMode::ProbeBw,
            "ProbeRtt must exit cleanly back to ProbeBw after 200ms + 1 round"
        );
        assert!(near(b.min_rtt, 0.200));

        // A lower RTT arriving right after >10s should refresh min_rtt without entering ProbeRtt.
        now += Duration::from_secs(11);
        b.on_ack(
            now,
            delivered,
            RateSample {
                rate: 5e6,
                prior_delivered: delivered - 1200,
                app_limited: false,
                rtt: 0.190,
            },
            b.bdp(1.0),
        );
        assert_eq!(b.mode, BbrMode::ProbeBw);
        assert!(near(b.min_rtt, 0.190));
    }

    #[test]
    fn startup_overrun_resets_bandwidth_on_policer() {
        let start = || {
            let t0 = Instant::now();
            let mut b = StreamBBR::new(1200, t0);
            let mut now = t0;
            let mut delivered = 0u64;
            feed_rounds(&mut b, &mut now, &mut delivered, 1, 10e6, 0);
            feed_rounds(&mut b, &mut now, &mut delivered, 1, 20e6, 0);
            feed_rounds(&mut b, &mut now, &mut delivered, 1, 40e6, 60);
            (b, now, delivered)
        };

        // 1. Two alike heavy-loss rounds after the burst end startup and reset bw to ~9e6.
        let (mut b, mut now, mut delivered) = start();
        feed_rounds(&mut b, &mut now, &mut delivered, 2, 9e6, 60);
        assert!(
            !b.filled && near(b.bandwidth(), 40e6),
            "burst-end round paired with 9e6 should not trigger overrun yet (filled={}, bw={})",
            b.filled,
            b.bandwidth()
        );
        feed_rounds(&mut b, &mut now, &mut delivered, 1, 9e6, 60);
        assert!(
            b.filled && near(b.bandwidth(), 9e6),
            "two consecutive alike >50% loss rounds should end startup at ~9e6 (filled={}, bw={})",
            b.filled,
            b.bandwidth()
        );

        // 2. Doubling deliveries under 60% random loss must NOT trigger overrun.
        let (mut b, mut now, mut delivered) = start();
        for rate in [80e6, 160e6, 320e6, 640e6] {
            feed_rounds(&mut b, &mut now, &mut delivered, 1, rate, 60);
        }
        assert!(!b.filled, "random loss with doubling deliveries must stay in startup");

        // 3. Low-loss round between heavy-loss rounds resets streak.
        let (mut b, mut now, mut delivered) = start();
        feed_rounds(&mut b, &mut now, &mut delivered, 1, 9e6, 60);
        feed_rounds(&mut b, &mut now, &mut delivered, 1, 9e6, 5);
        feed_rounds(&mut b, &mut now, &mut delivered, 2, 9e6, 60);
        assert!(near(b.bandwidth(), 40e6));

        // 4. Tiny rounds (< 32 packets) must NOT trigger overrun.
        let (mut b, mut now, mut delivered) = start();
        for _ in 0..5 {
            let prior = delivered;
            for _ in 0..3 {
                b.fate_of(StreamBBR::PHASE_UNCOUNTED, 1200, false);
                delivered += 1200;
                now += Duration::from_millis(1);
                b.on_ack(
                    now,
                    delivered,
                    RateSample {
                        rate: 9e6,
                        prior_delivered: prior,
                        app_limited: false,
                        rtt: 0.100,
                    },
                    50 * 1200,
                );
            }
            for _ in 0..9 {
                b.fate_of(StreamBBR::PHASE_UNCOUNTED, 1200, true);
            }
        }
        assert!(near(b.bandwidth(), 40e6));

        // 5. hold = true suppresses overrun.
        let (mut b, mut now, mut delivered) = start();
        b.hold = true;
        feed_rounds(&mut b, &mut now, &mut delivered, 4, 9e6, 60);
        assert!(!b.filled && near(b.bandwidth(), 40e6));

        // 6. ProbeBw does not reset bandwidth on loss rounds.
        let t0 = Instant::now();
        let mut p = StreamBBR::new(1200, t0);
        p.filled = true;
        p.enter_probe_bw(t0);
        p.min_rtt = 0.100;
        p.bw.update(p.round, 40e6);
        let mut tm = t0;
        let mut dl = 0u64;
        feed_rounds(&mut p, &mut tm, &mut dl, 6, 9e6, 60);
        assert!(near(p.bandwidth(), 40e6));
    }

    #[test]
    fn startup_ignores_app_limited_and_tiny_round_jitter() {
        let t0 = Instant::now();
        let mut b = StreamBBR::new(1200, t0);
        let mut now = t0;
        let mut delivered = 0u64;
        b.fate_of(StreamBBR::PHASE_UNCOUNTED, 1200, false);
        delivered += 1200;
        now += Duration::from_millis(100);
        b.on_ack(
            now,
            delivered,
            RateSample {
                rate: 12_000.0,
                prior_delivered: 0,
                app_limited: true,
                rtt: 0.100,
            },
            0,
        );
        for _ in 0..5 {
            let prior = delivered;
            b.fate_of(StreamBBR::PHASE_UNCOUNTED, 35, false);
            delivered += 35;
            now += Duration::from_millis(250);
            b.on_ack(
                now,
                delivered,
                RateSample {
                    rate: 140.0,
                    prior_delivered: prior,
                    app_limited: true,
                    rtt: 0.250,
                },
                35,
            );
        }
        assert!(!b.filled, "app-limited jitter must not end startup");
        assert_eq!(b.mode, BbrMode::Startup);
    }

    #[test]
    fn probe_up_tightened_caps_and_loss_guard_plus_undo_lost() {
        let t0 = Instant::now();
        let mut b = StreamBBR::new(1200, t0);
        let mut now = t0;
        let mut delivered = 0u64;
        let mut bw = 5_000_000.0;

        for _ in 0..8 {
            now += Duration::from_millis(50);
            let prior = delivered;
            delivered += 250_000;
            b.on_ack(
                now,
                delivered,
                RateSample {
                    rate: bw,
                    prior_delivered: prior,
                    app_limited: false,
                    rtt: 0.050,
                },
                200_000,
            );
        }
        assert!(b.filled);
        assert_eq!(b.mode, BbrMode::ProbeBw);

        // Advance through initial cruise (cycle_idx 5..7) until PROBE_UP (1.25x)
        let mut guard = 0;
        while b.pacing_gain <= 1.0 && guard < 10 {
            now += Duration::from_millis(60);
            let prior = delivered;
            delivered += 250_000;
            b.on_ack(
                now,
                delivered,
                RateSample {
                    rate: bw,
                    prior_delivered: prior,
                    app_limited: false,
                    rtt: 0.050,
                },
                (bw * 0.050) as usize,
            );
            guard += 1;
        }
        assert!((b.pacing_gain - 1.25).abs() < 1e-9);
        assert!((b.cwnd_gain - 2.0).abs() < 1e-9);

        // Growing BW with zero loss and flat RTT: caps at 1.25x / 2.0x and exits to 0.75x after 3 extensions.
        let mut probe_up_steps = 0;
        for _ in 0..8 {
            bw *= 1.25;
            now += Duration::from_millis(60);
            let prior = delivered;
            delivered += (bw * 0.060) as u64;
            b.on_ack(
                now,
                delivered,
                RateSample {
                    rate: bw,
                    prior_delivered: prior,
                    app_limited: false,
                    rtt: 0.050,
                },
                (bw * 0.050 * 2.0) as usize,
            );
            assert!(b.pacing_gain <= 1.25 + 1e-9, "pacing_gain overshoot: {}", b.pacing_gain);
            assert!(b.cwnd_gain <= 2.0 + 1e-9, "cwnd_gain overshoot: {}", b.cwnd_gain);
            if b.pacing_gain > 1.0 {
                probe_up_steps += 1;
            } else {
                break;
            }
        }
        assert_eq!(probe_up_steps, 3, "expected exactly 3 streak extensions before draining");
        assert!((b.pacing_gain - 0.75).abs() < 1e-9);

        // Loss guard: any round loss aborts PROBE_UP immediately even when BW jumps >= 15%.
        guard = 0;
        while b.pacing_gain <= 1.0 && guard < 12 {
            now += Duration::from_millis(60);
            let prior = delivered;
            delivered += (bw * 0.060) as u64;
            b.on_ack(
                now,
                delivered,
                RateSample {
                    rate: bw,
                    prior_delivered: prior,
                    app_limited: false,
                    rtt: 0.050,
                },
                (bw * 0.050) as usize,
            );
            guard += 1;
        }
        assert!((b.pacing_gain - 1.25).abs() < 1e-9);
        b.fate_of(1, 1200, true);
        bw *= 1.30;
        now += Duration::from_millis(60);
        let prior = delivered;
        delivered += (bw * 0.060) as u64;
        b.on_ack(
            now,
            delivered,
            RateSample {
                rate: bw,
                prior_delivered: prior,
                app_limited: false,
                rtt: 0.050,
            },
            (bw * 0.050 * 2.0) as usize,
        );
        assert!((b.pacing_gain - 0.75).abs() < 1e-9, "loss during probe must drain immediately");

        // undo_lost rolls back spurious losses and clears false congested lock.
        let mut b2 = StreamBBR::new(1200, now);
        b2.fate_of(0, 70_000, false);
        assert!(!b2.congested);
        for _ in 0..10 {
            b2.fate_of(1, 1200, true);
        }
        b2.fate_of(1, 60_000, false);
        assert!(b2.congested);
        for _ in 0..10 {
            b2.undo_lost(1, 1200);
        }
        assert!(!b2.congested, "undo_lost must clear false congested lock");
    }
}
