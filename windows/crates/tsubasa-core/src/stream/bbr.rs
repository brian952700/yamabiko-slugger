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
    probe_rtt_until: Option<Instant>,
    probe_rtt_round: bool,

    round_min_rtt: f64,
    inflated_round: usize,

    fate: [PhaseFate; 3],
    pub loss_down: f64,
    loss_up: f64,
    pub fate_runs: usize,
    cruise_runs: usize,
    congested: bool,
}

impl StreamBBR {
    pub const PHASE_UNCOUNTED: u8 = 3;

    const HIGH_GAIN: f64 = 2.885;
    const MAX_RANDOM_LOSS: f64 = 0.30;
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
            probe_rtt_until: None,
            probe_rtt_round: false,
            round_min_rtt: 0.0,
            inflated_round: 0,
            fate: [PhaseFate::default(); 3],
            loss_down: 0.0,
            loss_up: 0.0,
            fate_runs: 0,
            cruise_runs: 0,
            congested: false,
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
            self.check_startup_queue();
            self.round_min_rtt = 0.0;
        }
        if rs.rate > 0.0 && (!rs.app_limited || rs.rate > self.bw.max_value) {
            self.bw.update(self.round, rs.rate);
            self.path_sampled = self.path_sampled || !rs.app_limited;
        }
        if rs.rtt > 0.0
            && (self.min_rtt == 0.0
                || rs.rtt <= self.min_rtt
                || now.saturating_duration_since(self.min_at).as_secs_f64() > Self::MIN_RTT_WINDOW_S)
        {
            self.min_rtt = rs.rtt;
            self.min_at = now;
        }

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
                if self.probe_rtt_until.is_none() && inflight <= Self::MIN_CWND_PACKETS * self.mss {
                    self.probe_rtt_until = Some(now + Duration::from_millis(Self::PROBE_RTT_MS));
                    self.probe_rtt_round = false;
                    self.next_round_at = delivered;
                } else if let Some(until) = self.probe_rtt_until {
                    if rs.prior_delivered >= self.next_round_at {
                        self.probe_rtt_round = true;
                    }
                    if self.probe_rtt_round && now > until {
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

        if self.mode != BbrMode::ProbeRtt
            && self.min_rtt > 0.0
            && now.saturating_duration_since(self.min_at).as_secs_f64() > Self::MIN_RTT_WINDOW_S
        {
            self.mode = BbrMode::ProbeRtt;
            self.pacing_gain = 1.0;
            self.cwnd_gain = 1.0;
            self.probe_rtt_until = None;
        }
    }

    fn check_startup_queue(&mut self) {
        if self.mode != BbrMode::Startup
            || self.filled
            || self.min_rtt <= 0.0
            || self.round_min_rtt <= 0.0
        {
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

    fn fold_fate(&mut self) {
        let min_bytes = 65536.0;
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

    pub fn loss_factor(&self) -> f64 {
        if self.fate_runs < 1 || self.congested {
            return 1.0;
        }
        let p = self.loss_down.min(Self::MAX_RANDOM_LOSS);
        1.0 / (1.0 - p)
    }

    fn check_full_pipe(&mut self, rs: RateSample) {
        if self.filled || rs.app_limited {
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
        self.cycle_idx = rand::thread_rng().gen_range(2..Self::PROBE_BW_GAINS.len());
        self.pacing_gain = Self::PROBE_BW_GAINS[self.cycle_idx];
        self.cycle_at = now;
    }

    fn advance_cycle(&mut self, now: Instant, inflight: usize) {
        let elapsed = now.saturating_duration_since(self.cycle_at).as_secs_f64() > self.min_rtt;
        if self.pacing_gain == 1.25 {
            if !elapsed || inflight < self.bdp(1.25) {
                return;
            }
        } else if self.pacing_gain == 0.75 {
            if !elapsed && inflight > self.bdp(1.0) {
                return;
            }
        } else if !elapsed {
            return;
        }
        self.cycle_idx = (self.cycle_idx + 1) % Self::PROBE_BW_GAINS.len();
        self.pacing_gain = Self::PROBE_BW_GAINS[self.cycle_idx];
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
