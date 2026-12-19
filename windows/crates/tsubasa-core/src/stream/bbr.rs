use rand::Rng;
use std::time::{Duration, Instant};

/// RFC 9959 Careful Resume path hint (`tsubasa/internal/stream/resume.go`).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct StreamResume {
    pub bandwidth_bps: f64,
    pub min_rtt_s: f64,
    pub loss: f64,
    pub seen: f64,
}

/// BBR congestion controller with HyStart++ queue exit, uncapped random-loss compensation,
/// policer `knee` detection (`judge_cycle`), `probe_rtt_min`, Careful Resume, and 5G slow-start
/// anti-jitter guard (`tsubasa/internal/stream/bbr.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbrMode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

impl BbrMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Drain => "drain",
            Self::ProbeBw => "probe-bw",
            Self::ProbeRtt => "probe-rtt",
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RateSample {
    pub rate: f64, // bytes/sec
    pub prior_delivered: u64,
    pub app_limited: bool,
    pub rtt: f64, // seconds
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PhaseFate {
    pub delivered: f64,
    pub lost: f64,
}

#[derive(Debug, Clone, Copy, Default)]
struct CycleFate {
    n: u64,
    id: u8,
    full: bool,
    cruise: f64, // seconds
    fate: [PhaseFate; 3],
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
    pub mss: usize,
    pub init_cwnd: usize,

    pub mode: BbrMode,
    pub pacing_gain: f64,
    pub cwnd_gain: f64,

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
    probe_rtt_from: u64,
    probe_rtt_min: f64,

    round_min_rtt: f64,
    inflated_round: usize,
    pub hold: bool,
    pub ceiling: f64,

    fate: [PhaseFate; 3],
    pub loss_down: f64,
    pub loss_up: f64,
    pub fate_runs: usize,
    pub cruise_runs: usize,
    pub congested: bool,

    // Policer / limiter knee tracking (`judge_cycle`)
    pub knee: f64,
    knee_step: f64,
    raised: bool,
    knee_wait: usize,
    knee_clean: usize,
    fruitless: usize,
    cycles: u64,
    since: u64,
    skip: bool,
    cyc: [CycleFate; 4],
    sum: [PhaseFate; 3],
    sum_cruise: f64,

    // Startup policer overrun tracking
    round_fate: PhaseFate,
    round_at: Option<Instant>,
    last_round: f64,
    prev_round: f64,
    loss_rounds: usize,
}

impl StreamBBR {
    pub const PHASE_UNCOUNTED: u8 = 3;
    pub const CR_PHASE: u8 = 4;
    pub const CR_RETREAT_SHARE: f64 = 0.5;
    pub const CR_CEILING: f64 = 0.9;

    pub const HIGH_GAIN: f64 = 2.885;
    pub const MIN_CWND_PACKETS: usize = 4;
    pub const INIT_CWND_PACKETS: usize = 32;

    const LOSS_ROUND_PACKETS: usize = 32;
    const LOSS_ROUNDS_OVER: usize = 2;
    const ALIKE_SHARE: f64 = 0.6;
    const STARTUP_QUEUE_RTT: f64 = 1.25;
    const CSS_GAIN: f64 = 1.0 + (2.885 - 1.0) / 4.0;
    const STARTUP_QUEUE_ROUNDS: usize = 3;
    const MIN_RTT_WINDOW_S: f64 = 10.0;
    const PROBE_RTT_MS: u64 = 200;
    const KNEE_PACKETS: f64 = 30.0;
    const FOLD_MIN_BYTES: f64 = (64 << 10) as f64;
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
            probe_rtt_from: 0,
            probe_rtt_min: 0.0,
            round_min_rtt: 0.0,
            inflated_round: 0,
            hold: false,
            ceiling: 0.0,
            fate: [PhaseFate::default(); 3],
            loss_down: 0.0,
            loss_up: 0.0,
            fate_runs: 0,
            cruise_runs: 0,
            congested: false,
            knee: 0.0,
            knee_step: 0.0,
            raised: false,
            knee_wait: 0,
            knee_clean: 0,
            fruitless: 0,
            cycles: 0,
            since: 0,
            skip: false,
            cyc: [CycleFate::default(); 4],
            sum: [PhaseFate::default(); 3],
            sum_cruise: 0.0,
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
            let mut rate = rs.rate;
            if self.knee > 0.0 && rate > self.knee {
                rate = self.knee;
            }
            self.bw.update(self.round, rate);
            self.path_sampled = self.path_sampled || !rs.app_limited;
        }

        let stale = self.min_rtt > 0.0
            && now.saturating_duration_since(self.min_at).as_secs_f64() > Self::MIN_RTT_WINDOW_S;
        if rs.rtt > 0.0 {
            if self.min_rtt == 0.0
                || rs.rtt <= self.min_rtt
                || (stale && rs.app_limited && self.mode != BbrMode::ProbeRtt)
            {
                self.min_rtt = rs.rtt;
                self.min_at = now;
            }
            if self.mode == BbrMode::ProbeRtt
                && self.probe_rtt_until.is_some()
                && (self.probe_rtt_min == 0.0 || rs.rtt < self.probe_rtt_min)
            {
                self.probe_rtt_min = rs.rtt;
            }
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
                if self.probe_rtt_until.is_none() && inflight <= self.cwnd() {
                    self.probe_rtt_until = Some(now + Duration::from_millis(Self::PROBE_RTT_MS));
                    self.probe_rtt_from = self.round;
                } else if let Some(until) = self.probe_rtt_until {
                    if self.round > self.probe_rtt_from && now > until {
                        if self.probe_rtt_min > 0.0 {
                            self.min_rtt = self.probe_rtt_min;
                        }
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
            self.probe_rtt_min = 0.0;
        }
    }

    /// HyStart++ queue exit with preserved `!rs.app_limited && round_delivered >= 4 * mss`
    /// 5G cellular slow-start anti-jitter guard.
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

    pub fn fate_of(&mut self, phase: u8, delivered: f64, lost: f64) {
        self.round_fate.lost += lost;
        self.round_fate.delivered += delivered;
        if phase > 2 {
            return;
        }
        let idx = phase as usize;
        self.fate[idx].lost += lost;
        self.fate[idx].delivered += delivered;
        self.fold_fate();
    }

    fn fold_fate(&mut self) {
        let d = self.fate[0];
        if d.delivered + d.lost >= Self::FOLD_MIN_BYTES {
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
        if u.delivered + u.lost >= Self::FOLD_MIN_BYTES {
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

    pub fn cycle_id(&mut self, app_limited: bool) -> u8 {
        if self.mode != BbrMode::ProbeBw {
            return 0;
        }
        let idx = (self.cycles % 4) as usize;
        if app_limited {
            self.cyc[idx].full = false;
            return 0;
        }
        self.cyc[idx].id
    }

    pub fn cycle_fate_of(&mut self, id: u8, phase: u8, delivered: f64, lost: f64) {
        if id == 0 || phase > 2 {
            return;
        }
        for c in &mut self.cyc {
            if c.id == id {
                c.fate[phase as usize].lost += lost;
                c.fate[phase as usize].delivered += delivered;
                return;
            }
        }
    }

    fn begin_cycle(&mut self, full: bool) {
        self.cycles = self.cycles.wrapping_add(1);
        let shift = self.fruitless.min(3);
        self.skip = !full || (self.fruitless > 0 && (self.cycles % (1u64 << shift)) != 0);
        let idx = (self.cycles % 4) as usize;
        self.cyc[idx] = CycleFate {
            n: self.cycles,
            id: (1 + (self.cycles % 255)) as u8,
            full: !self.skip,
            cruise: 0.0,
            fate: [PhaseFate::default(); 3],
        };
    }

    fn judge_cycle(&mut self, c: CycleFate) {
        if !c.full || c.n < self.since || self.mode != BbrMode::ProbeBw {
            return;
        }
        self.sum_cruise = self.sum_cruise * 0.75 + c.cruise;
        let mut l = [0.0f64; 3];
        let mut sd = [0.0f64; 3];
        for k in 0..3 {
            self.sum[k].delivered = self.sum[k].delivered * 0.75 + c.fate[k].delivered;
            self.sum[k].lost = self.sum[k].lost * 0.75 + c.fate[k].lost;
        }
        for k in 0..3 {
            let total = self.sum[k].delivered + self.sum[k].lost;
            let n = total / (self.mss as f64);
            if n < Self::KNEE_PACKETS || self.sum_cruise <= 0.0 {
                return;
            }
            l[k] = self.sum[k].lost / total;
            sd[k] = (l[k] * (1.0 - l[k]) / n).sqrt();
        }
        const DOWN: usize = 0;
        const CRUISE: usize = 1;
        const PROBE: usize = 2;
        let gain = Self::PROBE_BW_GAINS[0];
        let over = l[CRUISE] - l[DOWN] > (0.02_f64).max(2.0 * sd[CRUISE].hypot(sd[DOWN]));
        let extra = (gain * (1.0 - l[PROBE]) - (1.0 - l[CRUISE])) / (gain - 1.0);
        let doubt = 2.0 * (gain * sd[PROBE]).hypot(sd[CRUISE]) / (gain - 1.0);
        let room = extra - doubt > (1.0 - l[DOWN]) / 2.0;
        let none = extra + doubt < (1.0 - l[DOWN]) / 2.0;
        let delivered = self.sum[CRUISE].delivered / self.sum_cruise;

        if over && (none || self.raised) {
            self.knee = delivered;
            self.bw.reset(self.round, self.knee);
            if self.raised {
                self.knee_wait = (2 * self.knee_wait.max(1)).min(64);
            }
            self.raised = false;
            self.knee_step = 1.0 / 32.0;
            self.knee_clean = 0;
            self.fruitless = 0;
            self.reset_cycle_sums();
        } else if over {
            // Lost at cruise rate, probe extra inconclusive: wait for next cycle.
        } else if self.knee > 0.0 && (room || self.raised) {
            self.fruitless = 0;
            let mut cleared = false;
            if self.raised {
                self.raised = false;
                self.knee_wait = 1;
                if self.knee_step >= gain - 1.0 {
                    self.knee = 0.0;
                    cleared = true;
                }
            }
            if !cleared && room {
                self.knee_clean += 1;
                if self.knee_clean >= self.knee_wait {
                    self.knee *= 1.0 + self.knee_step;
                    self.knee_step = (2.0 * self.knee_step).min(gain - 1.0);
                    self.bw.reset(self.round, self.knee);
                    self.raised = true;
                    self.knee_clean = 0;
                    self.reset_cycle_sums();
                }
            }
        } else if none {
            self.fruitless += 1;
            self.knee_clean = 0;
        } else if room {
            self.fruitless = 0;
        }
    }

    #[inline]
    fn reset_cycle_sums(&mut self) {
        self.sum = [PhaseFate::default(); 3];
        self.sum_cruise = 0.0;
        self.since = self.cycles.wrapping_add(1);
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

    /// Uncapped random-loss compensation `1 / (1 - loss_down)` (`bbr.go:542`).
    pub fn loss_factor(&self) -> f64 {
        if self.fate_runs < 1 || self.congested || self.loss_down >= 1.0 {
            return 1.0;
        }
        1.0 / (1.0 - self.loss_down)
    }

    fn check_full_pipe(&mut self, rs: RateSample) {
        if self.filled || self.hold || rs.app_limited {
            return;
        }
        let cur = self.bw.max_value;
        if self.ceiling > 0.0 && cur >= Self::CR_CEILING * self.ceiling {
            self.filled = true;
            return;
        }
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
        self.cycle_idx = 2 + rand::thread_rng().gen_range(0..6);
        self.begin_cycle(false);
        self.pacing_gain = Self::PROBE_BW_GAINS[self.cycle_idx];
        self.cycle_at = now;
    }

    fn advance_cycle(&mut self, now: Instant, inflight: usize) {
        let elapsed_s = now.saturating_duration_since(self.cycle_at).as_secs_f64();
        let elapsed = elapsed_s > self.min_rtt;
        if self.pacing_gain > 1.0 {
            if !elapsed || inflight < self.bdp(1.25) {
                return;
            }
        } else if self.pacing_gain < 1.0 {
            if !elapsed && inflight > self.bdp(1.0) {
                return;
            }
        } else if !elapsed {
            return;
        }
        if (self.pacing_gain - 1.0).abs() < f64::EPSILON {
            let idx = (self.cycles % 4) as usize;
            self.cyc[idx].cruise += elapsed_s;
        }
        self.cycle_idx = (self.cycle_idx + 1) % Self::PROBE_BW_GAINS.len();
        match self.cycle_idx {
            0 => self.begin_cycle(true),
            2 => {
                let prev = self.cyc[(self.cycles.wrapping_sub(1) % 4) as usize];
                self.judge_cycle(prev);
            }
            _ => {}
        }
        self.pacing_gain = Self::PROBE_BW_GAINS[self.cycle_idx];
        if self.skip && self.cycle_idx < 2 {
            self.pacing_gain = 1.0;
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

    // MARK: - Careful Resume Hooks (`resume.go:160-188`)

    pub fn jump(&mut self, r: StreamResume, rtt: f64, now: Instant) {
        self.bw.update(self.round, Self::CR_RETREAT_SHARE * r.bandwidth_bps);
        if self.min_rtt <= 0.0 || (rtt > 0.0 && rtt < self.min_rtt) {
            self.min_rtt = rtt;
        }
        self.min_at = now;
        if r.loss > 0.0 && self.fate_runs == 0 {
            self.loss_down = r.loss;
            self.fate_runs = 1;
        }
        self.mode = BbrMode::Startup;
        self.pacing_gain = 1.0;
        self.cwnd_gain = 2.0;
        self.hold = true;
    }

    pub fn resume_startup(&mut self, ceiling: f64) {
        self.mode = BbrMode::Startup;
        self.pacing_gain = Self::HIGH_GAIN;
        self.cwnd_gain = Self::HIGH_GAIN;
        self.full_bw = 0.0;
        self.full_bw_rounds = 0;
        self.inflated_round = 0;
        self.hold = false;
        self.ceiling = ceiling;
    }

    pub fn retreat(&mut self, rate: f64) {
        self.bw = MaxFilter::new();
        if rate > 0.0 {
            self.bw.update(self.round, rate);
        }
        self.enter_startup();
        self.full_bw = 0.0;
        self.full_bw_rounds = 0;
        self.inflated_round = 0;
        self.filled = false;
        self.hold = false;
        self.ceiling = 0.0;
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
                b.fate_of(StreamBBR::PHASE_UNCOUNTED, pkt as f64, 0.0);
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
                        b.fate_of(StreamBBR::PHASE_UNCOUNTED, 0.0, pkt as f64);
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
        assert_eq!(b.mode, BbrMode::ProbeBw);
    }

    #[test]
    fn probe_rtt_tracks_longer_unloaded_min_rtt_via_probe_rtt_min() {
        let t0 = Instant::now();
        let mut b = StreamBBR::new(1200, t0);
        b.filled = true;
        b.enter_probe_bw(t0);
        b.min_rtt = 0.200;
        b.bw.update(b.round, 5e6);

        // Route shifts to a longer 230ms path after >10s: standing non-app-limited sample does not
        // replace min_rtt directly, instead triggering ProbeRtt where probe_rtt_min measures 230ms.
        let mut now = t0 + Duration::from_secs(11);
        let mut delivered = 1u64 << 20;
        b.on_ack(
            now,
            delivered,
            RateSample {
                rate: 5e6,
                prior_delivered: delivered - 1200,
                app_limited: false,
                rtt: 0.250,
            },
            b.bdp(1.0),
        );
        assert_eq!(b.mode, BbrMode::ProbeRtt);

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
                    rtt: 0.230,
                },
                live_cwnd,
            );
        }
        assert_eq!(b.mode, BbrMode::ProbeBw);
        assert!(near(b.min_rtt, 0.230));
    }

    #[test]
    fn uncapped_random_loss_compensation_scales_past_40_percent() {
        let t0 = Instant::now();
        let mut b = StreamBBR::new(1200, t0);
        // Feed 60% loss into both drain (phase 0) and cruise (phase 1): non-congestive random loss.
        b.fate_of(0, 40_000.0, 60_000.0);
        b.fate_of(1, 40_000.0, 60_000.0);
        assert!(!b.congested);
        assert!(near(b.loss_down, 0.60));
        assert!(near(b.loss_factor(), 2.5));
    }

    #[test]
    fn judge_cycle_detects_policer_knee() {
        let t0 = Instant::now();
        let mut b = StreamBBR::new(1200, t0);
        b.filled = true;
        b.min_rtt = 0.050;
        b.bw.update(1, 12_000_000.0);
        b.enter_probe_bw(t0);

        // Simulate a full ProbeBW cycle hitting a 10 MB/s policer:
        // drain (0): 5% random loss; cruise (1): 18% loss delivering 10 MB/s; probe (2): 35% loss.
        b.begin_cycle(true);
        let cid = b.cycle_id(false);
        assert_ne!(cid, 0);
        b.cycle_fate_of(cid, 0, 380_000.0, 20_000.0);
        b.cycle_fate_of(cid, 1, 3_000_000.0, 660_000.0);
        b.cycle_fate_of(cid, 2, 234_000.0, 126_000.0);
        b.cyc[(b.cycles % 4) as usize].cruise = 0.300;
        let cyc = b.cyc[(b.cycles % 4) as usize];
        b.judge_cycle(cyc);

        assert!(near(b.knee, 10_000_000.0), "expected knee ~10 MB/s, got {}", b.knee);
        assert!(near(b.bandwidth(), 10_000_000.0));
    }

    #[test]
    fn startup_overrun_resets_bandwidth_on_policer() {
        let t0 = Instant::now();
        let mut b = StreamBBR::new(1200, t0);
        let mut now = t0;
        let mut delivered = 0u64;
        feed_rounds(&mut b, &mut now, &mut delivered, 1, 10e6, 0);
        feed_rounds(&mut b, &mut now, &mut delivered, 1, 20e6, 0);
        feed_rounds(&mut b, &mut now, &mut delivered, 1, 40e6, 60);
        feed_rounds(&mut b, &mut now, &mut delivered, 3, 9e6, 60);
        assert!(b.filled && near(b.bandwidth(), 9e6));
    }

    #[test]
    fn startup_5g_guard_ignores_app_limited_or_tiny_round_jitter() {
        let t0 = Instant::now();
        let mut b = StreamBBR::new(1200, t0);
        let mut now = t0;
        let mut delivered = 1200u64;
        b.on_ack(
            now,
            delivered,
            RateSample {
                rate: 5e6,
                prior_delivered: 0,
                app_limited: false,
                rtt: 0.040,
            },
            12_000,
        );
        // 4 rounds of inflated RTT (120ms > 40ms*1.25 + 2ms), but app_limited=true or < 4*mss delivered:
        for i in 0..4 {
            now += Duration::from_millis(50);
            let prior = delivered;
            b.fate_of(StreamBBR::PHASE_UNCOUNTED, 2400.0, 0.0); // < 4 * 1200
            delivered += 2400;
            b.on_ack(
                now,
                delivered,
                RateSample {
                    rate: 5e6,
                    prior_delivered: prior,
                    app_limited: i % 2 == 0,
                    rtt: 0.120,
                },
                12_000,
            );
        }
        assert!(!b.filled, "5G startup guard must prevent premature exit on tiny/app-limited rounds");
        assert!(near(b.pacing_gain, StreamBBR::HIGH_GAIN));
    }
}
