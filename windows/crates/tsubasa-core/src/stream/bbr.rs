// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use parking_lot::Mutex;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

// MARK: - Exact Binomial & Fisher Statistics (`internal/cc/chance.go`)

/// Probability threshold below which a loss count is treated as statistically
/// inconsistent with the baseline share (`cc.LossAlarm = 5e-4`).
pub const LOSS_ALARM: f64 = 5e-4;

const LN_FACT_MAX: usize = 2048;

pub(crate) fn ln_fact(x: usize) -> f64 {
    static TABLE: OnceLock<Box<[f64; LN_FACT_MAX + 1]>> = OnceLock::new();
    let tbl = TABLE.get_or_init(|| {
        let mut arr = Box::new([0.0f64; LN_FACT_MAX + 1]);
        let mut acc = 0.0f64;
        for k in 1..=LN_FACT_MAX {
            acc += (k as f64).ln();
            arr[k] = acc;
        }
        arr
    });
    if x <= LN_FACT_MAX {
        tbl[x]
    } else {
        let xf = (x + 1) as f64;
        (xf - 0.5) * xf.ln() - xf + 0.5 * (2.0 * std::f64::consts::PI).ln() + 1.0 / (12.0 * xf)
            - 1.0 / (360.0 * xf * xf * xf)
    }
}

/// Mode-centered binomial distribution `P(X = i)` for `i in 0..=n` with `X ~ Bin(n, q)`.
pub fn binom_row(n: usize, q: f64) -> Vec<f64> {
    let mut row = vec![0.0; n + 1];
    if n == 0 || q <= 0.0 {
        row[0] = 1.0;
        return row;
    }
    if q >= 1.0 {
        row[n] = 1.0;
        return row;
    }
    let mode = ((((n + 1) as f64) * q) as usize).min(n);
    let log_p = ln_fact(n) - ln_fact(mode) - ln_fact(n - mode)
        + (mode as f64) * q.ln()
        + ((n - mode) as f64) * (-q).ln_1p();
    row[mode] = log_p.exp();
    let odds = q / (1.0 - q);
    for i in mode..n {
        row[i + 1] = row[i] * ((n - i) as f64) / ((i + 1) as f64) * odds;
    }
    for i in (1..=mode).rev() {
        row[i - 1] = row[i] * (i as f64) / ((n - i + 1) as f64) / odds;
    }
    row
}

fn binom_tail(n: usize, k: usize, q: f64) -> f64 {
    if k == 0 {
        return 1.0;
    }
    if k > n || q <= 0.0 {
        return 0.0;
    }
    if q >= 1.0 {
        return 1.0;
    }
    let mut t = (ln_fact(n) - ln_fact(k) - ln_fact(n - k)
        + (k as f64) * q.ln()
        + ((n - k) as f64) * (-q).ln_1p())
    .exp();
    let mut sum = t;
    let odds = q / (1.0 - q);
    let mut i = k;
    while i < n && sum < LOSS_ALARM && t > sum * 1e-17 {
        t *= ((n - i) as f64) / ((i + 1) as f64) * odds;
        sum += t;
        i += 1;
    }
    sum
}

/// Reports whether `k` or more of `n` events (each with chance `q`) is less likely than `LOSS_ALARM`.
pub fn too_many(n: usize, k: usize, q: f64) -> bool {
    (k as f64) > (n as f64) * q && binom_tail(n, k, q) < LOSS_ALARM
}

/// Reports whether `k` or fewer of `n` events (each with chance `q`) is less likely than `LOSS_ALARM`.
pub fn too_few(n: usize, k: usize, q: f64) -> bool {
    k <= n && (k as f64) < (n as f64) * q && binom_tail(n, n - k, 1.0 - q) < LOSS_ALARM
}

/// One-sided Fisher's exact test: probability that `k1` or more of `k1 + k2` losses fall
/// in the first lot of size `n1` given a second lot `(n2, k2)` under a common loss rate.
pub fn more_than(n1: usize, k1: usize, n2: usize, k2: usize) -> f64 {
    if k1 == 0 || k1 > n1 || k2 > n2 {
        return 1.0;
    }
    let n = n1 + n2;
    let k = k1 + k2;
    let lc = |a: usize, b: usize| -> f64 { ln_fact(a) - ln_fact(b) - ln_fact(a - b) };
    let all = lc(n, n1);
    let mut sum = 0.0;
    let hi = k.min(n1);
    for x in k1..=hi {
        if k - x > n2 {
            continue;
        }
        let t = (lc(k, x) + lc(n - k, n1 - x) - all).exp();
        sum += t;
        if t < sum * 1e-12 {
            break;
        }
    }
    sum.min(1.0)
}

// MARK: - Careful Resume (`internal/cc/resume.go`)

/// Remembered path measurements from a previous session (RFC 9959 Careful Resume).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct StreamResume {
    pub bandwidth: f64,
    pub min_rtt_s: f64,
    pub loss: f64,
    pub seen: f64,
}

impl StreamResume {
    pub fn min_rtt(&self) -> Duration {
        if self.min_rtt_s > 0.0 {
            Duration::from_secs_f64(self.min_rtt_s)
        } else {
            Duration::ZERO
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrState {
    Off,
    Recon,
    Unvalidated,
    Validating,
    Done,
}

#[derive(Debug, Clone)]
struct Careful {
    state: CrState,
    hint: StreamResume,
    until: Option<Instant>,
    sent: f64,
    fate: PhaseFate,
    max_rtt: Duration,
    outcome: &'static str,
    jumped_at: Option<Instant>,
}

impl Default for Careful {
    fn default() -> Self {
        Self {
            state: CrState::Off,
            hint: StreamResume::default(),
            until: None,
            sent: 0.0,
            fate: PhaseFate::default(),
            max_rtt: Duration::ZERO,
            outcome: "",
            jumped_at: None,
        }
    }
}

const CR_RTT_LOW: f64 = 0.5;
const CR_RTT_HIGH: f64 = 2.0;
const CR_QUEUE_RTT: f64 = 1.5;
const CR_EXCESS_LOSS: f64 = 0.05;
const CR_PHASE: u8 = 4;
const CR_RETREAT_SHARE: f64 = 0.5;
const CR_CEILING: f64 = 0.9;

// MARK: - BBR Rate Controller (`internal/cc/rate.go`)

pub const INITIAL_RTT: Duration = Duration::from_millis(300);
pub const FIRST_WINDOW: usize = 32;

const BBR_HIGH_GAIN: f64 = 2.885;
const LOSS_ROUND_PACKETS: usize = 32;
const LOSS_ROUNDS_OVER: usize = 2;
const ALIKE_SHARE: f64 = 0.6;
const STARTUP_QUEUE_RTT: f64 = 1.25;
const CSS_GAIN: f64 = 1.0 + (BBR_HIGH_GAIN - 1.0) / 4.0;
const STARTUP_QUEUE_ROUNDS: usize = 3;
const BW_ROUNDS: usize = 10;
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
const MIN_CWND_PACKETS: usize = 4;
const INIT_CWND_PACKETS: usize = FIRST_WINDOW;
const PHASE_UNCOUNTED: u8 = 3;
const KNEE_PACKETS: f64 = 30.0;
const PROBE_BW_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

#[derive(Debug, Clone, Copy, Default)]
struct PhaseFate {
    delivered: f64,
    lost: f64,
}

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
            BbrMode::Startup => "startup",
            BbrMode::Drain => "drain",
            BbrMode::ProbeBw => "probe-bw",
            BbrMode::ProbeRtt => "probe-rtt",
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct CycleFate {
    n: u64,
    id: u8,
    full: bool,
    cruise: Duration,
    fate: [PhaseFate; 3],
}

#[derive(Debug, Clone, Copy, Default)]
struct MaxFilterSlot {
    round: u64,
    v: f64,
    set: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct MaxFilter {
    slots: [MaxFilterSlot; BW_ROUNDS],
    max: f64,
}

impl MaxFilter {
    fn update(&mut self, round: u64, v: f64) {
        let s = &mut self.slots[(round as usize) % BW_ROUNDS];
        if !s.set || s.round != round {
            s.round = round;
            s.v = v;
            s.set = true;
        } else if v > s.v {
            s.v = v;
        }
        self.max = 0.0;
        for sl in &self.slots {
            if sl.set && round.saturating_sub(sl.round) < (BW_ROUNDS as u64) && sl.v > self.max {
                self.max = sl.v;
            }
        }
    }

    #[inline]
    fn get(&self) -> f64 {
        self.max
    }

    fn reset(&mut self, round: u64, v: f64) {
        *self = Self::default();
        self.update(round, v);
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct RateSample {
    rate: f64,
    prior_delivered: u64,
    app_limited: bool,
    rtt: Duration,
    out: Duration,
    queue: Duration,
}

pub struct Rate {
    mss: usize,
    init_cwnd: usize,

    mode: BbrMode,
    pacing_gain: f64,
    cwnd_gain: f64,

    bw: MaxFilter,
    min_rtt: Duration,
    min_at: Option<Instant>,

    round: u64,
    next_round_at: u64,
    full_bw: f64,
    full_bw_rounds: usize,
    filled: bool,
    path_sampled: bool,
    cycle_idx: usize,
    cycle_at: Option<Instant>,
    probe_rtt_until: Option<Instant>,
    probe_rtt_from: u64,
    probe_rtt_min: Duration,

    round_min_rtt: Duration,
    inflated_round: usize,
    hold: bool,
    ceiling: f64,

    fate: [PhaseFate; 2],
    loss_down: f64,
    loss_up: f64,
    fate_runs: usize,
    cruise_runs: usize,
    congested: bool,

    knee: f64,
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

    round_fate: PhaseFate,
    round_at: Option<Instant>,
    last_round: f64,
    prev_round: f64,
    loss_rounds: usize,

    last_fate: PhaseFate,
    top_fate: PhaseFate,
    start_fate: PhaseFate,
    top_open: bool,
    drained: bool,

    cr: Careful,

    gap_mean: Duration,
    gap_dev: Duration,
    q_round: Duration,
    q_last: Duration,
    q_seen: bool,
    q_probe: Duration,
    queues: bool,
}

impl Rate {
    pub fn new(mss: usize) -> Self {
        let m = mss.max(64);
        let mut r = Self {
            mss: m,
            init_cwnd: INIT_CWND_PACKETS * m,
            mode: BbrMode::Startup,
            pacing_gain: BBR_HIGH_GAIN,
            cwnd_gain: BBR_HIGH_GAIN,
            bw: MaxFilter::default(),
            min_rtt: Duration::ZERO,
            min_at: None,
            round: 0,
            next_round_at: 0,
            full_bw: 0.0,
            full_bw_rounds: 0,
            filled: false,
            path_sampled: false,
            cycle_idx: 0,
            cycle_at: None,
            probe_rtt_until: None,
            probe_rtt_from: 0,
            probe_rtt_min: Duration::ZERO,
            round_min_rtt: Duration::ZERO,
            inflated_round: 0,
            hold: false,
            ceiling: 0.0,
            fate: [PhaseFate::default(); 2],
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
            last_fate: PhaseFate::default(),
            top_fate: PhaseFate::default(),
            start_fate: PhaseFate::default(),
            top_open: false,
            drained: false,
            cr: Careful::default(),
            gap_mean: Duration::ZERO,
            gap_dev: Duration::ZERO,
            q_round: Duration::ZERO,
            q_last: Duration::ZERO,
            q_seen: false,
            q_probe: Duration::ZERO,
            queues: false,
        };
        r.enter_startup();
        r
    }

    fn enter_startup(&mut self) {
        self.mode = BbrMode::Startup;
        self.pacing_gain = BBR_HIGH_GAIN;
        self.cwnd_gain = BBR_HIGH_GAIN;
    }

    fn on_ack(&mut self, now: Instant, delivered: u64, rs: RateSample, inflight: usize) {
        if rs.out > Duration::ZERO
            && (self.round_min_rtt.is_zero() || rs.out < self.round_min_rtt)
        {
            self.round_min_rtt = rs.out;
        }
        if rs.out > Duration::ZERO && (!self.q_seen || rs.queue < self.q_round) {
            self.q_round = rs.queue;
            self.q_seen = true;
        }
        if rs.out > Duration::ZERO
            && self.mode == BbrMode::ProbeBw
            && self.cycle_idx < 2
            && rs.queue > self.q_probe
        {
            self.q_probe = rs.queue;
        }
        if rs.prior_delivered >= self.next_round_at {
            self.round = self.round.wrapping_add(1);
            self.next_round_at = delivered;
            self.check_full_pipe(rs);
            self.check_startup_queue(rs.app_limited);
            self.round_min_rtt = Duration::ZERO;
            if self.q_seen {
                self.q_last = self.q_round;
                self.q_seen = false;
            }
            let f = self.round_fate;
            if self.mode == BbrMode::Startup {
                self.top_fate = PhaseFate {
                    delivered: self.last_fate.delivered + f.delivered,
                    lost: self.last_fate.lost + f.lost,
                };
                self.last_fate = f;
                self.start_fate.delivered += f.delivered;
                self.start_fate.lost += f.lost;
            }
            self.prev_round = self.last_round;
            self.last_round = 0.0;
            if let Some(ra) = self.round_at {
                let d = now.saturating_duration_since(ra).as_secs_f64();
                if d > 0.0 {
                    self.last_round = f.delivered / d;
                }
            }
            if f.delivered + f.lost >= (LOSS_ROUND_PACKETS * self.mss) as f64 && self.past_line(f)
            {
                self.loss_rounds += 1;
            } else {
                self.loss_rounds = 0;
            }
            self.round_fate = PhaseFate::default();
            self.round_at = Some(now);
            self.overrun();
        }
        if rs.rate > 0.0 && (!rs.app_limited || rs.rate > self.bw.get()) {
            let mut rate = rs.rate;
            if self.knee > 0.0 && rate > self.knee {
                rate = self.knee;
            }
            self.bw.update(self.round, rate);
            self.path_sampled = self.path_sampled || !rs.app_limited;
        }

        let stale = !self.min_rtt.is_zero()
            && self
                .min_at
                .is_some_and(|t| now.saturating_duration_since(t) > MIN_RTT_WINDOW);
        if !rs.rtt.is_zero() {
            if self.min_rtt.is_zero()
                || rs.rtt <= self.min_rtt
                || (stale && rs.app_limited && self.mode != BbrMode::ProbeRtt)
            {
                self.min_rtt = rs.rtt;
                self.min_at = Some(now);
            } else if rs.rtt <= self.min_rtt + self.keep() && self.mode != BbrMode::ProbeRtt {
                self.min_at = Some(now);
            }
            if self.mode == BbrMode::ProbeRtt
                && self.probe_rtt_until.is_some()
                && (self.probe_rtt_min.is_zero() || rs.rtt < self.probe_rtt_min)
            {
                self.probe_rtt_min = rs.rtt;
            }
        }

        match self.mode {
            BbrMode::Startup => {
                if self.filled {
                    self.mode = BbrMode::Drain;
                    self.pacing_gain = 1.0 / BBR_HIGH_GAIN;
                    self.cwnd_gain = BBR_HIGH_GAIN;
                    self.drained = false;
                    self.top_open = self.fate_runs == 0
                        && self.top_fate.lost > 0.0
                        && self.inflated_round == 0
                        && self.ceiling == 0.0
                        && !self.hold;
                }
            }
            BbrMode::Drain => {
                if (inflight as f64) <= (self.bdp() as f64) * self.loss_factor() {
                    self.drained = true;
                    if self.top_open {
                        self.pacing_gain = PROBE_BW_GAINS[1];
                    } else {
                        self.enter_probe_bw(now);
                    }
                }
            }
            BbrMode::ProbeBw => {
                self.advance_cycle(now, inflight);
            }
            BbrMode::ProbeRtt => {
                if self.probe_rtt_until.is_none() && inflight <= self.cwnd() {
                    self.probe_rtt_until = Some(now + PROBE_RTT_TIME);
                    self.probe_rtt_from = self.round;
                } else if let Some(until) = self.probe_rtt_until {
                    if self.round > self.probe_rtt_from && now > until {
                        if !self.probe_rtt_min.is_zero() {
                            self.min_rtt = self.probe_rtt_min;
                        }
                        self.min_at = Some(now);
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
            && !self.min_rtt.is_zero()
            && self
                .min_at
                .is_some_and(|t| now.saturating_duration_since(t) > MIN_RTT_WINDOW)
        {
            self.mode = BbrMode::ProbeRtt;
            self.pacing_gain = 1.0;
            self.cwnd_gain = 1.0;
            self.probe_rtt_until = None;
            self.probe_rtt_min = Duration::ZERO;
        }
    }

    fn check_startup_queue(&mut self, app_limited: bool) {
        if self.mode != BbrMode::Startup
            || self.filled
            || self.hold
            || app_limited
            || self.min_rtt.is_zero()
            || self.round_min_rtt.is_zero()
        {
            return;
        }
        let limit =
            Duration::from_secs_f64(self.min_rtt.as_secs_f64() * STARTUP_QUEUE_RTT)
                + Duration::from_millis(2);
        if self.round_min_rtt > limit {
            self.inflated_round += 1;
        } else {
            self.inflated_round = 0;
        }
        if self.inflated_round >= STARTUP_QUEUE_ROUNDS {
            self.filled = true;
        } else if self.inflated_round > 0 {
            self.pacing_gain = CSS_GAIN;
        } else {
            self.pacing_gain = BBR_HIGH_GAIN;
        }
    }

    fn phase(&self, app_limited: bool) -> u8 {
        if app_limited && self.mode != BbrMode::Startup && self.pacing_gain <= 1.0 {
            return 0;
        }
        match self.mode {
            BbrMode::Drain => {
                if self.drained {
                    0
                } else {
                    PHASE_UNCOUNTED
                }
            }
            BbrMode::Startup | BbrMode::ProbeRtt => PHASE_UNCOUNTED,
            BbrMode::ProbeBw => {
                if self.pacing_gain < 1.0 {
                    0
                } else if self.pacing_gain > 1.0 {
                    2
                } else {
                    1
                }
            }
        }
    }

    fn send_phase(&self, limited: bool) -> u8 {
        if self.cr.state == CrState::Unvalidated {
            return CR_PHASE;
        }
        self.phase(limited)
    }

    fn fate_of(&mut self, phase: u8, delivered: f64, lost: f64) {
        self.round_fate.lost += lost;
        self.round_fate.delivered += delivered;
        if phase > 1 {
            return;
        }
        self.fate[phase as usize].lost += lost;
        self.fate[phase as usize].delivered += delivered;
        self.fold_fate();
    }

    fn fold_fate(&mut self) {
        const MIN_BYTES: f64 = (64 << 10) as f64;
        let need = if self.fate_runs == 0 {
            (LOSS_ROUND_PACKETS * self.mss) as f64
        } else {
            MIN_BYTES
        };
        let d = self.fate[0];
        if d.delivered + d.lost >= need {
            let ld = d.lost / (d.delivered + d.lost);
            if self.fate_runs == 0 {
                self.loss_down = ld;
            } else {
                self.loss_down += (ld - self.loss_down) / 4.0;
            }
            self.fate_runs += 1;
            self.fate[0] = PhaseFate::default();
            if self.top_open {
                self.top_open = false;
                self.again_on_line(d);
            }
        }
        let u = self.fate[1];
        if u.delivered + u.lost >= MIN_BYTES {
            let lu = u.lost / (u.delivered + u.lost);
            if self.cruise_runs == 0 {
                self.loss_up = lu;
            } else {
                self.loss_up += (lu - self.loss_up) / 4.0;
            }
            self.cruise_runs += 1;
            self.fate[1] = PhaseFate::default();
        }
        self.congested = self.cruise_runs > 0
            && self.fate_runs > 0
            && self.loss_up > self.loss_down + 0.02f64.max(self.loss_down / 2.0);
    }

    fn cycle_id(&mut self, app_limited: bool) -> u8 {
        if self.mode != BbrMode::ProbeBw {
            return 0;
        }
        let c = &mut self.cyc[(self.cycles % 4) as usize];
        if app_limited {
            c.full = false;
            return 0;
        }
        c.id
    }

    fn cycle_fate_of(&mut self, id: u8, phase: u8, delivered: f64, lost: f64) {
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
        let id = (1 + (self.cycles % 255)) as u8;
        self.cyc[(self.cycles % 4) as usize] = CycleFate {
            n: self.cycles,
            id,
            full: !self.skip,
            cruise: Duration::ZERO,
            fate: [PhaseFate::default(); 3],
        };
    }

    fn judge_cycle(&mut self, c: CycleFate) {
        if !c.full || c.n < self.since || self.mode != BbrMode::ProbeBw {
            return;
        }
        self.sum_cruise = self.sum_cruise * 3.0 / 4.0 + c.cruise.as_secs_f64();
        let mut l = [0.0f64; 3];
        let mut sd = [0.0f64; 3];
        for k in 0..3 {
            self.sum[k].delivered = self.sum[k].delivered * 3.0 / 4.0 + c.fate[k].delivered;
            self.sum[k].lost = self.sum[k].lost * 3.0 / 4.0 + c.fate[k].lost;
        }
        for k in 0..3 {
            let tot = self.sum[k].delivered + self.sum[k].lost;
            let n = tot / (self.mss as f64);
            if n < KNEE_PACKETS || self.sum_cruise <= 0.0 {
                return;
            }
            l[k] = self.sum[k].lost / tot;
            sd[k] = (l[k] * (1.0 - l[k]) / n).max(0.0).sqrt();
        }
        const DOWN: usize = 0;
        const CRUISE: usize = 1;
        const PROBE: usize = 2;
        let gain = PROBE_BW_GAINS[0];
        let over = l[CRUISE] - l[DOWN] > 0.02f64.max(2.0 * sd[CRUISE].hypot(sd[DOWN]));
        let extra = (gain * (1.0 - l[PROBE]) - (1.0 - l[CRUISE])) / (gain - 1.0);
        let doubt = 2.0 * (gain * sd[PROBE]).hypot(sd[CRUISE]) / (gain - 1.0);
        let room = extra - doubt > (1.0 - l[DOWN]) / 2.0;
        let none = extra + doubt < (1.0 - l[DOWN]) / 2.0;
        let delivered = self.sum[CRUISE].delivered / self.sum_cruise;

        if over && (none || self.raised) {
            if self.raised {
                self.knee_wait = (2 * self.knee_wait.max(1)).min(64);
            }
            self.raised = false;
            self.set_knee(delivered);
        } else if over {
            // Inconclusive
        } else if self.knee > 0.0 && (room || self.raised) {
            self.fruitless = 0;
            if self.raised {
                self.raised = false;
                self.knee_wait = 1;
                if self.knee_step >= gain - 1.0 {
                    self.knee = 0.0;
                    return;
                }
            }
            if !room {
                return;
            }
            self.knee_clean += 1;
            if self.knee_clean < self.knee_wait {
                return;
            }
            self.knee *= 1.0 + self.knee_step;
            self.knee_step = (2.0 * self.knee_step).min(gain - 1.0);
            self.bw.reset(self.round, self.knee);
            self.raised = true;
            self.knee_clean = 0;
            self.sum = [PhaseFate::default(); 3];
            self.sum_cruise = 0.0;
            self.since = self.cycles.wrapping_add(1);
        } else if none {
            self.fruitless += 1;
            self.knee_clean = 0;
        } else if room {
            self.fruitless = 0;
        }
    }

    fn set_knee(&mut self, v: f64) {
        self.knee = v;
        self.bw.reset(self.round, v);
        self.knee_step = 1.0 / 32.0;
        self.knee_clean = 0;
        self.fruitless = 0;
        self.sum = [PhaseFate::default(); 3];
        self.sum_cruise = 0.0;
        self.since = self.cycles.wrapping_add(1);
    }

    fn overrun(&mut self) {
        if self.mode != BbrMode::Startup || self.hold || self.loss_rounds < LOSS_ROUNDS_OVER {
            return;
        }
        let hi = self.last_round.max(self.prev_round);
        let lo = self.last_round.min(self.prev_round);
        if lo <= 0.0 || lo < ALIKE_SHARE * hi {
            return;
        }
        if hi < self.bw.get() {
            self.bw.reset(self.round, hi);
        }
        self.filled = true;
    }

    fn past_line(&self, f: PhaseFate) -> bool {
        if self.fate_runs == 0 || self.congested || self.mss == 0 {
            return f.lost > f.delivered;
        }
        let n = ((f.delivered + f.lost) / (self.mss as f64) + 0.5) as usize;
        let k = (f.lost / (self.mss as f64) + 0.5) as usize;
        let edge = 1.0 / ((n + 2) as f64);
        too_many(n, k, self.loss_down.clamp(edge, 1.0 - edge))
    }

    fn again_on_line(&mut self, d: PhaseFate) {
        if self.mode != BbrMode::Drain || self.mss == 0 {
            return;
        }
        let count = |f: PhaseFate| -> (usize, usize) {
            let n = (((f.delivered + f.lost).max(0.0)) / (self.mss as f64) + 0.5) as usize;
            let k = ((f.lost.max(0.0)) / (self.mss as f64) + 0.5) as usize;
            (n, k.min(n))
        };
        let (n, lost) = count(d);
        let (tn, tk) = count(self.top_fate);
        let (en, ek) = count(PhaseFate {
            delivered: (self.start_fate.delivered - self.top_fate.delivered).max(0.0),
            lost: (self.start_fate.lost - self.top_fate.lost).max(0.0),
        });
        if more_than(tn, tk, n, lost) < LOSS_ALARM || more_than(tn, tk, en, ek) < LOSS_ALARM {
            let v = self.bw.get();
            if v > 0.0 && self.bdp_gain(PROBE_BW_GAINS[1]) >= (KNEE_PACKETS as usize) * self.mss {
                self.set_knee(v);
            }
        } else if lost > 0 {
            let denom = tn + en + n;
            if denom > 0 {
                self.loss_down = ((tk + ek + lost) as f64) / (denom as f64);
            }
            self.filled = false;
            self.full_bw = 0.0;
            self.full_bw_rounds = 0;
            self.loss_rounds = 0;
            self.inflated_round = 0;
            self.enter_startup();
        }
    }

    fn loss_factor(&self) -> f64 {
        if self.fate_runs < 1 || self.congested || self.loss_down >= 1.0 {
            return 1.0;
        }
        1.0 / (1.0 - self.loss_down)
    }

    fn check_full_pipe(&mut self, rs: RateSample) {
        if self.filled || self.hold || rs.app_limited {
            return;
        }
        if self.ceiling > 0.0 && self.bw.get() >= CR_CEILING * self.ceiling {
            self.filled = true;
            return;
        }
        let bw = self.bw.get();
        if bw >= self.full_bw * 1.25 {
            self.full_bw = bw;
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
        self.pacing_gain = PROBE_BW_GAINS[self.cycle_idx];
        self.cycle_at = Some(now);
    }

    fn advance_cycle(&mut self, now: Instant, inflight: usize) {
        let elapsed = self
            .cycle_at
            .is_some_and(|at| now.saturating_duration_since(at) > self.min_rtt);
        if (self.pacing_gain - 1.25).abs() < 1e-9 {
            if !elapsed || inflight < self.bdp_gain(1.25) {
                return;
            }
        } else if (self.pacing_gain - 0.75).abs() < 1e-9 {
            if !elapsed && inflight > self.bdp() {
                return;
            }
        } else if !elapsed {
            return;
        }
        if (self.pacing_gain - 1.0).abs() < 1e-9 {
            if let Some(at) = self.cycle_at {
                self.cyc[(self.cycles % 4) as usize].cruise += now.saturating_duration_since(at);
            }
        }
        self.cycle_idx = (self.cycle_idx + 1) % PROBE_BW_GAINS.len();
        match self.cycle_idx {
            0 => self.begin_cycle(true),
            2 => {
                let prev = self.cyc[(self.cycles.wrapping_sub(1) % 4) as usize];
                self.judge_cycle(prev);
                if !self.skip {
                    self.queues = self.q_probe > self.keep();
                    self.q_probe = Duration::ZERO;
                }
            }
            _ => {}
        }
        self.pacing_gain = PROBE_BW_GAINS[self.cycle_idx];
        if self.skip && self.cycle_idx < 2 {
            self.pacing_gain = 1.0;
        }
        self.cycle_at = Some(now);
    }

    fn bdp(&self) -> usize {
        self.bdp_gain(1.0)
    }

    fn bdp_gain(&self, g: f64) -> usize {
        let bw = self.bw.get();
        if bw == 0.0 || self.min_rtt.is_zero() {
            return self.init_cwnd;
        }
        (g * bw * self.min_rtt.as_secs_f64()).max(0.0) as usize
    }

    fn cwnd(&self) -> usize {
        if self.mode == BbrMode::ProbeRtt {
            return (MIN_CWND_PACKETS * self.mss).max(self.bdp_gain(0.5));
        }
        let mut w = ((self.bdp_gain(self.cwnd_gain) as f64) * self.loss_factor()) as usize
            + 3 * self.mss;
        if self.bw.get() == 0.0 || (!self.path_sampled && w < self.init_cwnd) {
            w = self.init_cwnd;
        }
        w.max(MIN_CWND_PACKETS * self.mss)
    }

    fn keep(&self) -> Duration {
        self.gap_mean + self.gap_dev * 2
    }

    fn gap(&mut self, d: Duration) {
        if self.gap_mean.is_zero() {
            self.gap_mean = d;
            self.gap_dev = d / 2;
            return;
        }
        let diff = self.gap_mean.abs_diff(d);
        if diff >= self.gap_dev {
            self.gap_dev += (diff - self.gap_dev) / 4;
        } else {
            self.gap_dev -= (self.gap_dev - diff) / 4;
        }
        if d >= self.gap_mean {
            self.gap_mean += (d - self.gap_mean) / 8;
        } else {
            self.gap_mean -= (self.gap_mean - d) / 8;
        }
    }

    fn gain(&self) -> f64 {
        let mut g = self.pacing_gain;
        if self.mode == BbrMode::ProbeBw
            && (g - 1.0).abs() < 1e-9
            && !self.min_rtt.is_zero()
            && self.queues
            && self.knee == 0.0
        {
            let diff = self.keep().as_secs_f64() - self.q_last.as_secs_f64();
            g += (diff / self.min_rtt.as_secs_f64()).clamp(0.0, PROBE_BW_GAINS[0] - 1.0);
        }
        g
    }

    fn pacing_rate(&self, srtt: Duration) -> f64 {
        let rtt = if srtt.is_zero() { INITIAL_RTT } else { srtt };
        let rtt_s = rtt.as_secs_f64().max(1e-6);
        let mut floor = ((MIN_CWND_PACKETS * self.mss) as f64) / rtt_s;
        let initial = self.pacing_gain * (self.init_cwnd as f64) / rtt_s;
        let bw = self.bw.get();
        if bw > 0.0 {
            if !self.filled {
                floor = floor.max(initial);
            }
            return (self.gain() * bw * self.loss_factor()).max(floor);
        }
        initial.max(floor)
    }

    // Careful Resume methods (`internal/cc/resume.go`)

    fn cr_start(&mut self, r: StreamResume) {
        if r.bandwidth <= 0.0 || r.min_rtt_s <= 0.0 || self.cr.state != CrState::Off {
            return;
        }
        self.cr = Careful {
            state: CrState::Recon,
            hint: r,
            outcome: "waiting",
            ..Careful::default()
        };
    }

    fn cr_check(&mut self, now: Instant, waiting: usize) {
        match self.cr.state {
            CrState::Recon => {
                if self.min_rtt.is_zero() || waiting <= self.init_cwnd {
                    return;
                }
                let hint_rtt = self.cr.hint.min_rtt();
                let lo = Duration::from_secs_f64(hint_rtt.as_secs_f64() * CR_RTT_LOW);
                let hi = Duration::from_secs_f64(hint_rtt.as_secs_f64() * CR_RTT_HIGH);
                if self.min_rtt < lo || self.min_rtt > hi {
                    self.cr.state = CrState::Done;
                    self.cr.outcome = "not used: the round trip differs";
                    return;
                }
                let hint = self.cr.hint;
                let rtt = self.min_rtt;
                self.cr_jump(hint, rtt);
                self.cr.state = CrState::Unvalidated;
                self.cr.until = Some(now + rtt);
                self.cr.jumped_at = Some(now);
                self.cr.outcome = "jumped";
            }
            CrState::Unvalidated => {
                if self.cr.until.is_some_and(|u| now >= u) {
                    self.cr.state = CrState::Validating;
                    self.cr_judge();
                }
            }
            _ => {}
        }
    }

    fn cr_fate(&mut self, delivered: f64, lost: f64) {
        self.cr.fate.lost += lost;
        self.cr.fate.delivered += delivered;
        self.cr_judge();
    }

    fn cr_judge(&mut self) {
        if self.cr.state != CrState::Validating {
            return;
        }
        let tot = self.cr.fate.lost + self.cr.fate.delivered;
        if tot < self.cr.sent - 0.5 || tot == 0.0 {
            return;
        }
        let loss = self.cr.fate.lost / tot;
        let queue = !self.min_rtt.is_zero()
            && self.cr.max_rtt
                > Duration::from_secs_f64(self.min_rtt.as_secs_f64() * CR_QUEUE_RTT)
                    + Duration::from_millis(10);
        let usual = self.cr.hint.loss.max(self.cr.hint.seen);
        if loss > usual + CR_EXCESS_LOSS.max(usual / 2.0) || queue {
            let dur = self
                .cr
                .until
                .zip(self.cr.jumped_at)
                .map(|(u, j)| u.saturating_duration_since(j))
                .unwrap_or(Duration::ZERO)
                .max(self.min_rtt);
            let rate = if !dur.is_zero() {
                CR_RETREAT_SHARE * self.cr.fate.delivered / dur.as_secs_f64()
            } else {
                0.0
            };
            self.cr_retreat(rate);
            self.cr.outcome = "retreated";
        } else {
            let bw = self.cr.hint.bandwidth;
            self.cr_resume_startup(bw);
            self.cr.outcome = "validated";
        }
        self.cr.state = CrState::Done;
    }

    fn cr_rtt(&mut self, rtt: Duration) {
        if matches!(self.cr.state, CrState::Unvalidated | CrState::Validating)
            && rtt > self.cr.max_rtt
        {
            self.cr.max_rtt = rtt;
        }
    }

    fn cr_jump(&mut self, r: StreamResume, rtt: Duration) {
        self.bw.update(self.round, CR_RETREAT_SHARE * r.bandwidth);
        if self.min_rtt.is_zero() || rtt < self.min_rtt {
            self.min_rtt = rtt;
        }
        if r.loss > 0.0 && self.fate_runs == 0 {
            self.loss_down = r.loss;
            self.fate_runs = 1;
        }
        self.mode = BbrMode::Startup;
        self.pacing_gain = 1.0;
        self.cwnd_gain = 2.0;
        self.hold = true;
    }

    fn cr_resume_startup(&mut self, ceiling: f64) {
        self.mode = BbrMode::Startup;
        self.pacing_gain = BBR_HIGH_GAIN;
        self.cwnd_gain = BBR_HIGH_GAIN;
        self.full_bw = 0.0;
        self.full_bw_rounds = 0;
        self.inflated_round = 0;
        self.hold = false;
        self.ceiling = ceiling;
    }

    fn cr_retreat(&mut self, rate: f64) {
        self.bw = MaxFilter::default();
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

// MARK: - Unified PathEstimator & PathView (`internal/cc/cc.go` + `view.go`)

pub const MARKS: usize = 16;
const TAG_SHARE: usize = 8;
const LOSS_TAU_S: f64 = 15.0;
const MIN_LOSS_PACKETS: f64 = 50.0;

#[derive(Debug, Clone, Copy, Default)]
pub struct AckReport {
    pub ctr: u64,
    pub number: u64,
    pub packets: u64,
    pub bytes: u64,
    pub recv_at_micros: u64,
    pub hold_micros: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Sample {
    pub rtt: Duration,
    pub queue: Duration,
}

#[derive(Debug, Clone)]
pub struct PathView {
    pub srtt: Duration,
    pub rttvar: Duration,
    pub last_rtt: Duration,
    pub min_rtt: Duration,
    pub queue: Duration,

    pub in_flight: usize,
    pub window: usize,
    pub pacing: f64,
    pub bandwidth: f64,
    pub bdp: usize,
    pub mss: usize,
    pub probe_rtt: bool,

    pub delivered: u64,
    pub fated: u64,
    pub lost: u64,

    pub mode: &'static str,
    pub round: u64,
    pub filled: bool,
    pub sampled: bool,
    pub told: bool,
    pub limited_until: u64,
    pub loss_factor: f64,
    pub loss_below: f64,
    pub loss_at: f64,
    pub loss_known: bool,
    pub overdriven: bool,
    pub knee: f64,
    pub resume: &'static str,
    pub keep: Duration,
}

#[derive(Debug, Clone, Copy, Default)]
struct SentTag {
    n: u32,
    delivered: u64,
    recv_at_us: i64,
    sent_at_us: i64,
    clocked: bool,
    limited: bool,
    phase: u8,
    cycle: u8,
}

#[derive(Debug, Clone, Copy, Default)]
struct SendInfo {
    ctr: u64,
    at_us: i64,
    sum: u64,
    tag: u32,
    bytes: u16,
    set: bool,
    told: bool,
}

#[derive(Debug, Clone, Copy)]
struct WindowedMinI64 {
    window: Duration,
    cur: i64,
    prev: i64,
    cur_at: Option<Instant>,
    have_cur: bool,
    have_prev: bool,
}

impl WindowedMinI64 {
    fn new(window: Duration) -> Self {
        Self {
            window,
            cur: 0,
            prev: 0,
            cur_at: None,
            have_cur: false,
            have_prev: false,
        }
    }

    fn add(&mut self, v: i64, now: Instant) -> i64 {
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

    fn min(&self) -> Option<i64> {
        if !self.have_cur {
            return None;
        }
        Some(if self.have_prev && self.prev < self.cur {
            self.prev
        } else {
            self.cur
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct SinceMark {
    sent: f64,
    recv: f64,
}

struct EstimatorState {
    sent: Vec<SendInfo>,
    tags: Vec<SentTag>,
    tag: SentTag,
    retag: bool,

    last_rtt: Duration,
    rtt_samples: u64,
    srtt: Duration,
    rttvar: Duration,

    sum: u64,
    ack_sum: u64,
    last_sent_at_us: i64,
    limited_until: u64,
    told: bool,
    fated: u64,
    lost: u64,
    late: u64,
    rate: Rate,
    held_at: Option<Instant>,

    epoch: Option<Instant>,
    owd: WindowedMinI64,
    queue: Duration,

    last: AckReport,
    have_last: bool,
    first: bool,

    loss_sent: f64,
    loss_recv: f64,
    loss_counted: f64,
    loss_at: Option<Instant>,
    since: [SinceMark; MARKS],
}

/// Unified per-path measurement and congestion control account (`cc.Estimator`),
/// shared directly between `TsubasaLink` and `StreamConn`.
pub struct PathEstimator {
    state: Mutex<EstimatorState>,
}

impl Default for PathEstimator {
    fn default() -> Self {
        Self::new()
    }
}

impl PathEstimator {
    pub const SEND_RING: usize = 1 << 14; // 16384
    pub const MAX_SEND_RING: usize = 1 << 16; // 65536

    pub fn new() -> Self {
        Self::new_with_epoch(None)
    }

    pub fn new_at(epoch: Instant) -> Self {
        Self::new_with_epoch(Some(epoch))
    }

    fn new_with_epoch(epoch: Option<Instant>) -> Self {
        Self {
            state: Mutex::new(EstimatorState {
                sent: Vec::new(),
                tags: Vec::new(),
                tag: SentTag::default(),
                retag: false,
                last_rtt: Duration::ZERO,
                rtt_samples: 0,
                srtt: Duration::ZERO,
                rttvar: Duration::ZERO,
                sum: 0,
                ack_sum: 0,
                last_sent_at_us: 0,
                limited_until: 0,
                told: false,
                fated: 0,
                lost: 0,
                late: 0,
                rate: Rate::new(1200),
                held_at: None,
                epoch,
                owd: WindowedMinI64::new(Duration::from_secs(10)),
                queue: Duration::ZERO,
                last: AckReport::default(),
                have_last: false,
                first: true,
                loss_sent: 0.0,
                loss_recv: 0.0,
                loss_counted: 0.0,
                loss_at: None,
                since: [SinceMark::default(); MARKS],
            }),
        }
    }

    pub fn sizes(&self, mss: usize) {
        if mss == 0 {
            return;
        }
        let mut st = self.state.lock();
        if st.rate.mss != mss {
            st.rate.mss = mss;
            st.rate.init_cwnd = INIT_CWND_PACKETS * mss;
        }
    }

    pub fn on_send(&self, ctr: u64, bytes: usize, now: Instant, filler: bool) {
        let mut st = self.state.lock();
        let epoch = *st.epoch.get_or_insert(now);
        if st.sent.is_empty() {
            st.sent.resize(Self::SEND_RING, SendInfo::default());
            st.tags.resize(Self::SEND_RING / TAG_SHARE, SentTag::default());
        }
        let at_us = now.saturating_duration_since(epoch).as_micros() as i64;
        let idle = st.sum == st.ack_sum;
        let limited = filler || st.limited_until > 0 || st.rate.mode == BbrMode::ProbeRtt;
        let (phase, cycle) = if filler {
            (st.rate.phase(true), 0u8)
        } else {
            (st.rate.send_phase(limited), st.rate.cycle_id(limited))
        };

        let need_new_tag = st.retag
            || idle
            || st.tag.n == 0
            || st.tag.limited != limited
            || st.tag.phase != phase
            || st.tag.cycle != cycle;
        if need_new_tag {
            let mut t = SentTag {
                n: st.tag.n.wrapping_add(1),
                delivered: st.last.bytes,
                recv_at_us: st.last.recv_at_micros as i64,
                sent_at_us: st.last_sent_at_us,
                clocked: st.have_last,
                limited,
                phase,
                cycle,
            };
            if t.n == 0 {
                t.n = 1;
            }
            if idle {
                t.sent_at_us = at_us;
                if let Some(d_us) = st.owd.min() {
                    t.recv_at_us = at_us.saturating_add(d_us);
                    t.clocked = true;
                } else {
                    t.clocked = false;
                }
            }
            st.tag = t;
            st.retag = false;
            let tidx = (t.n as usize) & (st.tags.len() - 1);
            st.tags[tidx] = t;
        }

        if phase == CR_PHASE {
            st.rate.cr.sent += bytes as f64;
        }
        if !filler {
            st.sum = st.sum.wrapping_add(bytes as u64);
        }

        let mut idx = (ctr as usize) & (st.sent.len() - 1);
        let inflight = st.sum.saturating_sub(st.ack_sum) as usize;
        if st.sent[idx].set
            && st.sent[idx].sum > st.ack_sum
            && inflight <= 2 * st.rate.cwnd()
            && st.sent.len() < Self::MAX_SEND_RING
        {
            Self::lengthen_locked(&mut st);
            idx = (ctr as usize) & (st.sent.len() - 1);
        }
        st.sent[idx] = SendInfo {
            ctr,
            at_us,
            sum: st.sum,
            tag: st.tag.n,
            bytes: bytes.min(u16::MAX as usize) as u16,
            set: true,
            told: false,
        };
    }

    fn lengthen_locked(st: &mut EstimatorState) {
        let new_sent_len = (st.sent.len() * 2).min(Self::MAX_SEND_RING);
        if new_sent_len <= st.sent.len() {
            return;
        }
        let new_tags_len = (st.tags.len() * 2).max(1);
        let mut sent = vec![SendInfo::default(); new_sent_len];
        let mut tags = vec![SentTag::default(); new_tags_len];
        for &si in &st.sent {
            if si.set {
                sent[(si.ctr as usize) & (new_sent_len - 1)] = si;
            }
        }
        for &g in &st.tags {
            if g.n != 0 {
                tags[(g.n as usize) & (new_tags_len - 1)] = g;
            }
        }
        st.sent = sent;
        st.tags = tags;
    }

    fn tag_of(tags: &[SentTag], n: u32) -> Option<SentTag> {
        if n == 0 || tags.is_empty() {
            return None;
        }
        let g = tags[(n as usize) & (tags.len() - 1)];
        if g.n == n { Some(g) } else { None }
    }

    pub fn on_ack(&self, a: AckReport, now: Instant) -> Sample {
        let mut st = self.state.lock();
        let mut sample = Sample::default();
        let mut rs = RateSample::default();

        let si_idx = if !st.sent.is_empty() {
            let idx = (a.ctr as usize) & (st.sent.len() - 1);
            if st.sent[idx].set && st.sent[idx].ctr == a.ctr && !st.sent[idx].told {
                Some(idx)
            } else {
                None
            }
        } else {
            None
        };

        let mut si_copy = None;
        if let Some(idx) = si_idx {
            let si = st.sent[idx];
            si_copy = Some(si);
            if let Some(epoch) = st.epoch {
                let now_off_us = now.saturating_duration_since(epoch).as_micros() as i64;
                let elapsed_us = now_off_us - si.at_us;
                if elapsed_us >= 0 {
                    let rtt_us = (elapsed_us - a.hold_micros as i64).max(1) as u64;
                    let rtt = Duration::from_micros(rtt_us);
                    sample.rtt = rtt;
                    st.last_rtt = rtt;
                    st.rtt_samples = st.rtt_samples.wrapping_add(1);
                    if st.srtt.is_zero() {
                        st.srtt = rtt;
                        st.rttvar = rtt / 2;
                    } else {
                        let diff = st.srtt.abs_diff(rtt);
                        st.rttvar = (st.rttvar * 3 + diff) / 4;
                        st.srtt = (st.srtt * 7 + rtt) / 8;
                    }
                    let owd_us = (a.recv_at_micros as i64) - si.at_us;
                    let min_owd_us = st.owd.add(owd_us, now);
                    let queue_us = (owd_us - min_owd_us).max(0) as u64;
                    sample.queue = Duration::from_micros(queue_us);
                    st.queue = sample.queue;
                    rs.rtt = rtt;
                    let base = if st.rate.min_rtt.is_zero() || rtt < st.rate.min_rtt {
                        rtt
                    } else {
                        st.rate.min_rtt
                    };
                    rs.out = base + sample.queue;
                    rs.queue = sample.queue;
                    st.rate.cr_rtt(rs.out);
                }
            }
            st.sent[idx].told = true;
        }

        if st.have_last
            && (a.bytes < st.last.bytes || a.packets < st.last.packets || a.number < st.last.number)
        {
            return sample;
        }

        if let Some(si) = si_copy {
            if let Some(g) = Self::tag_of(&st.tags, si.tag) {
                let now_off_us = st
                    .epoch
                    .map(|ep| now.saturating_duration_since(ep).as_micros() as i64)
                    .unwrap_or(si.at_us);
                let mut interval_us = if g.clocked {
                    (a.recv_at_micros as i64) - g.recv_at_us
                } else {
                    now_off_us - g.sent_at_us
                };
                interval_us = interval_us.max(si.at_us - g.sent_at_us);
                let floor_us = if !st.rate.min_rtt.is_zero() {
                    st.rate.min_rtt.as_micros() as i64
                } else {
                    1000
                };
                if interval_us >= floor_us / 2 && interval_us > 0 && a.bytes > g.delivered {
                    rs.rate = ((a.bytes - g.delivered) as f64) / ((interval_us as f64) / 1_000_000.0);
                }
                rs.prior_delivered = g.delivered;
                rs.app_limited = g.limited;
            }
            if si.sum > st.ack_sum {
                st.ack_sum = si.sum;
            }
            st.last_sent_at_us = si.at_us;
        }

        if st.limited_until > 0 && a.bytes > st.limited_until {
            st.limited_until = 0;
        }
        let advanced = !st.have_last || a.bytes > st.last.bytes || a.number > st.last.number;
        if st.have_last || st.first {
            let sent = a.number.saturating_sub(st.last.number);
            if sent > 0 {
                Self::decay_loss_locked(&mut st, now);
                let recv = a.packets.saturating_sub(st.last.packets);
                st.loss_sent += sent as f64;
                st.loss_counted += sent as f64;
                st.loss_recv += recv as f64;
                for sm in &mut st.since {
                    sm.sent += sent as f64;
                    sm.recv += recv as f64;
                }
                Self::span_locked(&mut st, a);
            } else {
                st.late = st.late.wrapping_add(a.packets.saturating_sub(st.last.packets));
            }
        } else {
            Self::decay_loss_locked(&mut st, now);
        }
        st.last = a;
        st.have_last = true;
        st.first = false;
        st.retag = true;
        if advanced {
            let inflight = st.sum.saturating_sub(st.ack_sum) as usize;
            st.rate.on_ack(now, a.bytes, rs, inflight);
        }
        sample
    }

    fn span_locked(st: &mut EstimatorState, a: AckReport) {
        let mut from = st.last.number;
        let to = a.number;
        let sent = to.saturating_sub(from);
        if sent == 0 {
            return;
        }
        let got = a.packets.saturating_sub(st.last.packets).saturating_add(st.late);
        let arrived = got.min(sent);
        st.late = got - arrived;
        st.fated = st.fated.wrapping_add(sent);
        st.lost = st.lost.wrapping_add(sent - arrived);
        let share = (arrived as f64) / (sent as f64);

        if st.sent.is_empty() {
            return;
        }
        let ring = st.sent.len() as u64;
        if sent > ring {
            from = to - ring;
        }
        let base = a.ctr.wrapping_sub(a.number);
        let mask = st.sent.len() - 1;
        let mut kinds: Vec<(u8, u8, f64)> = Vec::new();
        for n in (from + 1)..=to {
            let ctr = base.wrapping_add(n);
            let si = st.sent[(ctr as usize) & mask];
            if !si.set || si.ctr != ctr {
                continue;
            }
            let (phase, cycle) = Self::tag_of(&st.tags, si.tag)
                .map(|g| (g.phase, g.cycle))
                .unwrap_or((PHASE_UNCOUNTED, 0));
            if let Some(last) = kinds.last_mut() {
                if last.0 == phase && last.1 == cycle {
                    last.2 += si.bytes as f64;
                    continue;
                }
            }
            kinds.push((phase, cycle, si.bytes as f64));
        }
        for (phase, cycle, bytes) in kinds {
            let delivered = bytes * share;
            let lost = bytes - delivered;
            st.rate.fate_of(phase, delivered, lost);
            st.rate.cycle_fate_of(cycle, phase, delivered, lost);
            if phase == CR_PHASE {
                st.rate.cr_fate(delivered, lost);
            }
        }
    }

    fn decay_loss_locked(st: &mut EstimatorState, now: Instant) {
        if let Some(prev) = st.loss_at {
            let dt = now.saturating_duration_since(prev).as_secs_f64();
            let decay = (-dt / LOSS_TAU_S).exp();
            st.loss_sent *= decay;
            st.loss_recv *= decay;
            for sm in &mut st.since {
                sm.sent *= decay;
                sm.recv *= decay;
            }
        }
        st.loss_at = Some(now);
    }

    pub fn view(&self) -> PathView {
        let st = self.state.lock();
        let r = &st.rate;
        PathView {
            srtt: st.srtt,
            rttvar: st.rttvar,
            last_rtt: st.last_rtt,
            min_rtt: r.min_rtt,
            queue: st.queue,
            in_flight: st.sum.saturating_sub(st.ack_sum) as usize,
            window: r.cwnd(),
            pacing: r.pacing_rate(st.srtt),
            bandwidth: r.bw.get(),
            bdp: r.bdp(),
            mss: r.mss,
            probe_rtt: r.mode == BbrMode::ProbeRtt,
            delivered: st.last.bytes,
            fated: st.fated,
            lost: st.lost,
            mode: r.mode.as_str(),
            round: r.round,
            filled: r.filled,
            sampled: r.path_sampled,
            told: st.told,
            limited_until: st.limited_until,
            loss_factor: r.loss_factor(),
            loss_below: r.loss_down,
            loss_at: r.loss_up,
            loss_known: r.fate_runs > 0,
            overdriven: r.congested,
            knee: r.knee,
            resume: r.cr.outcome,
            keep: r.keep(),
        }
    }

    pub fn offer(&self, waiting: isize, now: Instant) -> bool {
        let mut st = self.state.lock();
        st.told = true;
        let inflight = st.sum.saturating_sub(st.ack_sum);
        if waiting < 0 {
            let rtt = if st.srtt.is_zero() { INITIAL_RTT } else { st.srtt };
            let held = st
                .held_at
                .is_some_and(|h| now.saturating_duration_since(h) < rtt);
            if held {
                let init_w = st.rate.init_cwnd + 1;
                st.rate.cr_check(now, init_w);
            } else if st.rate.cr.state == CrState::Unvalidated {
                st.rate.cr_check(now, 0);
            }
            let q_thresh = Duration::from_secs_f64(
                st.rate.min_rtt.as_secs_f64() * (STARTUP_QUEUE_RTT - 1.0),
            ) + Duration::from_millis(2);
            let queued = st.queue > q_thresh;
            if held || queued || st.rate.min_rtt.is_zero() {
                st.limited_until = 0;
            } else {
                st.limited_until = st.limited_until.max(st.last.bytes + inflight + 1);
            }
            return st.limited_until > 0;
        }
        let w = waiting as usize;
        st.rate.cr_check(now, w);
        let bw = st.rate.bw.get();
        let bdp = st.rate.bdp() as u64;
        let mss = st.rate.mss;
        let cwnd = st.rate.cwnd();
        if (bw > 0.0 && inflight + (w as u64) < bdp)
            || (bw == 0.0 && w < mss && (inflight as usize) < cwnd)
        {
            st.limited_until = st
                .limited_until
                .max(st.last.bytes + inflight + (w as u64) + 1);
        }
        st.limited_until > 0
    }

    pub fn held(&self, now: Instant) {
        let mut st = self.state.lock();
        st.held_at = Some(now);
        st.limited_until = 0;
    }

    pub fn gap(&self, d: Duration) {
        self.state.lock().rate.gap(d);
    }

    pub fn dry(&self) {
        let mut st = self.state.lock();
        st.limited_until = st.last.bytes + st.sum.saturating_sub(st.ack_sum) + 1;
    }

    pub fn retained(&self) -> Option<StreamResume> {
        let v = self.view();
        if !v.filled || v.bandwidth <= 0.0 || v.min_rtt.is_zero() {
            return None;
        }
        let mut r = StreamResume {
            bandwidth: v.bandwidth,
            min_rtt_s: v.min_rtt.as_secs_f64(),
            loss: if v.loss_known { v.loss_below } else { 0.0 },
            seen: 0.0,
        };
        let (seen, _) = self.loss();
        r.seen = seen;
        Some(r)
    }

    pub fn resume(&self, r: StreamResume) {
        self.state.lock().rate.cr_start(r);
    }

    pub fn seed(&self, rtt: Duration) {
        let mut st = self.state.lock();
        if st.srtt.is_zero() && !rtt.is_zero() {
            st.srtt = rtt;
            st.rttvar = rtt / 2;
        }
    }

    pub fn pacing_rate(&self) -> f64 {
        let st = self.state.lock();
        st.rate.pacing_rate(st.srtt)
    }

    pub fn loss(&self) -> (f64, bool) {
        let st = self.state.lock();
        if st.loss_sent < MIN_LOSS_PACKETS {
            return (0.0, false);
        }
        ((1.0 - st.loss_recv / st.loss_sent).clamp(0.0, 1.0), true)
    }

    pub fn loss_samples(&self) -> f64 {
        self.state.lock().loss_sent
    }

    pub fn loss_counted(&self) -> f64 {
        self.state.lock().loss_counted
    }

    pub fn mark(&self, i: usize) {
        if i < MARKS {
            let mut st = self.state.lock();
            st.since[i] = SinceMark::default();
        }
    }

    pub fn loss_since(&self, i: usize) -> (f64, f64) {
        if i >= MARKS {
            return (0.0, 0.0);
        }
        let st = self.state.lock();
        let s = st.since[i];
        if s.sent <= 0.0 {
            return (0.0, 0.0);
        }
        ((1.0 - s.recv / s.sent).clamp(0.0, 1.0), s.sent)
    }

    pub fn skip_outage(&self) {
        self.state.lock().have_last = false;
    }

    pub fn out_micros(&self) -> Option<i64> {
        self.state.lock().owd.min()
    }

    pub fn reset(&self) {
        let mut st = self.state.lock();
        st.last_rtt = Duration::ZERO;
        st.queue = Duration::ZERO;
        st.srtt = Duration::ZERO;
        st.rttvar = Duration::ZERO;
        let win = st.owd.window;
        st.owd = WindowedMinI64::new(win);
        st.loss_sent = 0.0;
        st.loss_recv = 0.0;
        st.loss_counted = 0.0;
        st.have_last = false;
        st.since = [SinceMark::default(); MARKS];
        st.last = AckReport::default();
        st.last_sent_at_us = 0;
        st.ack_sum = st.sum;
        st.limited_until = 0;
        st.late = 0;
        st.retag = true;
        let mss = st.rate.mss;
        st.rate = Rate::new(mss);
    }

    pub fn reset_loss(&self) {
        let mut st = self.state.lock();
        st.loss_sent = 0.0;
        st.loss_recv = 0.0;
        st.have_last = false;
    }

    pub fn min_rtt(&self) -> Duration {
        self.state.lock().rate.min_rtt
    }

    pub fn min_rtt_s(&self) -> f64 {
        self.state.lock().rate.min_rtt.as_secs_f64()
    }

    pub fn last_rtt(&self) -> Duration {
        self.state.lock().last_rtt
    }

    pub fn last_rtt_s(&self) -> f64 {
        self.state.lock().last_rtt.as_secs_f64()
    }

    pub fn rtt_samples(&self) -> u64 {
        self.state.lock().rtt_samples
    }

    pub fn btl_bw_bps(&self) -> f64 {
        self.state.lock().rate.bw.get()
    }

    #[cfg(test)]
    pub fn ring_len(&self) -> usize {
        self.state.lock().sent.len()
    }
}

/// Receiver-side rolling packet loss tally (`cc.Tally`), used by `TsubasaLink` to
/// estimate inbound path loss for statistical `10^-6` failover.
#[derive(Debug, Clone, Default)]
pub struct LossTally {
    sent: f64,
    recv: f64,
    counted: f64,
    at: Option<Instant>,
    last_sent: u64,
    last_recv: u64,
    have: bool,
}

impl LossTally {
    pub fn add(&mut self, sent: u64, recv: u64, now: Instant) {
        if let Some(prev) = self.at {
            let dt = now.saturating_duration_since(prev).as_secs_f64();
            let decay = (-dt / LOSS_TAU_S).exp();
            self.sent *= decay;
            self.recv *= decay;
        }
        self.at = Some(now);
        if self.have && sent >= self.last_sent && recv >= self.last_recv {
            let ds = (sent - self.last_sent) as f64;
            self.sent += ds;
            self.recv += (recv - self.last_recv) as f64;
            self.counted += ds;
        }
        self.last_sent = sent;
        self.last_recv = recv;
        self.have = true;
    }

    pub fn loss(&self) -> (f64, f64, bool) {
        if self.sent < MIN_LOSS_PACKETS {
            return (0.0, self.sent, false);
        }
        ((1.0 - self.recv / self.sent).clamp(0.0, 1.0), self.sent, true)
    }

    pub fn counted(&self) -> f64 {
        self.counted
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_binomial_and_fisher_match_upstream() {
        // 50% baseline with 64 trials: 32 is expected; 50 is way past 5e-4; 14 is way below 5e-4.
        assert!(!too_many(64, 32, 0.5));
        assert!(too_many(64, 50, 0.5));
        assert!(!too_few(64, 32, 0.5));
        assert!(too_few(64, 14, 0.5));

        // 0.25 baseline, 64 trials: 16 expected; 35 lost has p < 5e-4, 3 lost has p < 5e-4.
        assert!(too_many(64, 35, 0.25));
        assert!(too_few(64, 3, 0.25));
        assert!(!too_many(64, 22, 0.25));

        // Fisher exact test: identical proportions -> p near 1; 50/100 vs 5/100 -> p << 5e-4.
        assert!(more_than(100, 20, 100, 20) > 0.5);
        assert!(more_than(100, 50, 100, 5) < LOSS_ALARM);
    }

    #[test]
    fn path_estimator_lengthen_up_to_65536_and_receiver_clock_queue() {
        let base = Instant::now();
        let est = PathEstimator::new_at(base);
        est.sizes(1200);
        // Lazy allocation
        assert_eq!(est.ring_len(), 0);

        // Give it a huge bandwidth so 2 * cwnd() > 16384 * 1200 bytes (~20 MB), triggering lengthen().
        // 100 ms RTT at 200 MB/s -> BDP = 20 MB -> cwnd >= 40 MB.
        est.on_send(0, 1200, base, false);
        est.on_ack(
            AckReport {
                ctr: 0,
                number: 0,
                packets: 1,
                bytes: 1200,
                recv_at_micros: 50_000, // 50ms OWD
                hold_micros: 0,
            },
            base + Duration::from_millis(100),
        );
        // Send ctr=1 to open the flight (idle -> recv_at_us = 100ms + 50ms = 150ms),
        // then send ctr=2 while ctr=1 is still in-flight so ctr=2 shares the flight's tag.
        est.on_send(1, 1200, base + Duration::from_millis(100), false);
        est.on_send(2, 1200, base + Duration::from_millis(200), false);
        est.on_ack(
            AckReport {
                ctr: 2,
                number: 2,
                packets: 3,
                bytes: 20_000_000, // ~20 MB delivered in 100ms (250ms - 150ms) = 200 MB/s
                recv_at_micros: 250_000,
                hold_micros: 0,
            },
            base + Duration::from_millis(300),
        );
        assert!(est.view().window > 20_000_000);

        // Send > 16384 packets unacked within 2*cwnd -> ring lengthens from 16384 to 32768, capped <= 65536.
        for c in 3..20_000u64 {
            est.on_send(c, 1200, base + Duration::from_millis(300) + Duration::from_micros(c), false);
        }
        assert_eq!(est.ring_len(), 32768);

        for c in 20_000..70_000u64 {
            est.on_send(c, 1200, base + Duration::from_millis(300) + Duration::from_micros(c), false);
        }
        assert_eq!(est.ring_len(), PathEstimator::MAX_SEND_RING);

        // Verify receiver-clock OWD queue isolates outbound queue from return-path delay.
        let est2 = PathEstimator::new_at(base);
        est2.on_send(1, 1200, base, false);
        let s1 = est2.on_ack(
            AckReport {
                ctr: 1,
                number: 1,
                packets: 1,
                bytes: 1200,
                recv_at_micros: 1_000_000, // arbitrary peer clock offset
                hold_micros: 0,
            },
            base + Duration::from_millis(50),
        );
        assert_eq!(s1.rtt, Duration::from_millis(50));
        assert_eq!(s1.queue, Duration::ZERO);

        // Packet 2 sent at +100ms, arrives at receiver with +0ms extra outbound queue (1_100_000us),
        // but return path took +80ms extra (RTT=130ms). Outbound queue MUST stay 0!
        est2.on_send(2, 1200, base + Duration::from_millis(100), false);
        let s2 = est2.on_ack(
            AckReport {
                ctr: 2,
                number: 2,
                packets: 2,
                bytes: 2400,
                recv_at_micros: 1_100_000,
                hold_micros: 0,
            },
            base + Duration::from_millis(230),
        );
        assert_eq!(s2.rtt, Duration::from_millis(130));
        assert_eq!(s2.queue, Duration::ZERO, "return-path queue must not inflate outbound queue");
    }

    #[test]
    fn drain_exits_with_loss_factor_scaling_under_high_loss() {
        let mut r = Rate::new(1200);
        let t0 = Instant::now();
        r.min_rtt = Duration::from_millis(100);
        r.min_at = Some(t0);
        r.bw.update(1, 1_000_000.0); // BDP = 100_000 B
        r.fate_runs = 1;
        r.loss_down = 0.70; // loss_factor = 1/0.3 = 3.333 -> scaled BDP = 333_333 B
        r.mode = BbrMode::Drain;
        r.filled = true;
        r.top_open = false;

        // With 200_000 B in flight (> raw BDP 100_000 B, <= scaled 333_333 B), Drain MUST exit to ProbeBw!
        r.on_ack(t0 + Duration::from_millis(100), 100_000, RateSample::default(), 200_000);
        assert_eq!(r.mode, BbrMode::ProbeBw);
    }
}
