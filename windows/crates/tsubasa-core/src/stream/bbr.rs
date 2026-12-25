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
    #[serde(default)]
    pub more: bool,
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
    seeded: bool,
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
            seeded: false,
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

// MARK: - Passive Length-Drop Detector (`internal/cc/lengths.go`)

const LENGTH_STEP: usize = 32;
const LENGTH_DOUBT: f64 = 1e-9;
const LENGTH_REPORTS: usize = 3;

#[derive(Debug, Clone, Copy, Default)]
struct Alike {
    n: usize,
    least: usize,
    most: usize,
    bytes: usize,
}

impl Alike {
    fn add(&mut self, b: Alike) {
        if b.n > 0 {
            if self.n == 0 {
                self.least = b.least;
            }
            self.n += b.n;
            self.least = self.least.min(b.least);
            self.most = self.most.max(b.most);
            self.bytes += b.bytes;
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct GoneLen {
    n: usize,
    reports: usize,
    others: usize,
    others_lost: usize,
}

#[derive(Debug, Clone, Copy, Default)]
struct AboveLen {
    n: usize,
    came: usize,
    reports: usize,
    others: usize,
    others_lost: usize,
}

#[derive(Debug, Clone)]
struct Lengths {
    tells: [Alike; 64],
    early: [Alike; 64],
    some: u64,
    some_e: u64,
    n: usize,
    gone: [GoneLen; 64],
    above: [AboveLen; 64],
    passes: usize,
    drops: usize,
}

impl Default for Lengths {
    fn default() -> Self {
        Self {
            tells: [Alike::default(); 64],
            early: [Alike::default(); 64],
            some: 0,
            some_e: 0,
            n: 0,
            gone: [GoneLen::default(); 64],
            above: [AboveLen::default(); 64],
            passes: 0,
            drops: 0,
        }
    }
}

fn xlog(x: f64, y: f64) -> f64 {
    if x == 0.0 {
        0.0
    } else {
        x * (x / y).ln()
    }
}

impl Lengths {
    fn add(&mut self, bytes: usize, early: bool) {
        let k = (bytes / LENGTH_STEP).min(self.tells.len() - 1);
        let item = Alike {
            n: 1,
            least: bytes,
            most: bytes,
            bytes,
        };
        if early {
            self.early[k].add(item);
            self.some_e |= 1u64 << k;
        } else {
            self.tells[k].add(item);
            self.some |= 1u64 << k;
        }
        self.n += 1;
    }

    fn came(&mut self, bytes: usize) {
        let k = (bytes / LENGTH_STEP).min(self.gone.len() - 1);
        self.gone[k] = GoneLen::default();
        for g in &mut self.above[..=k] {
            *g = AboveLen::default();
        }
        self.passes = self.passes.max(bytes);
        if bytes >= self.drops {
            self.drops = 0;
        }
    }

    fn judge(&mut self, lost: isize, lost_bytes: isize) -> usize {
        let mut vanished = 0usize;
        if lost >= 0 && self.some != 0 {
            vanished = self.too_long(lost as usize, lost_bytes);
        }
        let mut left = self.some;
        while left != 0 && lost >= 0 {
            let k = left.trailing_zeros() as usize;
            left &= left - 1;
            let n = self.tells[k].n;
            let came = if lost == 0 {
                self.tells[k].most
            } else {
                self.tells[k].least
            };
            let (most, least) = self.among(k, lost as usize, lost_bytes);
            if most < 0 {
                // ends disagree
            } else if (most as usize) < n {
                self.came(came);
            } else if least as usize == n && (lost as usize) < self.n {
                let g = &mut self.gone[k];
                g.n += n;
                g.reports += 1;
                g.others += self.n - n;
                g.others_lost += (lost as usize) - n;
                let loss = ((g.others_lost + 1) as f64) / ((g.others + 2) as f64);
                if g.reports >= LENGTH_REPORTS
                    && (g.n as f64) >= LENGTH_DOUBT.ln() / loss.ln()
                    && vanished == 0
                {
                    vanished = (k * LENGTH_STEP).max(1);
                    self.gone[k] = GoneLen::default();
                    if self.passes <= vanished + LENGTH_STEP {
                        self.passes = 0;
                        self.drops = vanished;
                    }
                }
            }
        }
        let mut clear_mask = self.some | self.some_e;
        while clear_mask != 0 {
            let k = clear_mask.trailing_zeros() as usize;
            clear_mask &= clear_mask - 1;
            self.tells[k] = Alike::default();
            self.early[k] = Alike::default();
        }
        self.some = 0;
        self.some_e = 0;
        self.n = 0;
        vanished
    }

    fn among(&self, k: usize, lost: usize, lost_bytes: isize) -> (isize, isize) {
        let mut others = Alike::default();
        let mut left = (self.some & !(1u64 << k)) | self.some_e;
        while left != 0 {
            let i = left.trailing_zeros() as usize;
            left &= left - 1;
            if i != k {
                others.add(self.tells[i]);
            }
            others.add(self.early[i]);
        }
        let own = self.tells[k];
        let mut most = -1isize;
        let mut least = -1isize;
        let mut j = own.n.min(lost) as isize;
        while j >= 0 && lost - (j as usize) <= others.n {
            let ju = j as usize;
            let rest = (lost - ju) as isize;
            if lost_bytes - (ju * own.least) as isize >= rest * (others.least as isize)
                && lost_bytes - (ju * own.most) as isize <= rest * (others.most as isize)
            {
                if most < 0 {
                    most = j;
                }
                least = j;
            }
            j -= 1;
        }
        (most, least)
    }

    fn too_long(&mut self, lost: usize, lost_bytes: isize) -> usize {
        let mut long = Alike::default();
        let mut short = Alike::default();
        let mut short_early = Alike::default();
        let mut left = self.some | self.some_e;
        while left != 0 {
            let k = left.trailing_zeros() as usize;
            left &= left - 1;
            short.add(self.tells[k]);
            short_early.add(self.early[k]);
        }
        let arrived = self.n.saturating_sub(lost);
        let in_bytes = ((short.bytes + short_early.bytes) as isize) - lost_bytes;
        if in_bytes < 0 {
            return 0;
        }
        let in_u = in_bytes as usize;
        let mut n = 0usize;
        let mut surest = 0.0f64;
        let mut from = 0usize;
        for k in (1..self.tells.len()).rev() {
            let t = self.tells[k];
            let e = self.early[k];
            if t.n + e.n > 0 {
                long.add(t);
                long.add(e);
                n += t.n;
                short.n -= t.n;
                short.bytes -= t.bytes;
                short_early.n -= e.n;
                short_early.bytes -= e.bytes;
                if arrived > short.n + short_early.n || in_u > short.bytes + short_early.bytes {
                    self.came(long.least);
                    break;
                }
            }
            if n == 0 || long.least == 0 {
                continue;
            }
            let came = n.min(in_u / long.least);
            let short_came = (arrived as isize) - (came as isize) - (short_early.n as isize);
            if short_came <= 0 {
                continue;
            }
            let sc = short_came as usize;
            let g = &mut self.above[k];
            g.n += n;
            g.came += came;
            g.reports += 1;
            g.others += short.n;
            g.others_lost += short.n.saturating_sub(sc);
            if g.reports >= LENGTH_REPORTS {
                let pass = 1.0 - ((g.others_lost + 1) as f64) / ((g.others + 2) as f64);
                let share = (g.came as f64) / (g.n as f64);
                if share < pass {
                    let u = (g.n as f64) * (xlog(share, pass) + xlog(1.0 - share, 1.0 - pass));
                    let thresh = surest.max(-LENGTH_DOUBT.ln());
                    if u > thresh {
                        surest = u;
                        from = k * LENGTH_STEP;
                    }
                }
            }
        }
        if from > 0 {
            for g in &mut self.above {
                *g = AboveLen::default();
            }
            self.passes = 0;
            self.drops = from;
        }
        from
    }
}

// MARK: - BBR Rate Controller (`internal/cc/rate.go`)

pub const INITIAL_RTT: Duration = Duration::from_millis(300);
pub const FIRST_WINDOW: usize = 32;
pub const FULL_ROUNDS: usize = 3;
pub const START_GAIN: f64 = BBR_HIGH_GAIN;
pub const CYCLE_ROUNDS: usize = PROBE_BW_GAINS.len();

const BBR_HIGH_GAIN: f64 = 2.885;
const LOSS_ROUND_PACKETS: usize = 32;
const LOSS_ROUNDS_OVER: usize = 2;
const ALIKE_SHARE: f64 = 0.6;
const STARTUP_QUEUE_RTT: f64 = 1.25;
const STARTUP_QUEUE_ROUNDS: usize = FULL_ROUNDS;
const FULL_GROWTH: f64 = 1.25;
const BW_ROUNDS: usize = 10;
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const MIN_CWND_PACKETS: usize = 4;
const INIT_CWND_PACKETS: usize = FIRST_WINDOW;
const PHASE_CRUISE: u8 = 1;
const PHASE_UNCOUNTED: u8 = 3;
const KNEE_PACKETS: f64 = 30.0;
const MOOD_ROUNDS: usize = 32;
const PROBE_OVER: f64 = 0.25;
const MARGIN: f64 = 0.012;
const PROBE_BW_GAINS: [f64; 8] = [1.0 + PROBE_OVER, 1.0 - PROBE_OVER, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

#[derive(Debug, Clone, Copy, Default)]
struct Mood {
    now: PhaseFate,
    n: usize,
    mean: f64,
    v: f64,
}

impl Mood {
    fn round(&mut self, mss: f64) {
        let all = self.now.delivered + self.now.lost;
        if all < KNEE_PACKETS * mss {
            return;
        }
        self.n = (self.n + 1).min(MOOD_ROUNDS);
        let d = self.now.lost / all - self.mean;
        let a = 1.0 / (self.n as f64);
        self.mean += a * d;
        self.v = (1.0 - a) * (self.v + a * d * d);
        self.now = PhaseFate::default();
    }
}

#[derive(Debug, Clone, Copy)]
struct WindowedMinDuration {
    window: Duration,
    cur: Duration,
    prev: Duration,
    cur_at: Option<Instant>,
    have_cur: bool,
    have_prev: bool,
}

impl WindowedMinDuration {
    fn new(window: Duration) -> Self {
        Self {
            window,
            cur: Duration::ZERO,
            prev: Duration::ZERO,
            cur_at: None,
            have_cur: false,
            have_prev: false,
        }
    }

    fn add(&mut self, v: Duration, now: Instant) -> Duration {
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

    fn min(&self) -> Option<Duration> {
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

    fn scale(&mut self, by: f64) {
        for sl in &mut self.slots {
            sl.v *= by;
        }
        self.max *= by;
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
    sent: Option<Instant>,
    cruised: bool,
}

pub struct Rate {
    mss: usize,
    init_cwnd: usize,

    mode: BbrMode,
    pacing_gain: f64,
    cwnd_gain: f64,

    bw: MaxFilter,
    bw_round: u64,
    fed: bool,
    min_rtt: Duration,
    min_at: Option<Instant>,
    own: Duration,
    least: WindowedMinDuration,
    trip: Duration,
    trip_now: Duration,
    last_rtt: Duration,
    last_sent: Option<Instant>,

    round: u64,
    next_round_at: u64,
    full_bw: f64,
    full_bw_rounds: usize,
    filled: bool,
    path_sampled: bool,
    cycle_idx: usize,
    cycle_at: Option<Instant>,
    probe_rtt_from: u64,
    probe_rtt_min: Duration,

    round_min_rtt: Duration,
    inflated_round: usize,
    inflated_bw: f64,
    hold: bool,
    ceiling: f64,

    fate: [PhaseFate; 2],
    loss_down: f64,
    loss_up: f64,
    fate_runs: usize,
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
    probe_bw: f64,
    probe_q: Duration,
    probed: Option<Instant>,
    over: f64,
    empty_for: Duration,
    probed_from: Option<Instant>,
    sought: Option<Instant>,
    cyc: [CycleFate; 4],
    sum: [PhaseFate; 3],
    sum_cruise: f64,
    sum_cycles: f64,
    mood: Mood,

    round_fate: PhaseFate,
    round_at: Option<Instant>,
    last_round: f64,
    prev_round: f64,
    loss_rounds: usize,

    last_fate: PhaseFate,
    top_fate: PhaseFate,
    top_open: bool,
    drained: bool,

    cr: Careful,
    still: Option<Instant>,

    gap_mean: Duration,
    gap_dev: Duration,
    q_round: Duration,
    q_last: Duration,
    q_seen: bool,
    sent_from: Option<Instant>,
    sent_for: Duration,
    thirds: [Duration; 3],
    seen: [bool; 3],
    mixed: bool,
    cut_at: Option<Instant>,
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
            bw_round: 0,
            fed: false,
            min_rtt: Duration::ZERO,
            min_at: None,
            own: Duration::ZERO,
            least: WindowedMinDuration::new(MIN_RTT_WINDOW),
            trip: Duration::ZERO,
            trip_now: Duration::ZERO,
            last_rtt: Duration::ZERO,
            last_sent: None,
            round: 0,
            next_round_at: 0,
            full_bw: 0.0,
            full_bw_rounds: 0,
            filled: false,
            path_sampled: false,
            cycle_idx: 0,
            cycle_at: None,
            probe_rtt_from: 0,
            probe_rtt_min: Duration::ZERO,
            round_min_rtt: Duration::ZERO,
            inflated_round: 0,
            inflated_bw: 0.0,
            hold: false,
            ceiling: 0.0,
            fate: [PhaseFate::default(); 2],
            loss_down: 0.0,
            loss_up: 0.0,
            fate_runs: 0,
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
            probe_bw: 0.0,
            probe_q: Duration::ZERO,
            probed: None,
            over: PROBE_OVER,
            empty_for: Duration::ZERO,
            probed_from: None,
            sought: None,
            cyc: [CycleFate::default(); 4],
            sum: [PhaseFate::default(); 3],
            sum_cruise: 0.0,
            sum_cycles: 0.0,
            mood: Mood::default(),
            round_fate: PhaseFate::default(),
            round_at: None,
            last_round: 0.0,
            prev_round: 0.0,
            loss_rounds: 0,
            last_fate: PhaseFate::default(),
            top_fate: PhaseFate::default(),
            top_open: false,
            drained: false,
            cr: Careful::default(),
            still: None,
            gap_mean: Duration::ZERO,
            gap_dev: Duration::ZERO,
            q_round: Duration::ZERO,
            q_last: Duration::ZERO,
            q_seen: false,
            sent_from: None,
            sent_for: Duration::ZERO,
            thirds: [Duration::ZERO; 3],
            seen: [false; 3],
            mixed: false,
            cut_at: None,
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
        if !rs.rtt.is_zero() && (self.trip_now.is_zero() || rs.rtt < self.trip_now) {
            self.trip_now = rs.rtt;
        }
        if rs.out > Duration::ZERO && !self.sent_for.is_zero() {
            if !rs.cruised {
                self.mixed = true;
            } else if let (Some(sent), Some(sf)) = (rs.sent, self.sent_from) {
                if sent >= sf {
                    let i = ((3 * sent.saturating_duration_since(sf).as_nanos())
                        / self.sent_for.as_nanos().max(1)) as usize;
                    if i < 3 && (!self.seen[i] || rs.queue < self.thirds[i]) {
                        self.thirds[i] = rs.queue;
                        self.seen[i] = true;
                    }
                }
            }
        }
        if rs.prior_delivered >= self.next_round_at {
            self.round = self.round.wrapping_add(1);
            self.next_round_at = delivered;
            if self.fed {
                self.bw_round = self.bw_round.wrapping_add(1);
                self.fed = false;
                if self.q_seen && self.q_round > self.keep() {
                    self.bw_round = self.bw_round.wrapping_add(2);
                }
            }
            if !self.trip_now.is_zero() {
                self.trip = self.trip_now;
                self.trip_now = Duration::ZERO;
            }
            self.prev_round = self.last_round;
            self.last_round = 0.0;
            if let Some(ra) = self.round_at {
                let d = now.saturating_duration_since(ra).as_secs_f64();
                if d > 0.0 {
                    self.last_round = self.round_fate.delivered / d;
                }
            }
            self.check_full_pipe(rs);
            if self.q_seen {
                self.give_way(now);
                let round_dur = self
                    .round_at
                    .map(|ra| now.saturating_duration_since(ra))
                    .unwrap_or(Duration::ZERO);
                let grew = self.q_round.saturating_sub(self.q_last);
                self.check_overfull(rs.app_limited, grew, round_dur);
                self.q_last = self.q_round;
                self.q_seen = false;
            }
            self.check_startup_queue(rs.app_limited);
            self.round_min_rtt = Duration::ZERO;
            let f = self.round_fate;
            if self.mode == BbrMode::Startup {
                self.top_fate = PhaseFate {
                    delivered: self.last_fate.delivered + f.delivered,
                    lost: self.last_fate.lost + f.lost,
                };
                self.last_fate = f;
            }
            if f.delivered + f.lost >= (LOSS_ROUND_PACKETS * self.mss) as f64 && self.past_line(f)
            {
                self.loss_rounds += 1;
            } else {
                self.loss_rounds = 0;
            }
            self.mood.round(self.mss as f64);
            self.weigh_loss();
            if let Some(ra) = self.round_at {
                self.sent_from = Some(ra);
                self.sent_for = now.saturating_duration_since(ra);
            }
            self.seen = [false; 3];
            self.mixed = false;
            self.round_fate = PhaseFate::default();
            self.round_at = Some(now);
            self.overrun();
        }
        if rs.rate > 0.0 && (!rs.app_limited || rs.rate > self.bw.get()) {
            let mut rate = rs.rate;
            if self.knee > 0.0 && rate > self.knee {
                rate = self.knee;
            }
            self.bw.update(self.bw_round, rate);
            self.fed = self.fed || !rs.app_limited;
            self.path_sampled = self.path_sampled || !rs.app_limited;
        }

        let stale = !self.min_rtt.is_zero()
            && self
                .min_at
                .is_some_and(|t| now.saturating_duration_since(t) > MIN_RTT_WINDOW);
        if !rs.rtt.is_zero() {
            self.least.add(rs.rtt, now);
            if !self.last_rtt.is_zero() && rs.rtt > self.last_rtt {
                let leapt = rs.rtt - self.last_rtt;
                let gap_sent = rs
                    .sent
                    .zip(self.last_sent)
                    .map(|(a, b)| a.saturating_duration_since(b))
                    .unwrap_or(Duration::ZERO);
                if self.held(rs.rtt)
                    && leapt > rs.rtt.saturating_sub(self.min_rtt) / 2
                    && leapt > gap_sent * 2
                {
                    self.min_rtt = rs.rtt;
                    self.min_at = Some(now);
                }
            }
            self.last_rtt = rs.rtt;
            self.last_sent = rs.sent;
            if self.min_rtt.is_zero()
                || rs.rtt <= self.min_rtt
                || (stale && rs.app_limited && self.mode != BbrMode::ProbeRtt)
            {
                if self.min_rtt.is_zero() || rs.rtt > self.min_rtt || self.own > rs.rtt {
                    self.own = rs.rtt;
                }
                self.min_rtt = rs.rtt;
                self.min_at = Some(now);
            } else if rs.rtt <= self.min_rtt + self.keep() && self.mode != BbrMode::ProbeRtt {
                self.min_at = Some(now);
            }
            if self.mode == BbrMode::ProbeRtt
                && self.probe_rtt_from > 0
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
                        && self.q_last <= self.a_queue()
                        && self.ceiling == 0.0
                        && !self.hold;
                    self.queues = self.q_last > self.keep();
                }
            }
            BbrMode::Drain => {
                if (inflight as f64) <= (self.bdp() as f64) * self.loss_factor() {
                    self.drained = true;
                    if self.top_open {
                        self.pacing_gain = PROBE_BW_GAINS[1];
                    } else {
                        self.enter_probe_bw(now);
                        if !rs.app_limited && self.held(self.trip) {
                            self.ask(1.0);
                        }
                    }
                }
            }
            BbrMode::ProbeBw => {
                if self.still.is_some_and(|s| now < s) {
                    self.pacing_gain = 1.0;
                    self.cycle_idx = self.cycle_idx.max(2);
                    self.cycle_at = Some(now);
                    self.probed = None;
                } else if self
                    .probed
                    .is_some_and(|p| rs.sent.is_some_and(|s| s > p))
                {
                    self.probed = None;
                    self.sought = self.probed_from;
                    let rose = self.probe_rose();
                    if rose || !self.cyc[(self.cycles % 4) as usize].full {
                        self.sought = None;
                    }
                    if rose {
                        self.over = (2.0 * self.over).min(BBR_HIGH_GAIN - 1.0);
                        self.cyc[(self.cycles % 4) as usize].full = false;
                        self.begin_probe(now);
                    } else {
                        self.over = PROBE_OVER;
                        self.advance_cycle(now, inflight);
                    }
                } else {
                    self.advance_cycle(now, inflight);
                }
            }
            BbrMode::ProbeRtt => {
                if self.probe_rtt_from == 0 {
                    if inflight <= self.cwnd() {
                        self.probe_rtt_from = self.round.wrapping_add(1);
                        self.next_round_at = delivered;
                    }
                } else if self.round >= self.probe_rtt_from {
                    if !self.probe_rtt_min.is_zero() {
                        self.min_rtt = self.probe_rtt_min;
                    }
                    self.trip = self.min_rtt;
                    self.own = self.min_rtt;
                    self.min_at = Some(now);
                    if self.filled {
                        self.enter_probe_bw(now);
                    } else {
                        self.enter_startup();
                    }
                }
            }
        }

        if self.mode != BbrMode::ProbeRtt
            && !self.min_rtt.is_zero()
            && self.still.is_none_or(|s| now >= s)
            && (self
                .min_at
                .is_some_and(|t| now.saturating_duration_since(t) > MIN_RTT_WINDOW)
                || (!rs.app_limited && self.held(self.trip)))
        {
            self.ask(0.5);
        }
    }

    fn ask(&mut self, share: f64) {
        self.mode = BbrMode::ProbeRtt;
        self.pacing_gain = 1.0;
        self.cwnd_gain = share;
        self.probe_rtt_from = 0;
        self.probe_rtt_min = Duration::ZERO;
    }

    fn held(&self, rtt: Duration) -> bool {
        self.mode == BbrMode::ProbeBw && rtt > self.min_rtt + self.own + self.keep()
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
        if self.round_min_rtt <= limit {
            self.inflated_round = 0;
            return;
        }
        self.inflated_round += 1;
        if self.inflated_round == 1 {
            self.inflated_bw = self.bw.get();
        }
        if self.inflated_round >= STARTUP_QUEUE_ROUNDS {
            self.filled = self.bw.get() <= FULL_GROWTH * self.inflated_bw;
            self.inflated_round = 0;
        }
    }

    fn check_overfull(&mut self, app_limited: bool, grew: Duration, t: Duration) {
        if self.mode == BbrMode::Startup
            && !self.hold
            && !app_limited
            && !t.is_zero()
            && grew > t / 2
            && grew > self.a_queue()
            && self.last_round <= FULL_GROWTH * self.prev_round
        {
            self.filled = true;
        }
    }

    fn a_queue(&self) -> Duration {
        Duration::from_secs_f64(self.min_rtt.as_secs_f64() * (STARTUP_QUEUE_RTT - 1.0))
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
                    PHASE_CRUISE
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
        if phase == 1 {
            self.mood.now.lost += lost;
            self.mood.now.delivered += delivered;
        }
        self.fold_fate();
    }

    fn fold_fate(&mut self) {
        let d = self.fate[0];
        if self.fate_runs == 0
            && d.delivered + d.lost >= (LOSS_ROUND_PACKETS * self.mss) as f64
        {
            self.weigh_loss();
            if self.top_open {
                self.top_open = false;
                self.again_on_line(d);
            }
        }
    }

    fn weigh_loss(&mut self) {
        let keep = 1.0 - 1.0 / (PROBE_BW_GAINS.len() as f64);
        let d = self.fate[0];
        let u = self.fate[1];
        let nd = d.delivered + d.lost;
        let nu = u.delivered + u.lost;
        let some = (LOSS_ROUND_PACKETS * self.mss) as f64;
        if self.fate_runs == 0 && nd < some {
            return;
        }
        self.fate_runs += 1;
        self.loss_down = d.lost / nd.max(1.0);
        self.loss_up = u.lost / nu.max(1.0);
        self.congested = nu > 0.0 && self.loss_up > self.loss_down + 0.02f64.max(self.loss_down / 2.0);
        if nd * keep >= 2.0 * some {
            for f in &mut self.fate {
                f.delivered *= keep;
                f.lost *= keep;
            }
        }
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
        // PR #27: clear q_probe on every new gain cycle so stale probe queues cannot persist.
        self.probe_bw = self.bw.get();
        self.probe_q = self.q_last;
        self.q_probe = Duration::ZERO;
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
        const DOWN: usize = 0;
        const CRUISE: usize = 1;
        const PROBE: usize = 2;
        self.sum_cruise = self.sum_cruise * 3.0 / 4.0 + c.cruise.as_secs_f64();
        self.sum_cycles = self.sum_cycles * 3.0 / 4.0 + 1.0;
        let mut l = [0.0f64; 3];
        let mut sd = [0.0f64; 3];
        let mut all = PhaseFate::default();
        for k in 0..3 {
            self.sum[k].delivered = self.sum[k].delivered * 3.0 / 4.0 + c.fate[k].delivered;
            self.sum[k].lost = self.sum[k].lost * 3.0 / 4.0 + c.fate[k].lost;
            all.delivered += self.sum[k].delivered;
            all.lost += self.sum[k].lost;
        }
        let p = all.lost / (all.delivered + all.lost).max(1.0);
        let min_rtt_s = self.min_rtt.as_secs_f64().max(1e-6);
        for k in 0..3 {
            let tot = self.sum[k].delivered + self.sum[k].lost;
            let n = tot / (self.mss as f64);
            if n < KNEE_PACKETS || self.sum_cruise <= 0.0 {
                return;
            }
            l[k] = self.sum[k].lost / tot;
            let rounds = if k == CRUISE {
                (self.sum_cruise / min_rtt_s).max(1.0)
            } else {
                self.sum_cycles.max(1.0)
            };
            sd[k] = (self.mood.v / rounds + p * (1.0 - p) / n).max(0.0).sqrt();
        }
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
            self.bw.reset(self.bw_round, self.knee);
            self.raised = true;
            self.knee_clean = 0;
            self.judge_anew();
        } else if none {
            self.fruitless += 1;
            self.knee_clean = 0;
        } else if room {
            self.fruitless = 0;
        }
    }

    fn set_knee(&mut self, v: f64) {
        self.knee = v;
        self.bw.reset(self.bw_round, v);
        self.knee_step = 1.0 / 32.0;
        self.knee_clean = 0;
        self.fruitless = 0;
        self.judge_anew();
    }

    fn judge_anew(&mut self) {
        self.sum = [PhaseFate::default(); 3];
        self.sum_cruise = 0.0;
        self.sum_cycles = 0.0;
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
            self.bw.reset(self.bw_round, hi);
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
        if more_than(tn, tk, n, lost) < LOSS_ALARM {
            let v = self.bw.get();
            if v > 0.0
                && !self.queues
                && self.bdp_gain(PROBE_BW_GAINS[1]) >= (KNEE_PACKETS as usize) * self.mss
            {
                self.set_knee(v);
            }
        } else if lost > 0 {
            let denom = tn + n;
            if denom > 0 {
                let total_lost = tk + lost;
                self.loss_down = (total_lost as f64) / (denom as f64);
                self.fate[0] = PhaseFate {
                    delivered: ((denom - total_lost) as f64) * (self.mss as f64),
                    lost: (total_lost as f64) * (self.mss as f64),
                };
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
        if bw >= self.full_bw * FULL_GROWTH {
            self.full_bw = bw;
            self.full_bw_rounds = 0;
            return;
        }
        self.full_bw_rounds += 1;
        if self.full_bw_rounds >= FULL_ROUNDS {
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
        if self.pacing_gain > 1.0 {
            if !elapsed {
                return;
            }
            self.probed = Some(now);
        } else if self.pacing_gain < 1.0 {
            if self
                .cycle_at
                .is_some_and(|at| now.saturating_duration_since(at) <= self.empty_for)
                && (inflight as f64) > (self.bdp() as f64) * self.loss_factor()
            {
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
            0 => {
                self.begin_probe(now);
                return;
            }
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
        self.pacing_gain = 1.0;
        if self.cycle_idx == 1 && !self.skip {
            self.pacing_gain = (1.0 - self.over).max(0.25);
            self.empty_for = Duration::from_secs_f64(
                self.min_rtt.as_secs_f64() * self.over / (1.0 - self.pacing_gain),
            );
        }
        self.cycle_at = Some(now);
    }

    fn begin_probe(&mut self, now: Instant) {
        self.begin_cycle(true);
        self.probed_from = Some(now);
        self.cycle_idx = 0;
        self.cycle_at = Some(now);
        self.pacing_gain = if self.skip { 1.0 } else { 1.0 + self.over };
    }

    fn probe_rose(&self) -> bool {
        !self.skip
            && self.knee == 0.0
            && self.bw.get() > self.probe_bw * (1.0 + self.over / 2.0)
            && self.q_last.max(self.keep()) <= self.probe_q.max(self.keep())
    }

    fn give_way(&mut self, now: Instant) {
        if self.mode != BbrMode::ProbeBw
            || self.mixed
            || self.seen != [true, true, true]
            || self
                .sent_from
                .zip(self.cut_at)
                .is_some_and(|(sf, cut)| sf < cut)
        {
            return;
        }
        let q = self.thirds;
        let k = self.keep();
        if q[0] > q[1] + k
            && q[1] > q[2] + k
            && self.cycle_idx >= 2
            && self.probed.is_none()
        {
            self.begin_probe(now);
            return;
        }
        let g1 = q[1].max(k).saturating_sub(q[0].max(k));
        let g2 = q[2].max(k).saturating_sub(q[1].max(k));
        let g = g1.min(g2);
        if !g.is_zero() && !self.sent_for.is_zero() {
            self.bw
                .scale(1.0 / (1.0 + 3.0 * g.as_secs_f64() / self.sent_for.as_secs_f64()));
            self.cut_at = Some(now);
        }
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
            let least = self.least.min().unwrap_or(self.min_rtt);
            let w = (self.bw.get()
                * least.as_secs_f64()
                * self.cwnd_gain
                * self.loss_factor())
            .max(0.0) as usize;
            return (MIN_CWND_PACKETS * self.mss).max(w);
        }
        let mut w = ((self.bdp_gain(self.cwnd_gain) as f64) * self.loss_factor()) as usize
            + 3 * self.mss;
        if self.mode == BbrMode::ProbeBw && !self.own.is_zero() && self.own < self.min_rtt {
            w = (self.bw.get()
                * (self.min_rtt + self.own).as_secs_f64()
                * self.loss_factor())
            .max(0.0) as usize
                + 3 * self.mss;
        }
        if self.mode == BbrMode::Startup && self.trip > self.min_rtt && !self.min_rtt.is_zero() {
            w = w.saturating_add(
                self.bdp_gain((self.trip - self.min_rtt).as_secs_f64() / self.min_rtt.as_secs_f64()),
            );
        }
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
        let bw = self.bw.get() * (1.0 - MARGIN);
        if bw > 0.0 {
            if !self.filled {
                floor = floor.max(initial);
            }
            if self.mode == BbrMode::ProbeBw && self.pacing_gain < 1.0 {
                return (self.pacing_gain * bw).max(floor);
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
                if self.cr.hint.more
                    && CR_RETREAT_SHARE * self.cr.hint.bandwidth * self.min_rtt.as_secs_f64()
                        < (self.init_cwnd as f64)
                {
                    self.cr.state = CrState::Done;
                    self.cr.outcome = "not used: any path is taken to carry as much";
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
                if self.cr.sent == 0.0 {
                    self.cr.until = Some(now + self.min_rtt);
                    self.cr.jumped_at = Some(now);
                } else if self.cr.until.is_some_and(|u| now >= u) {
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
        // PR #30: if Validating is ever entered with zero bytes sent, retreat cleanly
        // (undoing any seeded loss prior) rather than hanging forever in Validating.
        if self.cr.sent <= 0.0 {
            if self.cr.seeded && self.fate_runs == 1 {
                self.loss_down = 0.0;
                self.fate_runs = 0;
                self.fate[0] = PhaseFate::default();
            }
            self.cr_retreat(0.0);
            self.cr.outcome = "retreated";
            self.cr.state = CrState::Done;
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
            let ceiling = if self.cr.hint.more {
                0.0
            } else {
                self.cr.hint.bandwidth
            };
            self.cr_resume_startup(ceiling);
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
        self.bw.update(self.bw_round, CR_RETREAT_SHARE * r.bandwidth);
        if self.min_rtt.is_zero() || rtt < self.min_rtt {
            self.min_rtt = rtt;
        }
        if r.loss > 0.0 && self.fate_runs == 0 {
            self.loss_down = r.loss;
            self.fate_runs = 1;
            self.fate[0] = PhaseFate {
                delivered: (1.0 - r.loss) * 65536.0,
                lost: r.loss * 65536.0,
            };
            self.cr.seeded = true;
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
            self.bw.update(self.bw_round, rate);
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
    pub vanished: usize,
}

#[derive(Debug, Clone)]
pub struct PathView {
    pub srtt: Duration,
    pub rttvar: Duration,
    pub last_rtt: Duration,
    pub min_rtt: Duration,
    pub queue: Duration,
    pub stood: Duration,
    pub out_us: i64,
    pub out_least_us: i64,
    pub out_known: bool,
    pub own_loss: f64,

    pub in_flight: usize,
    pub since: Option<Instant>,
    pub heard: Option<Instant>,
    pub window: usize,
    pub first: usize,
    pub pacing: f64,
    pub bandwidth: f64,
    pub bdp: usize,
    pub mss: usize,
    pub probe_rtt: bool,

    pub delivered: u64,
    pub at_us: u64,
    pub fated: u64,
    pub lost: u64,
    pub own_fated: f64,
    pub own_lost: f64,
    pub passes: usize,
    pub drops: usize,

    pub mode: &'static str,
    pub round: u64,
    pub filled: bool,
    pub steady: bool,
    pub sought: Option<Instant>,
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
    pushed: bool,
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
    seeded: bool,

    sum: u64,
    ack_sum: u64,
    last_sent_at_us: i64,
    limited_until: u64,
    told: bool,
    fated: u64,
    lost: u64,
    late: u64,
    lengths: Lengths,
    went_at_us: i64,
    vanished: usize,
    rate: Rate,
    held_at: Option<Instant>,

    epoch: Option<Instant>,
    owd: WindowedMinI64,
    near: WindowedMinI64,
    far: WindowedMinI64,
    queue: Duration,
    out_us: i64,
    out_ok: bool,

    last: AckReport,
    have_last: bool,
    heard: Option<Instant>,
    oldest: u64,
    newest: u64,
    first: bool,

    loss_sent: f64,
    loss_recv: f64,
    loss_counted: f64,
    loss_at: Option<Instant>,
    own_sent: f64,
    own_recv: f64,
    own_fated: f64,
    own_lost: f64,
    since: [SinceMark; MARKS],
}

/// Unified per-path measurement and congestion control account (`cc.Estimator`),
/// shared directly between `TsubasaLink` and `StreamConn`.
pub struct PathEstimator {
    changes: std::sync::atomic::AtomicU64,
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
            changes: std::sync::atomic::AtomicU64::new(0),
            state: Mutex::new(EstimatorState {
                sent: Vec::new(),
                tags: Vec::new(),
                tag: SentTag::default(),
                retag: false,
                last_rtt: Duration::ZERO,
                rtt_samples: 0,
                srtt: Duration::ZERO,
                rttvar: Duration::ZERO,
                seeded: false,
                sum: 0,
                ack_sum: 0,
                last_sent_at_us: 0,
                limited_until: 0,
                told: false,
                fated: 0,
                lost: 0,
                late: 0,
                lengths: Lengths::default(),
                went_at_us: 0,
                vanished: 0,
                rate: Rate::new(1200),
                held_at: None,
                epoch,
                owd: WindowedMinI64::new(Duration::from_secs(10)),
                near: WindowedMinI64::new(Duration::from_secs(1)),
                far: WindowedMinI64::new(Duration::from_secs(1)),
                queue: Duration::ZERO,
                out_us: 0,
                out_ok: false,
                last: AckReport::default(),
                have_last: false,
                heard: None,
                oldest: 0,
                newest: 0,
                first: true,
                loss_sent: 0.0,
                loss_recv: 0.0,
                loss_counted: 0.0,
                loss_at: None,
                own_sent: 0.0,
                own_recv: 0.0,
                own_fated: 0.0,
                own_lost: 0.0,
                since: [SinceMark::default(); MARKS],
            }),
        }
    }

    pub fn changes(&self) -> u64 {
        self.changes.load(std::sync::atomic::Ordering::Acquire)
    }

    fn bump(&self) {
        self.changes
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    pub fn sizes(&self, mss: usize) {
        if mss == 0 {
            return;
        }
        let mut st = self.state.lock();
        self.bump();
        if st.rate.mss != mss {
            st.rate.mss = mss;
            st.rate.init_cwnd = INIT_CWND_PACKETS * mss;
        }
    }

    pub fn on_send(&self, ctr: u64, bytes: usize, now: Instant, filler: bool) {
        let mut st = self.state.lock();
        self.bump();
        let epoch = *st.epoch.get_or_insert(now);
        if st.sent.is_empty() {
            st.sent.resize(Self::SEND_RING, SendInfo::default());
            st.tags.resize(Self::SEND_RING / TAG_SHARE, SentTag::default());
        }
        let at_us = now.saturating_duration_since(epoch).as_micros() as i64;
        let idle = st.sum == st.ack_sum;
        let still = st.rate.still.is_some_and(|s| now < s);
        let limited =
            filler || st.limited_until > 0 || st.rate.mode == BbrMode::ProbeRtt || still;
        let (mut phase, cycle) = if filler {
            (st.rate.phase(true), 0u8)
        } else {
            (st.rate.send_phase(limited), st.rate.cycle_id(limited))
        };
        if !filler {
            if limited && !idle && phase == 0 {
                let dt_s = ((at_us - st.went_at_us).max(0) as f64) / 1_000_000.0;
                if dt_s * st.rate.pacing_rate(st.srtt) < 2.0 * (bytes as f64) {
                    phase = PHASE_UNCOUNTED;
                }
            }
            st.went_at_us = at_us;
        }
        if still {
            phase = PHASE_UNCOUNTED;
        }
        let pushed =
            still || (st.told && st.limited_until == 0 && !idle && st.rate.send_phase(false) > 1);

        let need_new_tag = st.retag
            || idle
            || st.tag.n == 0
            || st.tag.limited != limited
            || st.tag.pushed != pushed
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
                pushed,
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
            if idle {
                st.oldest = ctr;
            }
        }
        st.newest = st.newest.max(ctr);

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

    fn sent_at(sent: &[SendInfo], ctr: u64) -> Option<SendInfo> {
        if sent.is_empty() {
            return None;
        }
        let si = sent[(ctr as usize) & (sent.len() - 1)];
        if si.set && si.ctr == ctr {
            Some(si)
        } else {
            None
        }
    }

    pub fn on_ack(&self, a: AckReport, now: Instant) -> Sample {
        let mut st = self.state.lock();
        self.bump();
        let mut sample = Sample::default();
        let mut rs = RateSample::default();

        let si_idx = if !st.sent.is_empty() && a.hold_micros < u32::MAX {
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
                    if st.srtt.is_zero() || st.seeded {
                        st.srtt = rtt;
                        st.rttvar = rtt / 2;
                        st.seeded = false;
                    } else {
                        let diff = st.srtt.abs_diff(rtt);
                        st.rttvar = (st.rttvar * 3 + diff) / 4;
                        st.srtt = (st.srtt * 7 + rtt) / 8;
                    }
                    let owd_us = (a.recv_at_micros as i64) - si.at_us;
                    let min_owd_us = st.owd.add(owd_us, now);
                    let queue_us = (owd_us - min_owd_us).max(0) as u64;
                    sample.queue = Duration::from_micros(queue_us);
                    let since_heard = st
                        .heard
                        .map(|h| now.saturating_duration_since(h).as_secs_f64())
                        .unwrap_or(1.0);
                    let srtt_s = st.srtt.as_secs_f64().max(1e-6);
                    let mut w = (8.0 * since_heard / srtt_s).clamp(0.25, 1.0);
                    if !st.out_ok {
                        w = 1.0;
                        st.out_ok = true;
                    }
                    st.out_us += (w * ((owd_us - st.out_us) as f64)) as i64;
                    let near_win = (st.srtt * (CYCLE_ROUNDS as u32)).max(Duration::from_secs(1));
                    st.near.window = near_win;
                    st.far.window = near_win;
                    st.near.add(owd_us, now);
                    st.far.add(-owd_us, now);
                    st.queue = sample.queue;
                    rs.rtt = rtt;
                    rs.sent = Some(epoch + Duration::from_micros(si.at_us.max(0) as u64));
                    let least = match st.rate.least.min() {
                        Some(l) if l <= rtt => l,
                        _ => rtt,
                    };
                    rs.out = least + sample.queue;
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
                if interval_us > 0 && a.bytes > g.delivered {
                    let eff_us = interval_us.max(floor_us / 2).max(1);
                    rs.rate = ((a.bytes - g.delivered) as f64) / ((eff_us as f64) / 1_000_000.0);
                }
                rs.prior_delivered = g.delivered;
                rs.app_limited = g.limited;
                rs.cruised = g.phase == PHASE_CRUISE;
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
                let own = Self::span_locked(&mut st, a);
                sample.vanished = st.vanished;
                let got = own * (recv as f64) / (sent as f64);
                st.own_sent += own;
                st.own_recv += got;
                st.own_fated += own;
                st.own_lost += own - got;
                for sm in &mut st.since {
                    sm.sent += own;
                    sm.recv += got;
                }
            } else {
                st.late = st.late.wrapping_add(a.packets.saturating_sub(st.last.packets));
            }
        } else {
            Self::decay_loss_locked(&mut st, now);
        }
        st.last = a;
        st.have_last = true;
        st.first = false;
        st.heard = Some(now);
        while st.oldest > 0 {
            if st.oldest > st.newest || st.sum == st.ack_sum {
                st.oldest = 0;
                break;
            }
            if let Some(si) = Self::sent_at(&st.sent, st.oldest) {
                if si.sum > st.ack_sum {
                    break;
                }
            }
            st.oldest = st.oldest.wrapping_add(1);
        }
        st.retag = true;
        if advanced {
            let inflight = st.sum.saturating_sub(st.ack_sum) as usize;
            st.rate.on_ack(now, a.bytes, rs, inflight);
        }
        sample
    }

    fn span_locked(st: &mut EstimatorState, a: AckReport) -> f64 {
        let mut from = st.last.number;
        let to = a.number;
        let sent = to.saturating_sub(from);
        if sent == 0 {
            return 0.0;
        }
        let owed = st.late;
        let got = a.packets.saturating_sub(st.last.packets).saturating_add(st.late);
        let arrived = got.min(sent);
        st.late = got - arrived;
        st.vanished = 0;
        st.fated = st.fated.wrapping_add(sent);
        st.lost = st.lost.wrapping_add(sent - arrived);
        let share = (arrived as f64) / (sent as f64);

        let mut own = sent as f64;
        if st.sent.is_empty() {
            return own;
        }
        let ring = st.sent.len() as u64;
        if sent > ring {
            from = to - ring;
        }
        let base = a.ctr.wrapping_sub(a.number);
        let mask = st.sent.len() - 1;
        let told_us = if st.have_last {
            Self::sent_at(&st.sent, st.last.ctr)
                .map(|si| si.at_us + (st.last.hold_micros as i64) + (st.rttvar.as_micros() as i64))
                .unwrap_or(-1)
        } else {
            -1
        };
        let mut known = 0u64;
        let mut total_bytes = 0usize;
        let mut kinds: Vec<(u8, u8, f64)> = Vec::with_capacity(8);
        for n in (from + 1)..=to {
            let ctr = base.wrapping_add(n);
            let si = st.sent[(ctr as usize) & mask];
            if !si.set || si.ctr != ctr {
                continue;
            }
            st.lengths.add(si.bytes as usize, si.at_us <= told_us);
            known += 1;
            total_bytes += si.bytes as usize;
            let (phase, cycle) = if let Some(g) = Self::tag_of(&st.tags, si.tag) {
                if g.pushed {
                    own = (own - 1.0).max(0.0);
                }
                (g.phase, g.cycle)
            } else {
                (PHASE_UNCOUNTED, 0)
            };
            if let Some(last) = kinds.last_mut() {
                if last.0 == phase && last.1 == cycle {
                    last.2 += si.bytes as f64;
                    continue;
                }
            }
            kinds.push((phase, cycle, si.bytes as f64));
        }
        let lost_bytes = (total_bytes as isize) - (a.bytes.saturating_sub(st.last.bytes) as isize);
        let mut lost: isize = -1;
        if known == sent && owed == 0 {
            if got <= sent {
                lost = (sent - got) as isize;
            } else if got == sent + 1 && lost_bytes < 0 {
                st.lengths.came((-lost_bytes) as usize);
            }
        }
        st.vanished = st.lengths.judge(lost, lost_bytes);
        for (phase, cycle, bytes) in kinds {
            let delivered = bytes * share;
            let lost_b = bytes - delivered;
            st.rate.fate_of(phase, delivered, lost_b);
            st.rate.cycle_fate_of(cycle, phase, delivered, lost_b);
            if phase == CR_PHASE {
                st.rate.cr_fate(delivered, lost_b);
            }
        }
        own
    }

    fn decay_loss_locked(st: &mut EstimatorState, now: Instant) {
        if let Some(prev) = st.loss_at {
            let dt = now.saturating_duration_since(prev).as_secs_f64();
            let decay = (-dt / LOSS_TAU_S).exp();
            st.loss_sent *= decay;
            st.loss_recv *= decay;
            st.own_sent *= decay;
            st.own_recv *= decay;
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
        let least = r.least.min().unwrap_or(r.min_rtt);
        let near = st.near.min().unwrap_or(0);
        let since = if st.sum > st.ack_sum {
            st.epoch.and_then(|ep| {
                Self::sent_at(&st.sent, st.oldest)
                    .map(|si| ep + Duration::from_micros(si.at_us.max(0) as u64))
            })
        } else {
            None
        };
        PathView {
            srtt: st.srtt,
            rttvar: st.rttvar,
            last_rtt: st.last_rtt,
            min_rtt: least,
            queue: st.queue,
            stood: r.q_last,
            out_us: st.out_us,
            out_least_us: near,
            out_known: st.out_ok,
            own_loss: ((st.own_sent - st.own_recv + 1.0) / (st.own_sent + 2.0)).clamp(0.0, 1.0),
            in_flight: st.sum.saturating_sub(st.ack_sum) as usize,
            since,
            heard: st.heard,
            window: r.cwnd(),
            first: r.init_cwnd,
            pacing: r.pacing_rate(st.srtt),
            bandwidth: r.bw.get(),
            bdp: r.bdp(),
            mss: r.mss,
            probe_rtt: r.mode == BbrMode::ProbeRtt,
            delivered: st.last.bytes,
            at_us: st.last.recv_at_micros,
            fated: st.fated,
            lost: st.lost,
            own_fated: st.own_fated,
            own_lost: st.own_lost,
            passes: st.lengths.passes,
            drops: st.lengths.drops,
            mode: r.mode.as_str(),
            round: r.round,
            filled: r.filled,
            steady: r.mode == BbrMode::ProbeBw,
            sought: r.sought,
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
        self.bump();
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
        self.bump();
        st.held_at = Some(now);
        st.limited_until = 0;
    }

    pub fn gap(&self, d: Duration) {
        let mut st = self.state.lock();
        self.bump();
        st.rate.gap(d);
    }

    pub fn still(&self, until: Instant) {
        let mut st = self.state.lock();
        self.bump();
        st.rate.still = Some(until);
    }

    pub fn seek(&self, now: Instant) {
        let mut st = self.state.lock();
        self.bump();
        if st.rate.mode == BbrMode::ProbeBw
            && st.rate.cycle_idx >= 2
            && st.rate.probed.is_none()
        {
            st.rate.fruitless = 0;
            st.rate.begin_probe(now);
        }
    }

    pub fn reach(&self, now: Instant) {
        let mut st = self.state.lock();
        self.bump();
        let r = &mut st.rate;
        if r.bw.get() == 0.0 || r.mode == BbrMode::ProbeRtt {
            return;
        }
        if r.mode != BbrMode::ProbeBw {
            r.filled = true;
            r.enter_probe_bw(now);
        }
        r.over = 1.0;
        r.begin_probe(now);
    }

    pub fn dry(&self) {
        let mut st = self.state.lock();
        self.bump();
        st.limited_until = st.last.bytes + st.sum.saturating_sub(st.ack_sum) + 1;
    }

    pub fn retained(&self) -> Option<StreamResume> {
        let v = self.view();
        if v.bandwidth <= 0.0 || v.min_rtt.is_zero() {
            return None;
        }
        let mut r = StreamResume {
            bandwidth: v.bandwidth,
            min_rtt_s: v.min_rtt.as_secs_f64(),
            loss: if v.loss_known { v.loss_below } else { 0.0 },
            seen: 0.0,
            more: !v.filled,
        };
        let (seen, _) = self.loss();
        r.seen = seen;
        Some(r)
    }

    pub fn resume(&self, r: StreamResume) {
        let mut st = self.state.lock();
        self.bump();
        st.rate.cr_start(r);
    }

    pub fn seed(&self, rtt: Duration) {
        let mut st = self.state.lock();
        self.bump();
        if st.srtt.is_zero() && !rtt.is_zero() {
            st.srtt = rtt;
            st.rttvar = rtt / 2;
            st.seeded = true;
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

    pub fn own_loss(&self) -> (f64, f64) {
        let st = self.state.lock();
        if st.own_sent <= 0.0 {
            return (0.0, 0.0);
        }
        ((1.0 - st.own_recv / st.own_sent).clamp(0.0, 1.0), st.own_sent)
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
        let mut st = self.state.lock();
        self.bump();
        st.have_last = false;
        if st.rate.hold {
            let rate = CR_RETREAT_SHARE * st.rate.bw.get();
            st.rate.cr_retreat(rate);
            st.rate.cr.state = CrState::Done;
            st.rate.cr.outcome = "retreated";
        }
    }

    pub fn out_micros(&self) -> Option<i64> {
        let st = self.state.lock();
        if !st.told && st.sum.saturating_sub(st.ack_sum) > (st.rate.init_cwnd as u64) {
            st.owd.min()
        } else {
            st.near.min().or_else(|| st.owd.min())
        }
    }

    pub fn out_range_micros(&self) -> Option<(i64, i64)> {
        let st = self.state.lock();
        let least = if !st.told && st.sum.saturating_sub(st.ack_sum) > (st.rate.init_cwnd as u64) {
            st.owd.min()?
        } else {
            st.near.min()?
        };
        let most = st.far.min().map(|v| -v).unwrap_or(least);
        Some((least, most))
    }

    pub fn reset(&self) {
        let mut st = self.state.lock();
        self.bump();
        st.last_rtt = Duration::ZERO;
        st.queue = Duration::ZERO;
        st.srtt = Duration::ZERO;
        st.rttvar = Duration::ZERO;
        st.out_ok = false;
        let win = st.owd.window;
        st.owd = WindowedMinI64::new(win);
        st.near = WindowedMinI64::new(Duration::from_secs(1));
        st.far = WindowedMinI64::new(Duration::from_secs(1));
        st.loss_sent = 0.0;
        st.loss_recv = 0.0;
        st.loss_counted = 0.0;
        st.own_sent = 0.0;
        st.own_recv = 0.0;
        st.have_last = false;
        st.since = [SinceMark::default(); MARKS];
        let prev_bytes = st.last.bytes;
        st.last = AckReport {
            bytes: prev_bytes,
            ..AckReport::default()
        };
        st.last_sent_at_us = 0;
        st.ack_sum = st.sum;
        st.limited_until = 0;
        st.late = 0;
        st.retag = true;
        st.oldest = 0;
        let mss = st.rate.mss;
        st.rate = Rate::new(mss);
    }

    pub fn reset_loss(&self) {
        let mut st = self.state.lock();
        st.loss_sent = 0.0;
        st.loss_recv = 0.0;
        st.own_sent = 0.0;
        st.own_recv = 0.0;
        st.have_last = false;
    }

    pub fn min_rtt(&self) -> Duration {
        let st = self.state.lock();
        st.rate.least.min().unwrap_or(st.rate.min_rtt)
    }

    pub fn min_rtt_s(&self) -> f64 {
        self.min_rtt().as_secs_f64()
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
        r.fate[0] = PhaseFate {
            delivered: 30_000.0,
            lost: 70_000.0,
        };
        r.mode = BbrMode::Drain;
        r.filled = true;
        r.top_open = false;

        // With 200_000 B in flight (> raw BDP 100_000 B, <= scaled 333_333 B), Drain MUST exit to ProbeBw!
        r.on_ack(t0 + Duration::from_millis(100), 100_000, RateSample::default(), 200_000);
        assert_eq!(r.mode, BbrMode::ProbeBw);
    }

    #[test]
    fn pr27_begin_cycle_clears_stale_q_probe() {
        let mut r = Rate::new(1200);
        r.q_probe = Duration::from_millis(75);
        r.begin_cycle(true);
        assert_eq!(r.q_probe, Duration::ZERO, "PR #27: begin_cycle must clear q_probe");
    }

    #[test]
    fn pr30_cr_judge_retreats_cleanly_when_sent_is_zero() {
        let mut r = Rate::new(1200);
        let t0 = Instant::now();
        r.min_rtt = Duration::from_millis(50);
        r.cr_start(StreamResume {
            bandwidth: 10_000_000.0,
            min_rtt_s: 0.050,
            loss: 0.15,
            seen: 0.15,
            more: false,
        });
        r.cr_check(t0, r.init_cwnd + 1);
        assert_eq!(r.cr.state, CrState::Unvalidated);
        assert!(r.cr.seeded);
        assert_eq!(r.fate_runs, 1);
        // Simulate entering Validating with cr.sent == 0.0
        r.cr.state = CrState::Validating;
        r.cr_judge();
        assert_eq!(r.cr.state, CrState::Done);
        assert_eq!(r.cr.outcome, "retreated");
        assert!(!r.hold);
        assert_eq!(r.fate_runs, 0, "seeded loss prior must be cleared on zero-sent retreat");
        assert_eq!(r.loss_down, 0.0);
    }

    #[test]
    fn lengths_detector_identifies_mtu_drop_above_threshold() {
        let mut l = Lengths::default();
        // 4 reports: 5 short packets (300B) all arrive, 5 long packets (1300B) all drop.
        let mut vanished = 0;
        for _ in 0..4 {
            for _ in 0..5 {
                l.add(300, false);
                l.add(1300, false);
            }
            let v = l.judge(5, 5 * 1300);
            if v > 0 {
                vanished = v;
            }
        }
        assert!(
            vanished > 0 && vanished <= 1300,
            "expected vanished length <= 1300, got {vanished}"
        );
    }

    #[test]
    fn give_way_scales_bandwidth_on_growing_thirds_queue() {
        let mut r = Rate::new(1200);
        let t0 = Instant::now();
        r.mode = BbrMode::ProbeBw;
        r.bw.update(1, 10_000_000.0);
        r.sent_from = Some(t0);
        r.sent_for = Duration::from_millis(100);
        r.seen = [true, true, true];
        r.thirds = [
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(30),
        ];
        r.give_way(t0 + Duration::from_millis(100));
        // g = 10ms over 100ms -> scale by 1 / (1 + 3*0.01/0.1) = 1 / 1.3 ≈ 0.769
        assert!(r.bw.get() < 8_000_000.0 && r.bw.get() > 7_000_000.0);
    }
}
