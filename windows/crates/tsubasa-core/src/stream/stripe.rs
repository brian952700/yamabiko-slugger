use crate::fec::FECBlock;
use std::collections::VecDeque;
use std::sync::OnceLock;
use std::time::Duration;

// MARK: - Stripe Constants (100% aligned with `internal/stream/stripe.go`)

pub const STRIPE_MIN: usize = 64;
pub const STRIPE_MAX: usize = 256;
pub const MAX_STRIPE_SPAN: u64 = 4 * (STRIPE_MAX as u64); // 1024
pub const STRIPE_QUIET: Duration = Duration::from_millis(2);
pub const BULK: f64 = 0.5;
pub const SURE: f64 = 0.97;
pub const DOUBT: f64 = 1.0 - SURE;
pub const SMALL_STRIPE_BYTES: usize = 512;
pub const CERTAIN: f64 = 0.999;
pub const MAX_LOSS: f64 = 0.8;
pub const REPAIR_HEADER: usize = 1 + 10 + 2 + 2 + 4 + 3; // 22 bytes max
pub const MEMBER_ROOM: usize = 1 + 2 + 3; // 6 bytes max
pub const REPORT_REPEAT: usize = 3;
pub const MARK_DELAY: Duration = Duration::from_secs(1);
pub const MAX_RECV_SPAN: u64 = 1 << 18;
pub const MAX_RECV_SETS: usize = 1 << 12;

pub const LOSS_SPAN: usize = 512;
pub const LOSS_RECENT: usize = 64;
pub const LOSS_HINT: usize = 64;

pub const SEEN_EVERY: usize = 16;
pub const SEEN_ROOM: usize = 5;

// MARK: - Adaptive Loss Estimator with 64-Packet 3-Sigma Regime-Shift Reset (`lossShare`)

#[derive(Debug, Clone, Copy, Default)]
pub struct LossShare {
    pub share: f64,
    pub seen: usize,
    pub recent: u64,
    pub filled: usize,
    pub settle: usize,
}

impl LossShare {
    pub fn fates(&mut self, n: usize, lost: usize) {
        let n64 = n as u64;
        let lost64 = lost as u64;
        for i in 0..n64 {
            let is_lost = lost64 > 0 && ((i + 1) * lost64 / n64 > i * lost64 / n64);
            self.fate(is_lost);
        }
    }

    pub fn fate(&mut self, lost: bool) {
        let x = if lost { 1.0 } else { 0.0 };
        if self.seen < LOSS_SPAN {
            self.seen += 1;
        }
        self.share += (x - self.share) / (self.seen as f64);
        self.recent <<= 1;
        if lost {
            self.recent |= 1;
        }
        if self.filled < LOSS_RECENT {
            self.filled += 1;
        }
        if self.filled < LOSS_RECENT {
            return;
        }
        let late = (self.recent.count_ones() as f64) / (LOSS_RECENT as f64);
        if self.settle > 0 {
            self.settle -= 1;
            if self.settle == 0 {
                self.share = late;
                self.seen = LOSS_RECENT;
            }
            return;
        }
        if self.seen > LOSS_RECENT {
            let min_p = 1.0 / (LOSS_RECENT as f64);
            let p = self.share.clamp(min_p, 1.0 - min_p);
            let d = late - self.share;
            if d * d > 9.0 * p * (1.0 - p) / (LOSS_RECENT as f64) {
                self.share = late;
                self.seen = LOSS_RECENT;
                self.settle = LOSS_RECENT;
            }
        }
    }

    pub fn remember(&mut self, loss: f64) {
        if loss > 0.0 && self.seen == 0 {
            self.share = loss.min(1.0);
            self.seen = LOSS_HINT;
        }
    }

    pub fn sized(&self, margin: bool) -> f64 {
        let mut p = self.share;
        if margin && self.seen > 0 && p > 0.0 && p < 1.0 {
            p += (p * (1.0 - p) / (self.seen as f64)).sqrt();
        }
        p.min(MAX_LOSS)
    }
}

// MARK: - Binomial Tail Coverage (`covered` & Mode-Centered `binom_row`)

const LN_FACT_MAX: usize = 2048;

fn ln_fact(x: usize) -> f64 {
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
        // Stirling expansion with 1/(12n) - 1/(360n^3) correction for x > 2048.
        let xf = (x + 1) as f64;
        (xf - 0.5) * xf.ln() - xf + 0.5 * (2.0 * std::f64::consts::PI).ln() + 1.0 / (12.0 * xf)
            - 1.0 / (360.0 * xf * xf * xf)
    }
}

pub fn binom_row(n: usize, q: f64) -> Vec<f64> {
    let mut row = vec![0.0; n + 1];
    if n == 0 {
        row[0] = 1.0;
        return row;
    }
    if q <= 0.0 {
        row[0] = 1.0;
        return row;
    }
    if q >= 1.0 {
        row[n] = 1.0;
        return row;
    }
    let mut mode = (((n + 1) as f64) * q) as usize;
    if mode > n {
        mode = n;
    }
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

pub fn covered(p: f64, need: isize, srcs: usize, reps: usize) -> f64 {
    if need <= 0 && srcs == 0 {
        return 1.0;
    }
    if p <= 0.0 {
        return if (reps as isize) >= need { 1.0 } else { 0.0 };
    }
    if p >= 1.0 {
        return if need <= 0 && srcs == 0 { 1.0 } else { 0.0 };
    }
    if (reps as isize) < need {
        return 0.0;
    }
    let mut at_least = binom_row(reps, 1.0 - p);
    let mut sum = 0.0;
    for m in (0..=reps).rev() {
        sum += at_least[m];
        at_least[m] = sum;
    }
    let at = |m: isize| -> f64 {
        if m <= 0 {
            1.0
        } else if (m as usize) > reps {
            0.0
        } else {
            at_least[m as usize]
        }
    };
    if srcs == 0 {
        return at(need);
    }
    let mut chance = 0.0;
    for (y, py) in binom_row(srcs, p).into_iter().enumerate() {
        if py > 0.0 {
            chance += py * at(need + 2 * (y as isize));
        }
    }
    chance
}

// MARK: - Sender Stripe Record (`stripe.go:300`)

#[derive(Clone, Copy)]
pub struct AckableFrame {
    pub frame_type: u8,
    pub id: u64,
    pub len: u64,
    pub fin: bool,
}

pub struct StripeMember {
    pub pn: u64,
    pub b: Option<Vec<u8>>, // packet's ownPart bytes, cleared once laid out in `block` or `done`
    pub frames: Vec<AckableFrame>,
    pub in_far: bool,
}

pub struct Stripe {
    pub first: u64,
    pub span: u64,
    pub k: usize,
    pub members: Vec<StripeMember>,
    pub size: usize,
    pub reps: Vec<u64>, // packet numbers of repairs sent for this stripe, in ascending order
    pub heard: usize,
    pub closed: bool,
    pub done: bool,
    pub touched: bool,

    pub block: Option<FECBlock>,
    pub next_r: usize,

    pub fly: usize,
    pub must: usize,
    pub rep_fly: usize,
    pub got: usize,
    pub rep_got: usize,

    pub aim: f64,
    pub ahead: bool,
    pub poke: usize,
    pub queued: bool,
    pub tail: bool,

    pub burst_rate: f64,
}

impl Stripe {
    pub fn new(first: u64) -> Self {
        Self {
            first,
            span: 0,
            k: 0,
            members: Vec::new(),
            size: 0,
            reps: Vec::new(),
            heard: 0,
            closed: false,
            done: false,
            touched: false,
            block: None,
            next_r: 0,
            fly: 0,
            must: 0,
            rep_fly: 0,
            got: 0,
            rep_got: 0,
            aim: 0.0,
            ahead: false,
            poke: 0,
            queued: false,
            tail: false,
            burst_rate: 0.0,
        }
    }

    #[inline]
    pub fn missing(&self) -> usize {
        self.k.saturating_sub(self.fly + self.got)
    }

    #[inline]
    pub fn need(&self) -> isize {
        2 * (self.missing() as isize) - (self.rep_got as isize)
    }

    #[inline]
    pub fn settled(&self) -> bool {
        if !self.closed || self.fly > 0 {
            return false;
        }
        if self.missing() == 0 {
            return true;
        }
        self.must == 0 && self.rep_fly == 0 && self.aim == 0.0 && self.poke == 0
    }

    #[inline]
    pub fn sure_conf(&self) -> f64 {
        if self.size <= SMALL_STRIPE_BYTES {
            CERTAIN
        } else {
            SURE
        }
    }
}

// MARK: - Receiver Store & Stripe Repair Sets (`stripe.go:835`)

#[derive(Default)]
pub struct RecvSlot {
    pub got: bool,
    pub b: Option<Vec<u8>>,
    pub first: u64,
    pub index: usize,
}

#[derive(Default)]
pub struct RecvStore {
    pub base: u64,
    pub slots: VecDeque<RecvSlot>,
    pub held: usize,
}

impl RecvStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn advance(&mut self, w: u64) {
        if w <= self.base {
            return;
        }
        let n = ((w - self.base) as usize).min(self.slots.len());
        for _ in 0..n {
            if let Some(slot) = self.slots.pop_front() {
                if let Some(b) = slot.b {
                    self.held = self.held.saturating_sub(b.len());
                }
            }
        }
        self.base = w;
    }

    #[inline]
    pub fn got(&self, pn: u64) -> bool {
        pn < self.base
            || ((pn - self.base) < (self.slots.len() as u64)
                && self.slots[(pn - self.base) as usize].got)
    }

    pub fn put(&mut self, pn: u64, b: Option<Vec<u8>>, first: u64, index: usize) -> bool {
        if pn < self.base {
            return true;
        }
        let i = pn - self.base;
        if i >= MAX_RECV_SPAN {
            return false;
        }
        let idx = i as usize;
        while self.slots.len() <= idx {
            self.slots.push_back(RecvSlot::default());
        }
        if !self.slots[idx].got {
            let blen = b.as_ref().map_or(0, |v| v.len());
            self.slots[idx] = RecvSlot {
                got: true,
                b,
                first,
                index,
            };
            self.held += blen;
        }
        true
    }

    #[inline]
    pub fn slot(&self, pn: u64) -> Option<&RecvSlot> {
        if pn < self.base || (pn - self.base) >= (self.slots.len() as u64) {
            return None;
        }
        Some(&self.slots[(pn - self.base) as usize])
    }

    #[inline]
    pub fn slot_mut(&mut self, pn: u64) -> Option<&mut RecvSlot> {
        if pn < self.base || (pn - self.base) >= (self.slots.len() as u64) {
            return None;
        }
        let idx = (pn - self.base) as usize;
        Some(&mut self.slots[idx])
    }
}

#[derive(Clone)]
pub struct RecvRepair {
    pub seed: u32,
    pub coded: Vec<u8>,
}

pub struct RecvSet {
    pub first: u64,
    pub span: u64,
    pub k: usize,
    pub e: usize,
    pub got: usize,
    pub whole: bool,
    pub repairs: Vec<RecvRepair>,
}

impl RecvSet {
    pub fn new(first: u64) -> Self {
        Self {
            first,
            span: 0,
            k: 0,
            e: 0,
            got: 0,
            whole: false,
            repairs: Vec::new(),
        }
    }
}
