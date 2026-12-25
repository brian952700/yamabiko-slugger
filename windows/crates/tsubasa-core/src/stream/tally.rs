// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub const ARRIVAL_SPAN: usize = 4096;
pub const LATE_SPAN: usize = 512;
pub const MAX_STRIPES_NAMED: usize = 32;
pub const STRIPES_ALL: usize = 400;
pub const WHOLE_ROOM: usize = 3;
pub const SHORT_ROOM: usize = 6;
pub const TALLY_ROOM: usize = 84;
pub const AGAIN_SPAN: f64 = 128.0;
pub const AGAIN_UNIT: f64 = 1000.0;

/// Receiver's status for a single stripe in a `TALLY` report (`internal/stream/tally.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeldStripe {
    pub first: u64,
    pub whole: bool,
    pub packets: usize,
    pub repairs: usize,
}

/// Wire v2 slim cumulative receiver ledger transmitted in an `fTally` (`0x0D`) report frame.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tally {
    pub largest: u64,
    pub settled: u64,
    pub next: u64,
    pub stripes: Vec<HeldStripe>,
    pub more: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct TopMark {
    pub n: u64,
    pub at: Instant,
}

/// Per-path arrival order tracker (`tally.go:130`).
#[derive(Debug, Clone, Default)]
pub struct Order {
    pub top: u64,
    pub top_at: Option<Instant>,
    pub below: u64,
    pub gap: u64,
    pub tops: Vec<TopMark>,
    pub past: usize,
    pub late: Duration,
    pub late_was: Duration,
    pub late_in: usize,
}

impl Order {
    #[inline]
    pub fn lateness(&self) -> Duration {
        self.late.max(self.late_was)
    }

    pub fn came(&mut self, pn: u64, now: Instant) {
        self.late_in += 1;
        if self.late_in >= LATE_SPAN {
            self.late_was = self.late;
            self.late = Duration::ZERO;
            self.late_in = 0;
        }
        if pn > self.top || self.top_at.is_none() {
            self.top = pn;
            self.top_at = Some(now);
            self.tops.push(TopMark { n: pn, at: now });
            if self.tops.len() >= 2 * ARRIVAL_SPAN {
                let drop_n = self.tops.len() - ARRIVAL_SPAN;
                let target = self.tops[drop_n - 1].n + 1;
                self.past_to(target);
                self.past = self.past.saturating_sub(drop_n);
                self.tops.drain(0..drop_n);
            }
            return;
        }
        let idx = self.tops.partition_point(|tm| tm.n <= pn);
        if idx < self.tops.len() {
            let d = now.saturating_duration_since(self.tops[idx].at);
            if d > self.late {
                self.late = d;
            }
        }
    }

    pub fn pass(&mut self, now: Instant, wait: Duration) {
        let mut i = self.past;
        while i < self.tops.len() && self.tops[i].at + wait <= now {
            i += 1;
        }
        if i > self.past {
            let target = self.tops[i - 1].n + 1;
            self.past_to(target);
        }
    }

    pub fn past_to(&mut self, w: u64) {
        self.below = self.below.max(w);
        while self.past < self.tops.len() && self.tops[self.past].n < self.below {
            self.past += 1;
        }
    }

    #[inline]
    pub fn pass_due(&self, wait: Duration) -> Option<Instant> {
        if self.past >= self.tops.len() {
            return None;
        }
        Some(self.tops[self.past].at + wait)
    }
}

/// Slim receiver arrival tracker (`tally.go:136`): boolean arrival ring + per-path `Order` + spell loss tally.
pub struct Arrivals {
    pub top: u64,
    pub top_at: Option<Instant>,
    pub below: u64,
    pub settled: u64,
    pub next: u64,
    pub here: VecDeque<bool>,
    pub open: usize,
    pub passed: u64,
    pub gone: u64,
    pub after: f64,
    pub again: f64,
    pub was_gone: bool,
    pub wait: Duration,
    pub by: Vec<Option<Order>>,
    pub tops: Vec<TopMark>,
    pub past: usize,
    pub late: Duration,
    pub late_was: Duration,
    pub late_in: usize,
}

impl Default for Arrivals {
    fn default() -> Self {
        Self::new()
    }
}

impl Arrivals {
    pub fn new() -> Self {
        Self {
            top: 0,
            top_at: None,
            below: 0,
            settled: 0,
            next: 0,
            here: VecDeque::new(),
            open: 0,
            passed: 0,
            gone: 0,
            after: 0.0,
            again: 0.0,
            was_gone: false,
            wait: Duration::ZERO,
            by: Vec::new(),
            tops: Vec::new(),
            past: 0,
            late: Duration::ZERO,
            late_was: Duration::ZERO,
            late_in: 0,
        }
    }

    #[inline]
    pub fn lateness(&self) -> Duration {
        self.late.max(self.late_was)
    }

    /// Conditional probability that the packet following a lost packet is also lost (`arrivals.lostAgain`).
    pub fn lost_again(&self) -> f64 {
        if self.passed == 0 || self.gone == 0 {
            return 0.0;
        }
        let p = (self.gone as f64) / (self.passed as f64);
        ((self.again + 8.0 * p) / (self.after + 8.0)).max(p)
    }

    pub fn add(&mut self, pn: u64, now: Instant, fresh: bool) {
        if self.settled == 0 {
            self.settled = 1;
        }
        if pn >= self.settled {
            if pn - self.settled >= 4 * (ARRIVAL_SPAN as u64) {
                self.settle_to(pn - (ARRIVAL_SPAN as u64));
            }
            let i = (pn - self.settled) as usize;
            while self.here.len() <= i {
                self.here.push_back(false);
                self.open += 1;
            }
            if self.here[i] {
                return;
            }
            self.here[i] = true;
            self.open = self.open.saturating_sub(1);
        } else if !fresh {
            return;
        }

        self.late_in += 1;
        if self.late_in >= LATE_SPAN {
            self.late_was = self.late;
            self.late = Duration::ZERO;
            self.late_in = 0;
        }

        if pn > self.top || self.top_at.is_none() {
            self.top = pn;
            self.top_at = Some(now);
            self.tops.push(TopMark { n: pn, at: now });
            if self.tops.len() >= 2 * ARRIVAL_SPAN {
                let drop_n = self.tops.len() - ARRIVAL_SPAN;
                let target = self.tops[drop_n - 1].n + 1;
                self.past_to(target);
                self.past = self.past.saturating_sub(drop_n);
                self.tops.drain(0..drop_n);
            }
            let b = self.below;
            self.settle_to(b);
            return;
        }

        let idx = self.tops.partition_point(|tm| tm.n <= pn);
        if idx < self.tops.len() {
            let d = now.saturating_duration_since(self.tops[idx].at);
            if d > self.late {
                self.late = d;
            }
        }
        let b = self.below;
        self.settle_to(b);
    }

    /// Records arrival of `pn` on `path` for `fWays` per-path settling (`arrivals.addBy`).
    pub fn add_by(&mut self, path: u8, pn: u64, now: Instant, gap: bool) {
        let idx = path as usize;
        if idx >= self.by.len() {
            self.by.resize_with(idx + 1, || None);
        }
        let o = self.by[idx].get_or_insert_with(Order::default);
        o.came(pn, now);
        if gap && pn >= o.below {
            o.gap = pn;
        }
    }

    fn past_to(&mut self, w: u64) {
        self.below = self.below.max(w);
        while self.past < self.tops.len() && self.tops[self.past].n < self.below {
            self.past += 1;
        }
    }

    pub fn settle(&mut self, now: Instant) -> bool {
        self.settle_with_trip(now, Duration::ZERO)
    }

    /// Advances global and per-path settled marks using `trip` when >1 path is active (`arrivals.settle`).
    pub fn settle_with_trip(&mut self, now: Instant, trip: Duration) -> bool {
        let mut active_paths = 0usize;
        let mut all_below = u64::MAX;
        let mut lost = false;
        for o in self.by.iter_mut().flatten() {
            let wait = o.lateness();
            o.pass(now, wait);
            if o.gap > 0 && o.below > o.gap {
                o.gap = 0;
                lost = true;
            }
            if !trip.is_zero()
                && o.top_at
                    .is_some_and(|at| now.saturating_duration_since(at) < trip)
            {
                active_paths += 1;
                all_below = all_below.min(o.below);
            }
        }
        self.wait = self.lateness();
        if active_paths > 1 {
            self.wait = self.wait.max(trip);
            self.past_to(all_below);
        }
        let wait = self.wait;
        let mut i = self.past;
        while i < self.tops.len() && self.tops[i].at + wait <= now {
            i += 1;
        }
        if i > self.past {
            let target = self.tops[i - 1].n + 1;
            self.past_to(target);
        }
        let b = self.below;
        self.settle_to(b) || lost
    }

    pub fn settle_to(&mut self, w: u64) -> bool {
        if self.settled == 0 {
            self.settled = 1;
        }
        if w <= self.settled {
            return false;
        }
        let n = (w - self.settled) as usize;
        self.passed = self.passed.wrapping_add(n as u64);
        let mut lost = false;
        let take = n.min(self.here.len());
        for _ in 0..take {
            let here = self.here.pop_front().unwrap_or(false);
            if self.was_gone {
                self.after += 1.0;
                if !here {
                    self.again += 1.0;
                }
                if self.after >= AGAIN_SPAN {
                    self.after *= 0.5;
                    self.again *= 0.5;
                }
            }
            self.was_gone = !here;
            if !here {
                self.open = self.open.saturating_sub(1);
                self.gone = self.gone.wrapping_add(1);
                lost = true;
            }
        }
        if n > take {
            self.gone = self.gone.wrapping_add((n - take) as u64);
            self.was_gone = true;
            lost = true;
            self.here.clear();
        }
        self.settled = w;
        self.past_to(w);
        lost
    }

    #[inline]
    pub fn settle_due(&self) -> Option<Instant> {
        let mut at = if self.open > 0 && self.past < self.tops.len() {
            Some(self.tops[self.past].at + self.wait)
        } else {
            None
        };
        for o in self.by.iter().flatten() {
            if o.gap > 0 {
                if let Some(t) = o.pass_due(o.lateness()) {
                    if at.is_none_or(|cur| t < cur) {
                        at = Some(t);
                    }
                }
            }
        }
        at
    }

    /// Appends an `fWays` (`0x13`) report frame for paths settled beyond `self.settled`.
    pub fn append_ways(&self, out: &mut Vec<u8>) {
        let mut n = 0u64;
        for o in self.by.iter().flatten() {
            if o.below > self.settled {
                n += 1;
            }
        }
        if n == 0 {
            return;
        }
        out.push(0x13); // StreamFrameType::Ways
        crate::stream::wire::StreamWireCodec::append_uvarint(out, n);
        for (path, opt) in self.by.iter().enumerate() {
            if let Some(o) = opt {
                if o.below > self.settled {
                    out.push(path as u8);
                    let short = self.top.saturating_add(1).saturating_sub(o.below);
                    crate::stream::wire::StreamWireCodec::append_uvarint(out, short);
                }
            }
        }
    }
}

/// Sender's monotonic view of the far end's latest `Tally` (`tally.go:307`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FarState {
    pub largest: u64,
    pub settled: u64,
    pub next: u64,
}
