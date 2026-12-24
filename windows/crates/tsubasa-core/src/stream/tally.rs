// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub const ARRIVAL_SPAN: usize = 4096;
pub const LATE_SPAN: usize = 512;
pub const MAX_STRIPES_NAMED: usize = 32;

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

/// Slim receiver arrival tracker (`tally.go:136`): boolean arrival ring + `passed`/`gone` loss tally.
pub struct Arrivals {
    pub top: u64,
    pub top_at: Option<Instant>,
    pub settled: u64,
    pub next: u64,
    pub here: VecDeque<bool>,
    pub open: usize,
    pub passed: u64,
    pub gone: u64,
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
            settled: 0,
            next: 0,
            here: VecDeque::new(),
            open: 0,
            passed: 0,
            gone: 0,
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
                if self.past < drop_n {
                    let target = self.tops[drop_n - 1].n + 1;
                    self.settle_to(target);
                }
                self.past -= drop_n;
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

    pub fn settle(&mut self, now: Instant) -> bool {
        let wait = self.lateness();
        let mut i = self.past;
        while i < self.tops.len() && self.tops[i].at + wait <= now {
            i += 1;
        }
        if i == self.past {
            return false;
        }
        let target = self.tops[i - 1].n + 1;
        self.settle_to(target)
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
            if !self.here.pop_front().unwrap_or(false) {
                self.open = self.open.saturating_sub(1);
                self.gone = self.gone.wrapping_add(1);
                lost = true;
            }
        }
        if n > take {
            self.gone = self.gone.wrapping_add((n - take) as u64);
            lost = true;
            self.here.clear();
        }
        self.settled = w;
        while self.past < self.tops.len() && self.tops[self.past].n < w {
            self.past += 1;
        }
        lost
    }

    #[inline]
    pub fn settle_due(&self) -> Option<Instant> {
        if self.open == 0 || self.past >= self.tops.len() {
            return None;
        }
        Some(self.tops[self.past].at + self.lateness())
    }
}

/// Sender's monotonic view of the far end's latest `Tally` (`tally.go:307`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FarState {
    pub largest: u64,
    pub settled: u64,
    pub next: u64,
}
