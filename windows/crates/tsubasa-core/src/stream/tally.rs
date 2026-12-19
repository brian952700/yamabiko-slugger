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

/// Cumulative receiver ledger transmitted in an `fTally` (`0x0D`) report frame.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tally {
    pub largest: u64,
    pub delay: u64, // microseconds since `largest` arrived
    pub settled: u64,
    pub next: u64,
    pub missing: u64,
    pub bytes: u64,
    pub ahead: u64,
    pub stripes: Vec<HeldStripe>,
    pub more: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct TopMark {
    pub n: u64,
    pub at: Instant,
}

/// Receiver's account of numbered packets and adaptive out-of-order settling (`tally.go:137`).
pub struct Arrivals {
    pub top: u64,
    pub top_at: Option<Instant>,
    pub settled: u64,
    pub next: u64,
    pub sizes: VecDeque<u16>,
    pub open: usize,
    pub missing: u64,
    pub bytes: u64,
    pub ahead: u64,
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
            sizes: VecDeque::new(),
            open: 0,
            missing: 0,
            bytes: 0,
            ahead: 0,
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

    /// Counts an arrived numbered packet (`pn >= 1`). `size` is the full wire packet byte length
    /// (including any `0x00` report prefix), matching `Conn.onPacket` -> `c.arr.add(pn, len(p), now, !dup)`.
    pub fn add(&mut self, pn: u64, size: usize, now: Instant, fresh: bool) {
        if self.settled == 0 {
            self.settled = 1;
        }
        if pn >= self.settled {
            if pn - self.settled >= 4 * (ARRIVAL_SPAN as u64) {
                self.settle_to(pn - (ARRIVAL_SPAN as u64));
            }
            let i = (pn - self.settled) as usize;
            while self.sizes.len() <= i {
                self.sizes.push_back(0);
                self.open += 1;
            }
            if self.sizes[i] != 0 {
                return;
            }
            let sz = size.clamp(1, (1 << 16) - 1) as u16;
            self.sizes[i] = sz;
            self.open -= 1;
            self.ahead += sz as u64;
            self.bytes += sz as u64;
        } else if fresh {
            self.bytes += size as u64;
            if self.missing > 0 {
                self.missing -= 1;
            }
        } else {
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

        // Out-of-order arrival: measure lateness against the earliest higher topMark.
        let idx = self.tops.partition_point(|tm| tm.n <= pn);
        if idx < self.tops.len() {
            let d = now.saturating_duration_since(self.tops[idx].at);
            if d > self.late {
                self.late = d;
            }
        }
    }

    /// Advances `settled` up to numbers whose successors arrived at least `lateness()` ago.
    /// Returns `true` if `settled` crossed at least one missing packet number.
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
        let mut lost = false;
        let take = n.min(self.sizes.len());
        for _ in 0..take {
            let s = self.sizes.pop_front().unwrap_or(0);
            if s != 0 {
                self.ahead = self.ahead.saturating_sub(s as u64);
            } else {
                self.open = self.open.saturating_sub(1);
                self.missing += 1;
                lost = true;
            }
        }
        if n > take {
            self.missing += (n - take) as u64;
            lost = true;
            self.sizes.clear();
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

/// Sender's monotonic view of the far end's latest `Tally` (`tally.go:316`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FarState {
    pub largest: u64,
    pub settled: u64,
    pub next: u64,
    pub bytes: u64,
    pub ahead: u64,
    pub missing: u64,
}
