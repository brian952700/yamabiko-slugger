// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! UDP <-> Fake-TCP automatic transport switching state machine (`relay/autowire.go`).

use std::time::Duration;

pub const AUTO_EVERY: Duration = Duration::from_secs(2);
pub const AUTO_TICKS: usize = 4;
pub const AUTO_BACK: usize = 2;
pub const AUTO_PAST: usize = 64;
pub const AUTO_PROBE: usize = 2;
pub const AUTO_FIRST: usize = 1 + AUTO_TICKS; // 5
pub const AUTO_MOST: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoPhase {
    Steady,
    Probing,
    Trial,
    Confirm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoAct {
    None,
    StartProbe,
    StopProbe,
    ToFakeTcp,
    ToUdp,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AutoTick {
    pub bytes: u64,
    pub rtt: Duration,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AutoIn {
    pub bytes: u64,
    pub took: Duration,
    pub rtt: Duration,
    pub lossy: bool,
    pub silent: bool,
    pub probe_up: bool,
}

pub struct AutoWire {
    fake: bool,
    phase: AutoPhase,
    age: usize,
    past: Vec<AutoTick>,
    tried: Vec<AutoTick>,
    dead: bool,
    wait: usize,
    rest: usize,
    last: u64,
    counted: bool,
}

impl Default for AutoWire {
    fn default() -> Self {
        Self::new()
    }
}

impl AutoWire {
    pub fn new() -> Self {
        Self {
            fake: false,
            phase: AutoPhase::Steady,
            age: 0,
            past: Vec::new(),
            tried: Vec::new(),
            dead: false,
            wait: AUTO_FIRST,
            rest: 0,
            last: 0,
            counted: false,
        }
    }

    pub fn is_faketcp(&self) -> bool {
        self.fake
    }

    pub fn phase(&self) -> AutoPhase {
        self.phase
    }

    pub fn step(&mut self, input: AutoIn) -> AutoAct {
        let fresh = !self.counted;
        let mut t = AutoTick {
            bytes: input.bytes.saturating_sub(self.last),
            rtt: input.rtt,
        };
        if !input.took.is_zero() {
            let scaled = (t.bytes as f64) * AUTO_EVERY.as_secs_f64() / input.took.as_secs_f64();
            t.bytes = scaled.max(0.0) as u64;
        }
        self.last = input.bytes;
        self.counted = true;
        if self.rest > 0 {
            self.rest -= 1;
        }
        if self.phase != AutoPhase::Trial && !fresh {
            self.past.push(t);
            if self.past.len() > AUTO_PAST {
                self.past.remove(0);
            }
        }

        match self.phase {
            AutoPhase::Steady => {
                if !input.silent && (self.rest > 0 || (!self.fake && !input.lossy) || !carrying(&self.past)) {
                    return AutoAct::None;
                }
                self.dead = input.silent;
                if self.fake {
                    return self.try_switch();
                }
                self.phase = AutoPhase::Probing;
                self.age = 0;
                AutoAct::StartProbe
            }
            AutoPhase::Probing => {
                self.age += 1;
                if self.dead && !input.silent {
                    self.phase = AutoPhase::Steady;
                    return AutoAct::StopProbe;
                }
                if input.probe_up {
                    return self.try_switch();
                }
                if self.age >= AUTO_PROBE {
                    self.nothing(false);
                    return AutoAct::StopProbe;
                }
                AutoAct::None
            }
            AutoPhase::Trial => {
                if fresh {
                    return AutoAct::None;
                }
                let (lo, hi) = span(&self.past);
                if !better(t, lo, hi) {
                    self.nothing(true);
                    return self.move_wire();
                }
                self.tried.push(t);
                if self.tried.len() == AUTO_TICKS {
                    self.phase = AutoPhase::Confirm;
                    self.age = 0;
                    return self.move_wire();
                }
                AutoAct::None
            }
            AutoPhase::Confirm => {
                if fresh {
                    return AutoAct::None;
                }
                let (lo, hi) = span(&self.tried);
                self.age += 1;
                if worse(t, lo, hi) && self.age < AUTO_BACK {
                    return AutoAct::None;
                }
                self.phase = AutoPhase::Steady;
                self.rest = AUTO_MOST * AUTO_FIRST;
                if worse(t, lo, hi) {
                    self.past = std::mem::take(&mut self.tried);
                    return self.move_wire();
                }
                self.tried.clear();
                AutoAct::None
            }
        }
    }

    pub fn switch_failed(&mut self) {
        self.fake = !self.fake;
        self.counted = false;
        if self.phase == AutoPhase::Trial {
            self.nothing(false);
            return;
        }
        self.phase = AutoPhase::Steady;
        self.past.clear();
        self.tried.clear();
    }

    fn try_switch(&mut self) -> AutoAct {
        self.phase = AutoPhase::Trial;
        self.tried.clear();
        if self.dead {
            self.phase = AutoPhase::Steady;
            self.past.clear();
            self.rest = AUTO_FIRST;
            self.wait = 2 * AUTO_FIRST;
        }
        self.move_wire()
    }

    fn move_wire(&mut self) -> AutoAct {
        self.fake = !self.fake;
        self.counted = false;
        if self.fake {
            AutoAct::ToFakeTcp
        } else {
            AutoAct::ToUdp
        }
    }

    fn nothing(&mut self, trial: bool) {
        self.phase = AutoPhase::Steady;
        self.tried.clear();
        if self.dead {
            return;
        }
        if trial {
            self.rest = AUTO_MOST * AUTO_FIRST;
        } else {
            self.rest = self.wait;
            self.wait = (2 * self.wait).min(AUTO_MOST * AUTO_FIRST);
        }
    }
}

fn span(ts: &[AutoTick]) -> (AutoTick, AutoTick) {
    let mut lo = AutoTick {
        bytes: ts[0].bytes,
        rtt: Duration::ZERO,
    };
    let mut hi = AutoTick::default();
    for &t in ts {
        lo.bytes = lo.bytes.min(t.bytes);
        hi.bytes = hi.bytes.max(t.bytes);
        if !t.rtt.is_zero() {
            if lo.rtt.is_zero() || t.rtt < lo.rtt {
                lo.rtt = t.rtt;
            }
            if t.rtt > hi.rtt {
                hi.rtt = t.rtt;
            }
        }
    }
    (lo, hi)
}

fn better(t: AutoTick, lo: AutoTick, hi: AutoTick) -> bool {
    if t.bytes > hi.bytes.saturating_add(hi.bytes.saturating_sub(lo.bytes)) {
        return true;
    }
    t.bytes >= lo.bytes
        && !t.rtt.is_zero()
        && !lo.rtt.is_zero()
        && t.rtt.saturating_add(hi.rtt.saturating_sub(lo.rtt)) < lo.rtt
}

fn worse(t: AutoTick, lo: AutoTick, hi: AutoTick) -> bool {
    t.bytes < lo.bytes
        || (t.bytes <= hi.bytes && !t.rtt.is_zero() && !hi.rtt.is_zero() && t.rtt > hi.rtt)
}

fn carrying(ts: &[AutoTick]) -> bool {
    if ts.len() < AUTO_TICKS {
        return false;
    }
    ts[ts.len() - AUTO_TICKS..].iter().all(|t| t.bytes > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autowire_switches_on_silent_and_clear_win() {
        let mut aw = AutoWire::new();
        // Immediate probe + switch when UDP goes silent
        assert_eq!(
            aw.step(AutoIn {
                silent: true,
                ..Default::default()
            }),
            AutoAct::StartProbe
        );
        assert_eq!(
            aw.step(AutoIn {
                silent: true,
                probe_up: true,
                ..Default::default()
            }),
            AutoAct::ToFakeTcp
        );
        assert!(aw.is_faketcp());

        // Trial win + confirm flow on a fresh AutoWire
        let mut aw2 = AutoWire::new();
        let mut bytes = 0u64;
        for _ in 0..5 {
            bytes += 1000;
            let _ = aw2.step(AutoIn {
                bytes,
                rtt: Duration::from_millis(80),
                lossy: false,
                ..Default::default()
            });
        }
        bytes += 1000;
        assert_eq!(
            aw2.step(AutoIn {
                bytes,
                rtt: Duration::from_millis(80),
                lossy: true,
                ..Default::default()
            }),
            AutoAct::StartProbe
        );
        bytes += 1000;
        assert_eq!(
            aw2.step(AutoIn {
                bytes,
                rtt: Duration::from_millis(80),
                lossy: true,
                probe_up: true,
                ..Default::default()
            }),
            AutoAct::ToFakeTcp
        );
        // First tick after switch is fresh (ignored), then 4 strong ticks win trial -> Confirm on UDP
        bytes += 5000;
        assert_eq!(aw2.step(AutoIn { bytes, ..Default::default() }), AutoAct::None);
        for i in 0..AUTO_TICKS {
            bytes += 5000;
            let act = aw2.step(AutoIn { bytes, ..Default::default() });
            if i + 1 < AUTO_TICKS {
                assert_eq!(act, AutoAct::None);
            } else {
                assert_eq!(act, AutoAct::ToUdp);
            }
        }
        // Confirm phase: fresh tick ignored, then 2 slow ticks on UDP confirm Fake-TCP wins!
        bytes += 1000;
        assert_eq!(aw2.step(AutoIn { bytes, ..Default::default() }), AutoAct::None);
        bytes += 1000;
        assert_eq!(aw2.step(AutoIn { bytes, ..Default::default() }), AutoAct::None);
        bytes += 1000;
        assert_eq!(aw2.step(AutoIn { bytes, ..Default::default() }), AutoAct::ToFakeTcp);
        assert!(aw2.is_faketcp());
    }
}
