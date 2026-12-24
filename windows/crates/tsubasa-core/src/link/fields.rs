// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use crate::wire::{
    FrameCodec, HopStatus, FIELD_DECL_HI, FIELD_DECL_LO, FIELD_HOPS, FIELD_SEEN, FIELD_WANT_HOPS,
};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const N_DECL: usize = (FIELD_DECL_HI - FIELD_DECL_LO) as usize + 1;

pub const DUE_SEEN: u32 = 1 << 0;
pub const DUE_DECL: u32 = 1 << 1;
pub const DUE_ASK: u32 = 1 << 2;
pub const DUE_HOPS: u32 = 1 << 3;

#[derive(Debug, Clone, Default)]
pub struct Declaration {
    pub val: Vec<u8>,
    pub ver: u16,
    pub said: bool,
    pub seen: bool,
    pub first: Option<Instant>,
    pub again: Option<Instant>,
    pub tries: usize,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PeerDecl {
    pub ver: u16,
    pub have: bool,
}

pub type HopsProviderFn = Arc<dyn Fn() -> Vec<HopStatus> + Send + Sync>;

pub struct ControlInner {
    pub mine: [Declaration; N_DECL],
    pub theirs: [PeerDecl; N_DECL],
    pub seen: Vec<u8>, // packed (tag:u8, ver_hi:u8, ver_lo:u8)
    pub hops_val: Vec<u8>,
    pub hops_from: Option<HopsProviderFn>,
    pub want_us: u64, // how often this end has declared it wants reports (us); 0 = not declared
}

impl Default for ControlInner {
    fn default() -> Self {
        Self {
            mine: std::array::from_fn(|_| Declaration::default()),
            theirs: [PeerDecl::default(); N_DECL],
            seen: Vec::new(),
            hops_val: Vec::new(),
            hops_from: None,
            want_us: 0,
        }
    }
}

/// Piggybacked Wire v2 link-control state machine matching Go `link/fields.go`.
pub struct LinkControl {
    pub inner: Mutex<ControlInner>,
    /// Bitmask of paths (`1 << path`) that owe a `FIELD_REPORT` to the peer.
    pub owed: AtomicU32,
    /// Bitmask of `DUE_*` flags waiting to ride on the next datagram or `tell_on`.
    pub due: AtomicU32,
    /// Monotonic timestamp (ns since link epoch + 1; 0 = none) of unanswered `FIELD_WANT_HOPS`.
    pub hops_at_ns: AtomicU64,
    /// Interval (ns) at which peer wants `FIELD_REPORT`s; 0 = only on `FLAG_WANT`.
    pub every_ns: AtomicU64,
    /// Observed single-try declaration round-trip time (ns); 0 = none yet.
    pub round_ns: AtomicU64,
}

impl Default for LinkControl {
    fn default() -> Self {
        Self::new()
    }
}

impl LinkControl {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(ControlInner::default()),
            owed: AtomicU32::new(0),
            due: AtomicU32::new(0),
            hops_at_ns: AtomicU64::new(0),
            every_ns: AtomicU64::new(0),
            round_ns: AtomicU64::new(0),
        }
    }

    /// Declares `val` under declaration tag `0x10..=0x17`. Returns `true` if the value changed.
    pub fn declare(&self, tag: u8, val: &[u8]) -> bool {
        if !(FIELD_DECL_LO..=FIELD_DECL_HI).contains(&tag) || val.len() > 253 {
            return false;
        }
        let mut c = self.inner.lock();
        Self::declare_locked(&mut c, &self.due, tag, val)
    }

    pub fn declare_locked(
        c: &mut ControlInner,
        due: &AtomicU32,
        tag: u8,
        val: &[u8],
    ) -> bool {
        if !(FIELD_DECL_LO..=FIELD_DECL_HI).contains(&tag) || val.len() > 253 {
            return false;
        }
        let d = &mut c.mine[(tag - FIELD_DECL_LO) as usize];
        if d.said && d.val.as_slice() == val {
            return false;
        }
        d.val.clear();
        d.val.extend_from_slice(val);
        d.ver = d.ver.wrapping_add(1);
        d.said = true;
        d.seen = false;
        d.tries = 0;
        d.again = None;
        due.fetch_or(DUE_DECL, Ordering::AcqRel);
        true
    }

    /// Exponential backoff interval for re-sending an unacknowledged declaration:
    /// `max(2 * base, 20ms) << min(tries - 1, 6)`.
    pub fn retell_delay(&self, tries: usize, hs_rtt: Duration) -> Duration {
        let round = self.round_ns.load(Ordering::Relaxed);
        let base = if round > 0 {
            Duration::from_nanos(round)
        } else {
            hs_rtt
        };
        let min_base = (base * 2).max(Duration::from_millis(20));
        let shift = tries.saturating_sub(1).min(6) as u32;
        min_base.checked_mul(1u32 << shift).unwrap_or(Duration::from_secs(60))
    }

    #[inline]
    pub fn is_due(&self) -> bool {
        self.owed.load(Ordering::Acquire) != 0 || self.due.load(Ordering::Acquire) != 0
    }

    #[inline]
    pub fn reports_every(&self) -> Duration {
        Duration::from_nanos(self.every_ns.load(Ordering::Acquire))
    }

    /// Checks whether any non-declaration work is due, or any unseen declaration's retry timer expired.
    pub fn has_ready_non_owed_work(&self, now: Instant) -> bool {
        let d = self.due.load(Ordering::Acquire);
        if (d & !DUE_DECL) != 0 {
            return true;
        }
        if (d & DUE_DECL) != 0 {
            let c = self.inner.lock();
            for decl in &c.mine {
                if decl.said && !decl.seen && decl.again.is_none_or(|a| now >= a) {
                    return true;
                }
            }
        }
        false
    }

    /// Gathers control TLV fields (`FIELD_SEEN`, unseen declarations, `FIELD_WANT_HOPS`, `FIELD_HOPS`)
    /// that fit into `room` bytes. `FIELD_REPORT` is appended afterwards by `TsubasaLink::gather`.
    pub fn gather_control(
        &self,
        now: Instant,
        room: usize,
        alone: bool,
        hs_rtt: Duration,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let mut c = self.inner.lock();
        if !c.seen.is_empty() && out.len() + 2 + c.seen.len() <= room {
            let _ = FrameCodec::append_field(&mut out, FIELD_SEEN, &c.seen);
            c.seen.clear();
            self.due.fetch_and(!DUE_SEEN, Ordering::AcqRel);
        }
        for i in 0..N_DECL {
            let d = &mut c.mine[i];
            if !d.said || d.seen || out.len() + 4 + d.val.len() > room {
                continue;
            }
            out.push(FIELD_DECL_LO + (i as u8));
            out.push((2 + d.val.len()) as u8);
            out.extend_from_slice(&d.ver.to_be_bytes());
            out.extend_from_slice(&d.val);
            if d.tries == 0 || (alone && d.again.is_none_or(|a| now >= a)) {
                d.tries += 1;
                if d.tries == 1 {
                    d.first = Some(now);
                }
                d.again = Some(now + self.retell_delay(d.tries, hs_rtt));
            }
        }
        if (self.due.load(Ordering::Acquire) & DUE_ASK) != 0 && out.len() + 2 <= room {
            out.push(FIELD_WANT_HOPS);
            out.push(0);
            self.due.fetch_and(!DUE_ASK, Ordering::AcqRel);
        }
        if (self.due.load(Ordering::Acquire) & DUE_HOPS) != 0
            && out.len() + 2 + c.hops_val.len() <= room
        {
            let _ = FrameCodec::append_field(&mut out, FIELD_HOPS, &c.hops_val);
            self.due.fetch_and(!DUE_HOPS, Ordering::AcqRel);
        }
        out
    }

    /// Processes an inbound `FIELD_SEEN` TLV payload.
    pub fn on_seen(&self, mut v: &[u8], now: Instant) {
        let mut c = self.inner.lock();
        while v.len() >= 3 {
            let tag = v[0];
            let ver = u16::from_be_bytes([v[1], v[2]]);
            v = &v[3..];
            if !(FIELD_DECL_LO..=FIELD_DECL_HI).contains(&tag) {
                continue;
            }
            let d = &mut c.mine[(tag - FIELD_DECL_LO) as usize];
            if d.said && !d.seen && d.ver == ver {
                d.seen = true;
                if d.tries == 1 {
                    if let Some(first) = d.first {
                        let rtt_ns = now.saturating_duration_since(first).as_nanos() as u64;
                        self.round_ns.store(rtt_ns.max(1), Ordering::Release);
                    }
                }
            }
        }
        let unseen = c.mine.iter().any(|d| d.said && !d.seen);
        if !unseen {
            self.due.fetch_and(!DUE_DECL, Ordering::AcqRel);
        }
    }

    /// Processes an inbound declaration `(tag, ver)` using RFC 1982 signed `i16` comparison.
    /// Always records `(tag, latest_ver)` in `seen` so the peer can stop re-sending.
    /// Returns `true` if this declaration version is newer than any previously seen version.
    pub fn on_peer_decl(&self, tag: u8, ver: u16) -> bool {
        let mut c = self.inner.lock();
        let t = &mut c.theirs[(tag - FIELD_DECL_LO) as usize];
        let is_new = !t.have || (ver.wrapping_sub(t.ver) as i16) > 0;
        if is_new {
            t.ver = ver;
            t.have = true;
        }
        let cur_ver = t.ver;
        let vb = cur_ver.to_be_bytes();
        let mut named = false;
        let mut i = 0usize;
        while i + 3 <= c.seen.len() {
            if c.seen[i] == tag {
                c.seen[i + 1] = vb[0];
                c.seen[i + 2] = vb[1];
                named = true;
            }
            i += 3;
        }
        if !named {
            c.seen.push(tag);
            c.seen.push(vb[0]);
            c.seen.push(vb[1]);
        }
        self.due.fetch_or(DUE_SEEN, Ordering::AcqRel);
        is_new
    }

    pub fn set_hops_reply(&self, hops: &[HopStatus]) {
        let mut encoded = Vec::with_capacity(hops.len() * FrameCodec::HOP_LEN);
        for &h in hops {
            if encoded.len() + FrameCodec::HOP_LEN > 255 {
                break;
            }
            encoded.extend_from_slice(&FrameCodec::encode_hop(h));
        }
        {
            let mut c = self.inner.lock();
            c.hops_val = encoded;
        }
        self.due.fetch_or(DUE_HOPS, Ordering::AcqRel);
    }
}
