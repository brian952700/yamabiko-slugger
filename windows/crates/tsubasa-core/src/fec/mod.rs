use parking_lot::Mutex;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub const SYM_LEN_HDR: usize = 2;
pub const SYM_OVERHEAD: usize = SYM_LEN_HDR;
pub const MAX_GEN_K: usize = 1024;
pub const MAX_SYM_E: usize = 65535;

// MARK: - GF(256) (Primitive Polynomial 0x11D, matching tsubasa/internal/fec/gf.go bit-for-bit)

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
    mul: Box<[u8; 65536]>,
}

fn gf_tables() -> &'static GfTables {
    static TABLES: OnceLock<GfTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for i in 0..255usize {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if (x & 0x100) != 0 {
                x ^= 0x11D;
            }
        }
        for i in 255..512usize {
            exp[i] = exp[i - 255];
        }
        let mut mul = Box::new([0u8; 65536]);
        for a in 1..256usize {
            let la = log[a] as usize;
            let row = a << 8;
            for b in 1..256usize {
                mul[row | b] = exp[la + log[b] as usize];
            }
        }
        GfTables { exp, log, mul }
    })
}

#[inline]
pub fn gf_inv(a: u8) -> u8 {
    assert!(a != 0, "gf_inv(0)");
    let t = gf_tables();
    t.exp[255 - t.log[a as usize] as usize]
}

#[inline]
pub fn gf_add_mul(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 {
        return;
    }
    if c == 1 {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
        return;
    }
    let row = &gf_tables().mul[(c as usize) << 8..((c as usize) << 8) + 256];
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= row[s as usize];
    }
}

#[inline]
pub fn gf_scale(v: &mut [u8], c: u8) {
    if c == 1 {
        return;
    }
    if c == 0 {
        v.fill(0);
        return;
    }
    let row = &gf_tables().mul[(c as usize) << 8..((c as usize) << 8) + 256];
    for d in v.iter_mut() {
        *d = row[*d as usize];
    }
}

/// Deterministically derives `n` non-zero GF(256) coefficients from `seed`,
/// matching Go's `genCoeffs(seed, n)` bit-for-bit.
pub fn gf_gen_coeffs(seed: u32, n: usize) -> Vec<u8> {
    let mut s: u64 = ((seed as u64) << 1) | 1;
    let mut out = vec![0u8; n];
    for slot in out.iter_mut() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let c = (s & 0xFF) as u8;
        *slot = if c == 0 { 1 } else { c };
    }
    out
}

/// Deterministically derives `n` non-zero GF(256) coefficients via SplitMix64,
/// matching Go `internal/fec/gf.go` `genCoeffsMixed(seed, n)` bit-for-bit.
pub fn gf_gen_coeffs_mixed(seed: u32, n: usize) -> Vec<u8> {
    let mut x: u64 = (seed as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut out = vec![0u8; n];
    let mut i = 0usize;
    while i < n {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let mut j = 0usize;
        while j < 8 && i + j < n {
            let c = ((z >> (8 * j)) & 0xFF) as u8;
            out[i + j] = if c == 0 { 1 } else { c };
            j += 1;
        }
        i += 8;
    }
    out
}

#[inline]
pub fn gf_coeffs_for(seed: u32, n: usize, mixed: bool) -> Vec<u8> {
    if mixed {
        gf_gen_coeffs_mixed(seed, n)
    } else {
        gf_gen_coeffs(seed, n)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairMeta {
    pub gen: u32,
    pub k: u16,
    pub e: u16,
    pub seed: u32,
    pub mixed: bool,
}

#[derive(Debug, Clone)]
pub struct RecoveredSymbol {
    pub gen: u32,
    pub idx: usize,
    pub payload: Vec<u8>,
    pub reconstructed: bool,
}

#[derive(Debug, Clone)]
pub struct FECShortfall {
    pub gen: u32,
    pub have: usize,
    pub k: usize,
    pub age: f64,
    pub idle: f64,
    pub unseen: bool,
}

// MARK: - Tail Redundancy Math

pub struct FECMath;

impl FECMath {
    fn ln_fact(n: usize) -> f64 {
        // Exact cumulative ln(k!) table for small n, Stirling fallback for large n.
        static TABLE: OnceLock<Vec<f64>> = OnceLock::new();
        let tbl = TABLE.get_or_init(|| {
            let mut v = Vec::with_capacity(2049);
            v.push(0.0);
            let mut acc = 0.0;
            for i in 1..=2048usize {
                acc += (i as f64).ln();
                v.push(acc);
            }
            v
        });
        if let Some(&v) = tbl.get(n) {
            v
        } else {
            let x = n as f64;
            x * x.ln() - x + 0.5 * (2.0 * std::f64::consts::PI * x).ln() + 1.0 / (12.0 * x)
        }
    }

    pub fn residual_loss(p: f64, k: usize, r: usize) -> f64 {
        if k == 0 || p <= 0.0 {
            return 0.0;
        }
        if p >= 1.0 {
            return 1.0;
        }
        let n = k + r;
        let lp = p.ln();
        let lq = (-p).ln_1p();
        let lg_n = Self::ln_fact(n);
        let mut s = 0.0;
        for j in (r + 1)..=n {
            let exp_arg = lg_n - Self::ln_fact(j) - Self::ln_fact(n - j)
                + (j as f64) * lp
                + ((n - j) as f64) * lq;
            s += exp_arg.exp() * (j as f64);
        }
        s / (n as f64)
    }

    pub fn repairs_for(p: f64, k: usize, target: f64, min_r: usize, max_r: usize) -> usize {
        let hi_bound = max_r;
        let lo_bound = min_r.min(hi_bound);
        let mut lo = lo_bound;
        let mut hi = hi_bound;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if Self::residual_loss(p, k, mid) <= target {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        lo
    }

    pub fn wilson_upper(raw_p: f64, n: usize, z: f64) -> f64 {
        if n == 0 {
            return raw_p;
        }
        let p = raw_p.clamp(0.0, 1.0);
        let nf = n as f64;
        let z2 = z * z;
        let centre = p + z2 / (2.0 * nf);
        let margin = z * (p * (1.0 - p) / nf + z2 / (4.0 * nf * nf)).sqrt();
        ((centre + margin) / (1.0 + z2 / nf)).min(1.0)
    }
}

// MARK: - Encoder

struct SealedGen {
    gen: u32,
    src: Vec<Vec<u8>>,
    e: usize,
    next_r: usize,
    bytes: usize,
    at: Instant,
}

pub struct FECEncoder {
    gen: u32,
    cur: Vec<Vec<u8>>,
    pub mixed: bool,
    keep_gens: usize,
    keep_bytes: usize,
    keep_age: Duration,
    kept: VecDeque<SealedGen>,
    kept_bytes: usize,
}

impl Default for FECEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FECEncoder {
    pub fn new() -> Self {
        Self {
            gen: 0,
            cur: Vec::new(),
            mixed: false,
            keep_gens: 0,
            keep_bytes: 0,
            keep_age: Duration::ZERO,
            kept: VecDeque::new(),
            kept_bytes: 0,
        }
    }

    pub fn set_retention(&mut self, gens: usize, max_bytes: usize, max_age: Duration) {
        if gens == 0 {
            self.keep_gens = 0;
            self.keep_bytes = 0;
            self.keep_age = Duration::ZERO;
            self.kept.clear();
            self.kept_bytes = 0;
            return;
        }
        self.keep_gens = gens;
        self.keep_bytes = max_bytes;
        self.keep_age = max_age;
        self.trim_kept();
    }

    pub fn expire(&mut self) {
        self.trim_kept();
    }

    pub fn pending(&self) -> usize {
        self.cur.len()
    }

    pub fn add_source(&mut self, payload: Vec<u8>) -> (u32, usize) {
        let g = self.gen;
        let idx = self.cur.len();
        self.cur.push(payload);
        (g, idx)
    }

    pub fn seal(&mut self, n_repairs: usize) -> (Vec<RepairMeta>, Vec<Vec<u8>>) {
        let k = self.cur.len();
        if k == 0 {
            return (Vec::new(), Vec::new());
        }
        let e = self
            .cur
            .iter()
            .map(|s| s.len() + SYM_LEN_HDR)
            .max()
            .unwrap_or(0);

        let mut metas = Vec::with_capacity(n_repairs);
        let mut coded = Vec::with_capacity(n_repairs);
        if n_repairs > 0 {
            let mut tmp = vec![0u8; e];
            for r in 0..n_repairs {
                let (m, c) = Self::encode_repair(self.gen, r, &self.cur, e, self.mixed, &mut tmp);
                metas.push(m);
                coded.push(c);
            }
        }

        if self.keep_gens > 0 {
            let total_bytes: usize = self.cur.iter().map(|s| s.len()).sum();
            let src = std::mem::take(&mut self.cur);
            self.kept.push_back(SealedGen {
                gen: self.gen,
                src,
                e,
                next_r: n_repairs,
                bytes: total_bytes,
                at: Instant::now(),
            });
            self.kept_bytes += total_bytes;
            self.trim_kept();
        } else {
            self.cur.clear();
        }
        self.gen = self.gen.wrapping_add(1);
        (metas, coded)
    }

    pub fn kept_source_count(&self, gen: u32) -> Option<usize> {
        let idx = self.kept_index(gen)?;
        Some(self.kept[idx].src.len())
    }

    pub fn more_repairs(&mut self, gen: u32, count: usize) -> (Vec<RepairMeta>, Vec<Vec<u8>>) {
        self.trim_kept();
        let Some(idx) = self.kept_index(gen) else {
            return (Vec::new(), Vec::new());
        };
        let mixed = self.mixed;
        let sg = &mut self.kept[idx];
        let room = (sg.src.len() + 8).saturating_sub(sg.next_r);
        let n = count.min(room);
        if n == 0 {
            return (Vec::new(), Vec::new());
        }
        let mut metas = Vec::with_capacity(n);
        let mut coded = Vec::with_capacity(n);
        let mut tmp = vec![0u8; sg.e];
        for _ in 0..n {
            let (m, c) = Self::encode_repair(sg.gen, sg.next_r, &sg.src, sg.e, mixed, &mut tmp);
            sg.next_r += 1;
            metas.push(m);
            coded.push(c);
        }
        (metas, coded)
    }

    fn kept_index(&self, gen: u32) -> Option<usize> {
        let oldest = self.kept.front()?;
        let off = gen.wrapping_sub(oldest.gen) as usize;
        if off >= self.kept.len() {
            return None;
        }
        let sg = &self.kept[off];
        if !self.keep_age.is_zero() && sg.at.elapsed() > self.keep_age {
            return None;
        }
        Some(off)
    }

    fn trim_kept(&mut self) {
        let now = Instant::now();
        while let Some(front) = self.kept.front() {
            let too_many = self.kept.len() > self.keep_gens;
            let too_big = self.keep_bytes > 0 && self.kept_bytes > self.keep_bytes;
            let too_old = !self.keep_age.is_zero() && now.saturating_duration_since(front.at) > self.keep_age;
            if !too_many && !too_big && !too_old {
                break;
            }
            if let Some(removed) = self.kept.pop_front() {
                self.kept_bytes = self.kept_bytes.saturating_sub(removed.bytes);
            }
        }
    }

    #[inline]
    pub fn repair_seed(gen: u32, r: usize) -> u32 {
        // SplitMix64 finalizer (matching Go `internal/fec/fec.go` v1.0.0-rc.2.1):
        // eliminates GF(2) arithmetic-progression linear dependence between consecutive repair seeds.
        let mut z = ((gen as u64) << 32) | ((r as u32) as u64);
        z = (z ^ (z >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
        z = (z ^ (z >> 33)).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        z ^= z >> 33;
        z as u32
    }

    fn encode_repair(
        gen: u32,
        r: usize,
        src: &[Vec<u8>],
        e: usize,
        mixed: bool,
        tmp: &mut [u8],
    ) -> (RepairMeta, Vec<u8>) {
        let k = src.len();
        let seed = Self::repair_seed(gen, r);
        let mut c = vec![0u8; e];
        let coeffs = gf_coeffs_for(seed, k, mixed);
        for (i, s) in src.iter().enumerate() {
            let slen = s.len();
            tmp[0] = (slen >> 8) as u8;
            tmp[1] = (slen & 0xFF) as u8;
            tmp[SYM_LEN_HDR..SYM_LEN_HDR + slen].copy_from_slice(s);
            if SYM_LEN_HDR + slen < e {
                tmp[SYM_LEN_HDR + slen..e].fill(0);
            }
            gf_add_mul(&mut c, tmp, coeffs[i]);
        }
        (
            RepairMeta {
                gen,
                k: k as u16,
                e: e as u16,
                seed,
                mixed,
            },
            c,
        )
    }
}

// MARK: - Decoder

struct RepairRow {
    seed: u32,
    mixed: bool,
    coded: Vec<u8>,
}

struct GenState {
    k: usize,
    e: usize,
    known: bool,
    have: HashMap<usize, Vec<u8>>,
    repairs: Vec<RepairRow>,
    repair_ids: HashSet<u32>,
    delivered: HashSet<usize>,
    bytes_held: usize,
    solved: bool,
    counted: bool,
    arrived: usize,
    seen: Vec<u64>,
    solved_at: Instant,
    opened: Instant,
    last: Instant,
}

impl GenState {
    fn new(now: Instant) -> Self {
        Self {
            k: 0,
            e: 0,
            known: false,
            have: HashMap::new(),
            repairs: Vec::new(),
            repair_ids: HashSet::new(),
            delivered: HashSet::new(),
            bytes_held: 0,
            solved: false,
            counted: false,
            arrived: 0,
            seen: Vec::new(),
            solved_at: now,
            opened: now,
            last: now,
        }
    }

    fn arrive(&mut self, idx: usize) {
        let w = idx / 64;
        if self.seen.len() <= w {
            self.seen.resize(w + 1, 0);
        }
        let bit = 1u64 << (idx % 64);
        if (self.seen[w] & bit) == 0 {
            self.seen[w] |= bit;
            self.arrived += 1;
        }
    }

    fn release(&mut self) -> usize {
        let freed = self.bytes_held;
        self.bytes_held = 0;
        self.have.clear();
        self.have.shrink_to_fit();
        self.repairs.clear();
        self.repairs.shrink_to_fit();
        self.repair_ids.clear();
        self.delivered.clear();
        freed
    }
}

struct RetiredGen {
    k: usize,
    all: bool,
    delivered: Vec<u64>,
}

impl RetiredGen {
    fn solved() -> Self {
        Self {
            k: 0,
            all: true,
            delivered: Vec::new(),
        }
    }

    fn take(&mut self, idx: usize) -> bool {
        if self.all || (self.k > 0 && idx >= self.k) {
            return false;
        }
        let w = idx / 64;
        if self.delivered.len() <= w {
            self.delivered.resize(w + 1, 0);
        }
        let bit = 1u64 << (idx % 64);
        if (self.delivered[w] & bit) != 0 {
            return false;
        }
        self.delivered[w] |= bit;
        true
    }
}

#[derive(Default)]
struct LossStats {
    loss_exp: usize,
    loss_rcv: usize,
    avg_k: f64,
    avg_k2: f64,
}

pub struct FECDecoder {
    gens: HashMap<u32, GenState>,
    order: VecDeque<u32>,
    max_gens: usize,
    max_bytes: usize,
    held_bytes: usize,
    max_age: Duration,
    retired: HashMap<u32, RetiredGen>,
    retired_list: VecDeque<u32>,
    newest: u32,
    seen_any: bool,
    rebuilt: VecDeque<u32>,
    loss_stats: Mutex<LossStats>,
}

impl FECDecoder {
    const LATE_GRACE: Duration = Duration::from_millis(200);

    pub fn new(max_gens: usize, max_bytes: usize) -> Self {
        Self {
            gens: HashMap::new(),
            order: VecDeque::new(),
            max_gens: max_gens.max(1),
            max_bytes,
            held_bytes: 0,
            max_age: Duration::ZERO,
            retired: HashMap::new(),
            retired_list: VecDeque::new(),
            newest: 0,
            seen_any: false,
            rebuilt: VecDeque::new(),
            loss_stats: Mutex::new(LossStats::default()),
        }
    }

    pub fn set_retention(&mut self, max_gens: usize, max_age: Duration, max_bytes: Option<usize>) {
        self.max_gens = max_gens.max(1);
        self.max_age = max_age;
        if let Some(mb) = max_bytes {
            self.max_bytes = mb;
        }
        self.retire_old(Instant::now());
    }

    pub fn current_held_bytes(&self) -> usize {
        self.held_bytes
    }

    pub fn expire(&mut self) {
        let now = Instant::now();
        self.sweep(now);
        self.retire_old(now);
    }

    pub fn newest_gen(&self) -> (u32, bool) {
        (self.newest, self.seen_any)
    }

    pub fn loss(&self) -> f64 {
        let st = self.loss_stats.lock();
        if st.loss_exp == 0 {
            return 0.0;
        }
        (1.0 - (st.loss_rcv as f64) / (st.loss_exp as f64)).max(0.0)
    }

    pub fn loss_sample(&self) -> (f64, usize) {
        let st = self.loss_stats.lock();
        if st.loss_exp == 0 {
            return (0.0, 0);
        }
        let l = (1.0 - (st.loss_rcv as f64) / (st.loss_exp as f64)).max(0.0);
        (l, st.loss_exp)
    }

    pub fn source_k(&self) -> f64 {
        let st = self.loss_stats.lock();
        if st.avg_k <= 0.0 {
            0.0
        } else {
            st.avg_k2 / st.avg_k
        }
    }

    pub fn shortfalls(&self, max_count: usize) -> Vec<FECShortfall> {
        if max_count == 0 || self.order.is_empty() {
            return Vec::new();
        }
        let now = Instant::now();
        let mut low = self.newest;
        for &g in &self.order {
            if g < low {
                low = g;
            }
        }
        let span = (4 * self.max_gens) as u32;
        if self.newest.wrapping_sub(low) > span {
            low = self.newest.wrapping_sub(span);
        }
        let mut out = Vec::new();
        let mut g = low;
        while out.len() < max_count {
            if let Some(gs) = self.gens.get(&g) {
                if !gs.solved {
                    out.push(FECShortfall {
                        gen: g,
                        have: gs.have.len() + gs.repairs.len(),
                        k: gs.k,
                        age: now.saturating_duration_since(gs.opened).as_secs_f64(),
                        idle: now.saturating_duration_since(gs.last).as_secs_f64(),
                        unseen: false,
                    });
                }
            } else if !self.retired.contains_key(&g) {
                out.push(FECShortfall {
                    gen: g,
                    have: 0,
                    k: 0,
                    age: 0.0,
                    idle: 0.0,
                    unseen: true,
                });
            }
            if g == self.newest {
                break;
            }
            g = g.wrapping_add(1);
        }
        out
    }

    pub fn add_source(&mut self, gen: u32, idx: usize, payload: &[u8]) -> Vec<RecoveredSymbol> {
        if idx >= MAX_GEN_K {
            return Vec::new();
        }
        let now = Instant::now();
        self.sweep(now);
        if !self.open_gen(gen, now) {
            if let Some(rg) = self.retired.get_mut(&gen) {
                if rg.take(idx) {
                    return vec![RecoveredSymbol {
                        gen,
                        idx,
                        payload: payload.to_vec(),
                        reconstructed: false,
                    }];
                }
            }
            return Vec::new();
        }

        let mut out = Vec::new();
        {
            let gs = self.gens.get_mut(&gen).unwrap();
            if gs.known && idx >= gs.k {
                return Vec::new();
            }
            if gs.solved {
                gs.arrive(idx);
                return Vec::new();
            }
            gs.last = now;
            if !gs.delivered.contains(&idx) {
                gs.arrive(idx);
                let stored = payload.to_vec();
                let slen = stored.len();
                gs.have.insert(idx, stored.clone());
                gs.bytes_held += slen;
                self.held_bytes += slen;
                gs.delivered.insert(idx);
                out.push(RecoveredSymbol {
                    gen,
                    idx,
                    payload: stored,
                    reconstructed: false,
                });
            }
        }

        let solved = self.try_solve(gen, now);
        out.extend(solved);
        if self.max_bytes > 0 && self.held_bytes > self.max_bytes {
            self.retire_old(now);
        }
        out
    }

    pub fn add_repair(&mut self, m: RepairMeta, coded: &[u8]) -> Vec<RecoveredSymbol> {
        let k = m.k as usize;
        let e = m.e as usize;
        if k == 0 || k > MAX_GEN_K || e == 0 || e > MAX_SYM_E || coded.len() != e {
            return Vec::new();
        }
        let now = Instant::now();
        self.sweep(now);
        if !self.open_gen(m.gen, now) {
            return Vec::new();
        }

        let need_observe = {
            let gs = self.gens.get(&m.gen).unwrap();
            if gs.solved {
                return Vec::new();
            }
            if gs.known && (k != gs.k || e != gs.e) {
                return Vec::new();
            }
            if gs.repair_ids.contains(&m.seed) || gs.repairs.len() >= k + 8 {
                return Vec::new();
            }
            !gs.known
        };
        if need_observe {
            self.observe_k(k);
        }

        {
            let gs = self.gens.get_mut(&m.gen).unwrap();
            gs.known = true;
            gs.k = k;
            gs.e = e;
            let drop_keys: Vec<usize> = gs.have.keys().copied().filter(|&i| i >= k).collect();
            for dk in drop_keys {
                if let Some(rem) = gs.have.remove(&dk) {
                    gs.bytes_held = gs.bytes_held.saturating_sub(rem.len());
                    self.held_bytes = self.held_bytes.saturating_sub(rem.len());
                }
            }
            gs.repair_ids.insert(m.seed);
            let stored = coded.to_vec();
            let slen = stored.len();
            gs.repairs.push(RepairRow {
                seed: m.seed,
                mixed: m.mixed,
                coded: stored,
            });
            gs.bytes_held += slen;
            self.held_bytes += slen;
            gs.last = now;
        }

        let out = self.try_solve(m.gen, now);
        if self.max_bytes > 0 && self.held_bytes > self.max_bytes {
            self.retire_old(now);
        }
        out
    }

    fn open_gen(&mut self, g: u32, now: Instant) -> bool {
        if self.gens.contains_key(&g) {
            return true;
        }
        if self.retired.contains_key(&g) {
            return false;
        }
        self.gens.insert(g, GenState::new(now));
        self.order.push_back(g);
        if !self.seen_any || g > self.newest {
            self.newest = g;
            self.seen_any = true;
        }
        self.retire_old(now);
        self.gens.contains_key(&g)
    }

    fn sweep(&mut self, now: Instant) {
        while let Some(&g) = self.rebuilt.front() {
            let ready = match self.gens.get(&g) {
                Some(gs) => now.saturating_duration_since(gs.solved_at) >= Self::LATE_GRACE,
                None => true,
            };
            if !ready {
                break;
            }
            self.rebuilt.pop_front();
            self.finalize_gen(g);
        }
    }

    fn finalize_gen(&mut self, g: u32) {
        if let Some(gs) = self.gens.get_mut(&g) {
            Self::finalize_state(gs, &self.loss_stats);
        }
    }

    fn finalize_state(gs: &mut GenState, stats: &Mutex<LossStats>) {
        if gs.counted {
            return;
        }
        gs.counted = true;
        let mut st = stats.lock();
        if !gs.known {
            let k = (st.avg_k + 0.5) as usize;
            if k > 0 {
                let charge = k.max(gs.arrived);
                st.loss_exp += charge;
                st.loss_rcv += gs.arrived;
                if st.loss_exp > 4096 {
                    st.loss_exp /= 2;
                    st.loss_rcv /= 2;
                }
            }
            return;
        }
        st.loss_exp += gs.k;
        st.loss_rcv += gs.arrived.min(gs.k);
        if st.loss_exp > 4096 {
            st.loss_exp /= 2;
            st.loss_rcv /= 2;
        }
    }

    fn observe_k(&self, k: usize) {
        let kf = k as f64;
        let mut st = self.loss_stats.lock();
        if st.avg_k == 0.0 {
            st.avg_k = kf;
            st.avg_k2 = kf * kf;
        } else {
            st.avg_k += (kf - st.avg_k) / 64.0;
            st.avg_k2 += (kf * kf - st.avg_k2) / 64.0;
        }
    }

    fn retire_old(&mut self, now: Instant) {
        let retired_cap = 4 * self.max_gens;
        while let Some(&old) = self.order.front() {
            let live_order = self.order.len();
            let stale = !self.max_age.is_zero()
                && self
                    .gens
                    .get(&old)
                    .map(|gs| now.saturating_duration_since(gs.opened) > self.max_age)
                    .unwrap_or(false);
            let over_bytes = self.max_bytes > 0 && self.held_bytes > self.max_bytes && live_order > 1;
            if live_order <= self.max_gens && !stale && !over_bytes {
                break;
            }
            self.order.pop_front();
            let retired_entry = if let Some(mut gs) = self.gens.remove(&old) {
                Self::finalize_state(&mut gs, &self.loss_stats);
                let freed = gs.release();
                self.held_bytes = self.held_bytes.saturating_sub(freed);
                if gs.solved {
                    RetiredGen::solved()
                } else {
                    let mut rg = RetiredGen {
                        k: if gs.known { gs.k } else { 0 },
                        all: false,
                        delivered: Vec::new(),
                    };
                    for idx in gs.delivered {
                        rg.take(idx);
                    }
                    rg
                }
            } else {
                RetiredGen {
                    k: 0,
                    all: false,
                    delivered: Vec::new(),
                }
            };
            self.retired.insert(old, retired_entry);
            self.retired_list.push_back(old);
            while self.retired_list.len() > retired_cap {
                if let Some(ev) = self.retired_list.pop_front() {
                    self.retired.remove(&ev);
                }
            }
        }
    }

    fn try_solve(&mut self, gen: u32, now: Instant) -> Vec<RecoveredSymbol> {
        let (k, e, m) = {
            let Some(gs) = self.gens.get_mut(&gen) else {
                return Vec::new();
            };
            if !gs.known || gs.solved {
                return Vec::new();
            }
            if gs.have.len() >= gs.k {
                gs.solved = true;
                Self::finalize_state(gs, &self.loss_stats);
                let freed = gs.release();
                self.held_bytes = self.held_bytes.saturating_sub(freed);
                return Vec::new();
            }
            if gs.have.len() + gs.repairs.len() < gs.k {
                return Vec::new();
            }
            (gs.k, gs.e, gs.have.len() + gs.repairs.len())
        };

        let mut a = vec![0u8; m * k];
        let mut b = vec![0u8; m * e];
        let mut row_idx = 0usize;
        {
            let gs = self.gens.get(&gen).unwrap();
            for (&idx, payload) in &gs.have {
                if idx >= k {
                    continue;
                }
                a[row_idx * k + idx] = 1;
                let plen = payload.len();
                let boff = row_idx * e;
                b[boff] = (plen >> 8) as u8;
                b[boff + 1] = (plen & 0xFF) as u8;
                let copy_n = plen.min(e.saturating_sub(SYM_LEN_HDR));
                b[boff + SYM_LEN_HDR..boff + SYM_LEN_HDR + copy_n].copy_from_slice(&payload[..copy_n]);
                row_idx += 1;
            }
            for rp in &gs.repairs {
                let coeffs = gf_coeffs_for(rp.seed, k, rp.mixed);
                a[row_idx * k..row_idx * k + k].copy_from_slice(&coeffs);
                let copy_n = rp.coded.len().min(e);
                b[row_idx * e..row_idx * e + copy_n].copy_from_slice(&rp.coded[..copy_n]);
                row_idx += 1;
            }
        }

        let Some(pivot_row) = Self::gauss_jordan_flat(&mut a, &mut b, row_idx, k, e) else {
            return Vec::new();
        };

        let mut out = Vec::new();
        let freed = {
            let gs = self.gens.get_mut(&gen).unwrap();
            gs.solved = true;
            gs.solved_at = now;
            for (idx, &pr) in pivot_row.iter().enumerate() {
                if gs.delivered.contains(&idx) {
                    continue;
                }
                let boff = pr * e;
                let n = ((b[boff] as usize) << 8) | (b[boff + 1] as usize);
                if SYM_LEN_HDR + n > e {
                    continue;
                }
                gs.delivered.insert(idx);
                out.push(RecoveredSymbol {
                    gen,
                    idx,
                    payload: b[boff + SYM_LEN_HDR..boff + SYM_LEN_HDR + n].to_vec(),
                    reconstructed: true,
                });
            }
            gs.release()
        };
        self.held_bytes = self.held_bytes.saturating_sub(freed);
        self.rebuilt.push_back(gen);
        out
    }

    fn gauss_jordan_flat(a: &mut [u8], b: &mut [u8], m: usize, k: usize, e: usize) -> Option<Vec<usize>> {
        let mut pivot_row = vec![usize::MAX; k];
        let mut r = 0usize;
        for col in 0..k {
            if r >= m {
                break;
            }
            let sel = (r..m).find(|&i| a[i * k + col] != 0);
            let Some(sel) = sel else { continue };
            if sel != r {
                for j in 0..k {
                    a.swap(r * k + j, sel * k + j);
                }
                for j in 0..e {
                    b.swap(r * e + j, sel * e + j);
                }
            }
            let inv = gf_inv(a[r * k + col]);
            gf_scale(&mut a[r * k..r * k + k], inv);
            gf_scale(&mut b[r * e..r * e + e], inv);

            for i in 0..m {
                if i == r {
                    continue;
                }
                let f = a[i * k + col];
                if f != 0 {
                    // Split borrows cleanly with zero unsafe code
                    if i < r {
                        let (lo_a, hi_a) = a.split_at_mut(r * k);
                        gf_add_mul(&mut lo_a[i * k..i * k + k], &hi_a[..k], f);
                        let (lo_b, hi_b) = b.split_at_mut(r * e);
                        gf_add_mul(&mut lo_b[i * e..i * e + e], &hi_b[..e], f);
                    } else {
                        let (lo_a, hi_a) = a.split_at_mut(i * k);
                        gf_add_mul(&mut hi_a[..k], &lo_a[r * k..r * k + k], f);
                        let (lo_b, hi_b) = b.split_at_mut(i * e);
                        gf_add_mul(&mut hi_b[..e], &lo_b[r * e..r * e + e], f);
                    }
                }
            }
            pivot_row[col] = r;
            r += 1;
        }
        if pivot_row.contains(&usize::MAX) {
            return None;
        }
        Some(pivot_row)
    }
}
