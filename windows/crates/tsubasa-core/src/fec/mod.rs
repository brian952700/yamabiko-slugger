// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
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
    nibbles: Box<[[u8; 32]; 256]>,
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
        let mut nibbles = Box::new([[0u8; 32]; 256]);
        for c in 1..256usize {
            let row = c << 8;
            for v in 0..16usize {
                nibbles[c][v] = mul[row | v];
                nibbles[c][16 + v] = mul[row | (v << 4)];
            }
        }
        GfTables {
            exp,
            log,
            mul,
            nibbles,
        }
    })
}

#[inline]
pub fn gf_inv(a: u8) -> u8 {
    assert!(a != 0, "gf_inv(0)");
    let t = gf_tables();
    t.exp[255 - t.log[a as usize] as usize]
}

/// Reports the active GF(256) kernel on the current CPU (`"avx2"`, `"ssse3"`, `"neon"`, or `"table"`).
pub fn gf_kernel_name() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return "avx2";
        }
        if std::arch::is_x86_feature_detected!("ssse3") {
            return "ssse3";
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        return "neon";
    }
    #[allow(unreachable_code)]
    "table"
}

/// Pure scalar 256x256 flat-table `dst[i] ^= c * src[i]` over GF(256).
#[inline]
pub fn gf_add_mul_scalar(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 {
        return;
    }
    let len = dst.len().min(src.len());
    if len == 0 {
        return;
    }
    if c == 1 {
        for (d, &s) in dst[..len].iter_mut().zip(src[..len].iter()) {
            *d ^= s;
        }
        return;
    }
    let row = &gf_tables().mul[(c as usize) << 8..((c as usize) << 8) + 256];
    for (d, &s) in dst[..len].iter_mut().zip(src[..len].iter()) {
        *d ^= row[s as usize];
    }
}

/// Pure scalar 256x256 flat-table `v[i] *= c` over GF(256).
#[inline]
pub fn gf_scale_scalar(v: &mut [u8], c: u8) {
    if c == 1 || v.is_empty() {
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

#[cfg(target_arch = "x86_64")]
mod simd_x86 {
    use std::arch::x86_64::*;

    /// 32 zeros followed by 32 `0xFF`: the 32 bytes starting at `rem` keep the last `rem` bytes.
    /// Matches upstream `internal/fec/kernel_amd64.s` `last<>`.
    static LAST_MASK: [u8; 64] = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    ];

    #[target_feature(enable = "avx2")]
    pub unsafe fn xor_avx2(mut dst: *mut u8, mut src: *const u8, len: usize) {
        debug_assert!(len >= 32);
        let rem = len & 31;
        let mut whole = len;
        if rem != 0 {
            let tail_s = _mm256_loadu_si256(src.add(len - 32) as *const __m256i);
            let tail_m = _mm256_loadu_si256(LAST_MASK.as_ptr().add(rem) as *const __m256i);
            let tail_d = _mm256_loadu_si256(dst.add(len - 32) as *const __m256i);
            let masked = _mm256_and_si256(tail_s, tail_m);
            _mm256_storeu_si256(dst.add(len - 32) as *mut __m256i, _mm256_xor_si256(tail_d, masked));
            whole -= rem;
        }
        if (whole & 32) != 0 {
            let s = _mm256_loadu_si256(src as *const __m256i);
            let d = _mm256_loadu_si256(dst as *const __m256i);
            _mm256_storeu_si256(dst as *mut __m256i, _mm256_xor_si256(d, s));
            src = src.add(32);
            dst = dst.add(32);
            whole -= 32;
        }
        while whole >= 64 {
            let s0 = _mm256_loadu_si256(src as *const __m256i);
            let s1 = _mm256_loadu_si256(src.add(32) as *const __m256i);
            let d0 = _mm256_loadu_si256(dst as *const __m256i);
            let d1 = _mm256_loadu_si256(dst.add(32) as *const __m256i);
            _mm256_storeu_si256(dst as *mut __m256i, _mm256_xor_si256(d0, s0));
            _mm256_storeu_si256(dst.add(32) as *mut __m256i, _mm256_xor_si256(d1, s1));
            src = src.add(64);
            dst = dst.add(64);
            whole -= 64;
        }
    }

    #[target_feature(enable = "sse2")]
    pub unsafe fn xor_sse2(mut dst: *mut u8, mut src: *const u8, blocks16: usize) {
        for _ in 0..blocks16 {
            let s = _mm_loadu_si128(src as *const __m128i);
            let d = _mm_loadu_si128(dst as *const __m128i);
            _mm_storeu_si128(dst as *mut __m128i, _mm_xor_si128(d, s));
            src = src.add(16);
            dst = dst.add(16);
        }
    }

    /// Upstream `mulAddAVX2` (`internal/fec/kernel_amd64.s`):
    /// handles ALL `len >= 32` bytes via masked overlapping tail-first + 64B unrolled main loop,
    /// eliminating SSSE3 table reload and scalar tail completely.
    #[target_feature(enable = "avx2")]
    pub unsafe fn add_mul_avx2(
        tab: &[u8; 32],
        mut dst: *mut u8,
        mut src: *const u8,
        len: usize,
    ) {
        debug_assert!(len >= 32);
        let lo_128 = _mm_loadu_si128(tab.as_ptr() as *const __m128i);
        let hi_128 = _mm_loadu_si128(tab.as_ptr().add(16) as *const __m128i);
        let tbl_lo = _mm256_broadcastsi128_si256(lo_128);
        let tbl_hi = _mm256_broadcastsi128_si256(hi_128);
        let mask = _mm256_set1_epi8(0x0F);

        let rem = len & 31;
        let mut whole = len;
        if rem != 0 {
            let s = _mm256_loadu_si256(src.add(len - 32) as *const __m256i);
            let lo = _mm256_and_si256(s, mask);
            let hi = _mm256_and_si256(_mm256_srli_epi64(s, 4), mask);
            let prod = _mm256_xor_si256(
                _mm256_shuffle_epi8(tbl_lo, lo),
                _mm256_shuffle_epi8(tbl_hi, hi),
            );
            let tail_m = _mm256_loadu_si256(LAST_MASK.as_ptr().add(rem) as *const __m256i);
            let masked = _mm256_and_si256(prod, tail_m);
            let d = _mm256_loadu_si256(dst.add(len - 32) as *const __m256i);
            _mm256_storeu_si256(dst.add(len - 32) as *mut __m256i, _mm256_xor_si256(d, masked));
            whole -= rem;
        }

        if (whole & 32) != 0 {
            let s = _mm256_loadu_si256(src as *const __m256i);
            let lo = _mm256_and_si256(s, mask);
            let hi = _mm256_and_si256(_mm256_srli_epi64(s, 4), mask);
            let prod = _mm256_xor_si256(
                _mm256_shuffle_epi8(tbl_lo, lo),
                _mm256_shuffle_epi8(tbl_hi, hi),
            );
            let d = _mm256_loadu_si256(dst as *const __m256i);
            _mm256_storeu_si256(dst as *mut __m256i, _mm256_xor_si256(d, prod));
            src = src.add(32);
            dst = dst.add(32);
            whole -= 32;
        }

        while whole >= 64 {
            let s0 = _mm256_loadu_si256(src as *const __m256i);
            let s1 = _mm256_loadu_si256(src.add(32) as *const __m256i);

            let lo0 = _mm256_and_si256(s0, mask);
            let hi0 = _mm256_and_si256(_mm256_srli_epi64(s0, 4), mask);
            let p0 = _mm256_xor_si256(
                _mm256_shuffle_epi8(tbl_lo, lo0),
                _mm256_shuffle_epi8(tbl_hi, hi0),
            );

            let lo1 = _mm256_and_si256(s1, mask);
            let hi1 = _mm256_and_si256(_mm256_srli_epi64(s1, 4), mask);
            let p1 = _mm256_xor_si256(
                _mm256_shuffle_epi8(tbl_lo, lo1),
                _mm256_shuffle_epi8(tbl_hi, hi1),
            );

            let d0 = _mm256_loadu_si256(dst as *const __m256i);
            let d1 = _mm256_loadu_si256(dst.add(32) as *const __m256i);
            _mm256_storeu_si256(dst as *mut __m256i, _mm256_xor_si256(d0, p0));
            _mm256_storeu_si256(dst.add(32) as *mut __m256i, _mm256_xor_si256(d1, p1));

            src = src.add(64);
            dst = dst.add(64);
            whole -= 64;
        }
    }

    #[target_feature(enable = "avx2")]
    pub unsafe fn scale_avx2(tab: &[u8; 32], mut v: *mut u8, len: usize) {
        debug_assert!(len >= 32);
        let lo_128 = _mm_loadu_si128(tab.as_ptr() as *const __m128i);
        let hi_128 = _mm_loadu_si128(tab.as_ptr().add(16) as *const __m128i);
        let tbl_lo = _mm256_broadcastsi128_si256(lo_128);
        let tbl_hi = _mm256_broadcastsi128_si256(hi_128);
        let mask = _mm256_set1_epi8(0x0F);

        let rem = len & 31;
        let mut whole = len;
        if rem != 0 {
            let s = _mm256_loadu_si256(v.add(len - 32) as *const __m256i);
            let lo = _mm256_and_si256(s, mask);
            let hi = _mm256_and_si256(_mm256_srli_epi64(s, 4), mask);
            let prod = _mm256_xor_si256(
                _mm256_shuffle_epi8(tbl_lo, lo),
                _mm256_shuffle_epi8(tbl_hi, hi),
            );
            let tail_m = _mm256_loadu_si256(LAST_MASK.as_ptr().add(rem) as *const __m256i);
            let blended = _mm256_or_si256(
                _mm256_and_si256(prod, tail_m),
                _mm256_andnot_si256(tail_m, s),
            );
            _mm256_storeu_si256(v.add(len - 32) as *mut __m256i, blended);
            whole -= rem;
        }

        if (whole & 32) != 0 {
            let s = _mm256_loadu_si256(v as *const __m256i);
            let lo = _mm256_and_si256(s, mask);
            let hi = _mm256_and_si256(_mm256_srli_epi64(s, 4), mask);
            let prod = _mm256_xor_si256(
                _mm256_shuffle_epi8(tbl_lo, lo),
                _mm256_shuffle_epi8(tbl_hi, hi),
            );
            _mm256_storeu_si256(v as *mut __m256i, prod);
            v = v.add(32);
            whole -= 32;
        }

        while whole >= 64 {
            let s0 = _mm256_loadu_si256(v as *const __m256i);
            let s1 = _mm256_loadu_si256(v.add(32) as *const __m256i);

            let lo0 = _mm256_and_si256(s0, mask);
            let hi0 = _mm256_and_si256(_mm256_srli_epi64(s0, 4), mask);
            let p0 = _mm256_xor_si256(
                _mm256_shuffle_epi8(tbl_lo, lo0),
                _mm256_shuffle_epi8(tbl_hi, hi0),
            );

            let lo1 = _mm256_and_si256(s1, mask);
            let hi1 = _mm256_and_si256(_mm256_srli_epi64(s1, 4), mask);
            let p1 = _mm256_xor_si256(
                _mm256_shuffle_epi8(tbl_lo, lo1),
                _mm256_shuffle_epi8(tbl_hi, hi1),
            );

            _mm256_storeu_si256(v as *mut __m256i, p0);
            _mm256_storeu_si256(v.add(32) as *mut __m256i, p1);
            v = v.add(64);
            whole -= 64;
        }
    }

    #[target_feature(enable = "ssse3")]
    pub unsafe fn add_mul_ssse3(
        tab: &[u8; 32],
        mut dst: *mut u8,
        mut src: *const u8,
        blocks16: usize,
    ) {
        let tbl_lo = _mm_loadu_si128(tab.as_ptr() as *const __m128i);
        let tbl_hi = _mm_loadu_si128(tab.as_ptr().add(16) as *const __m128i);
        let mask = _mm_set1_epi8(0x0F);

        for _ in 0..blocks16 {
            let s = _mm_loadu_si128(src as *const __m128i);
            let lo = _mm_and_si128(s, mask);
            let hi = _mm_and_si128(_mm_srli_epi64(s, 4), mask);
            let prod = _mm_xor_si128(
                _mm_shuffle_epi8(tbl_lo, lo),
                _mm_shuffle_epi8(tbl_hi, hi),
            );
            let d = _mm_loadu_si128(dst as *const __m128i);
            _mm_storeu_si128(dst as *mut __m128i, _mm_xor_si128(d, prod));
            src = src.add(16);
            dst = dst.add(16);
        }
    }

    #[target_feature(enable = "ssse3")]
    pub unsafe fn scale_ssse3(tab: &[u8; 32], mut v: *mut u8, blocks16: usize) {
        let tbl_lo = _mm_loadu_si128(tab.as_ptr() as *const __m128i);
        let tbl_hi = _mm_loadu_si128(tab.as_ptr().add(16) as *const __m128i);
        let mask = _mm_set1_epi8(0x0F);

        for _ in 0..blocks16 {
            let s = _mm_loadu_si128(v as *const __m128i);
            let lo = _mm_and_si128(s, mask);
            let hi = _mm_and_si128(_mm_srli_epi64(s, 4), mask);
            let prod = _mm_xor_si128(
                _mm_shuffle_epi8(tbl_lo, lo),
                _mm_shuffle_epi8(tbl_hi, hi),
            );
            _mm_storeu_si128(v as *mut __m128i, prod);
            v = v.add(16);
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod simd_neon {
    use std::arch::aarch64::*;

    static LAST_MASK16: [u8; 32] = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    ];

    #[target_feature(enable = "neon")]
    pub unsafe fn xor_neon(mut dst: *mut u8, mut src: *const u8, len: usize) {
        debug_assert!(len >= 16);
        let rem = len & 15;
        let mut whole = len;
        if rem != 0 {
            let s = vld1q_u8(src.add(len - 16));
            let m = vld1q_u8(LAST_MASK16.as_ptr().add(rem));
            let d = vld1q_u8(dst.add(len - 16));
            vst1q_u8(dst.add(len - 16), veorq_u8(d, vandq_u8(s, m)));
            whole -= rem;
        }
        if (whole & 16) != 0 {
            let s = vld1q_u8(src);
            let d = vld1q_u8(dst);
            vst1q_u8(dst, veorq_u8(d, s));
            src = src.add(16);
            dst = dst.add(16);
            whole -= 16;
        }
        while whole >= 32 {
            let s0 = vld1q_u8(src);
            let s1 = vld1q_u8(src.add(16));
            let d0 = vld1q_u8(dst);
            let d1 = vld1q_u8(dst.add(16));
            vst1q_u8(dst, veorq_u8(d0, s0));
            vst1q_u8(dst.add(16), veorq_u8(d1, s1));
            src = src.add(32);
            dst = dst.add(32);
            whole -= 32;
        }
    }

    #[target_feature(enable = "neon")]
    pub unsafe fn add_mul_neon(
        tab: &[u8; 32],
        mut dst: *mut u8,
        mut src: *const u8,
        len: usize,
    ) {
        debug_assert!(len >= 16);
        let tbl_lo = vld1q_u8(tab.as_ptr());
        let tbl_hi = vld1q_u8(tab.as_ptr().add(16));
        let mask = vdupq_n_u8(0x0F);

        let rem = len & 15;
        let mut whole = len;
        if rem != 0 {
            let s = vld1q_u8(src.add(len - 16));
            let lo = vandq_u8(s, mask);
            let hi = vshrq_n_u8::<4>(s);
            let prod = veorq_u8(vqtbl1q_u8(tbl_lo, lo), vqtbl1q_u8(tbl_hi, hi));
            let tail_m = vld1q_u8(LAST_MASK16.as_ptr().add(rem));
            let d = vld1q_u8(dst.add(len - 16));
            vst1q_u8(dst.add(len - 16), veorq_u8(d, vandq_u8(prod, tail_m)));
            whole -= rem;
        }
        if (whole & 16) != 0 {
            let s = vld1q_u8(src);
            let lo = vandq_u8(s, mask);
            let hi = vshrq_n_u8::<4>(s);
            let prod = veorq_u8(vqtbl1q_u8(tbl_lo, lo), vqtbl1q_u8(tbl_hi, hi));
            let d = vld1q_u8(dst);
            vst1q_u8(dst, veorq_u8(d, prod));
            src = src.add(16);
            dst = dst.add(16);
            whole -= 16;
        }
        while whole >= 32 {
            let s0 = vld1q_u8(src);
            let s1 = vld1q_u8(src.add(16));
            let p0 = veorq_u8(
                vqtbl1q_u8(tbl_lo, vandq_u8(s0, mask)),
                vqtbl1q_u8(tbl_hi, vshrq_n_u8::<4>(s0)),
            );
            let p1 = veorq_u8(
                vqtbl1q_u8(tbl_lo, vandq_u8(s1, mask)),
                vqtbl1q_u8(tbl_hi, vshrq_n_u8::<4>(s1)),
            );
            let d0 = vld1q_u8(dst);
            let d1 = vld1q_u8(dst.add(16));
            vst1q_u8(dst, veorq_u8(d0, p0));
            vst1q_u8(dst.add(16), veorq_u8(d1, p1));
            src = src.add(32);
            dst = dst.add(32);
            whole -= 32;
        }
    }

    #[target_feature(enable = "neon")]
    pub unsafe fn scale_neon(tab: &[u8; 32], mut v: *mut u8, len: usize) {
        debug_assert!(len >= 16);
        let tbl_lo = vld1q_u8(tab.as_ptr());
        let tbl_hi = vld1q_u8(tab.as_ptr().add(16));
        let mask = vdupq_n_u8(0x0F);

        let rem = len & 15;
        let mut whole = len;
        if rem != 0 {
            let s = vld1q_u8(v.add(len - 16));
            let lo = vandq_u8(s, mask);
            let hi = vshrq_n_u8::<4>(s);
            let prod = veorq_u8(vqtbl1q_u8(tbl_lo, lo), vqtbl1q_u8(tbl_hi, hi));
            let tail_m = vld1q_u8(LAST_MASK16.as_ptr().add(rem));
            vst1q_u8(v.add(len - 16), vbslq_u8(tail_m, prod, s));
            whole -= rem;
        }
        if (whole & 16) != 0 {
            let s = vld1q_u8(v);
            let lo = vandq_u8(s, mask);
            let hi = vshrq_n_u8::<4>(s);
            let prod = veorq_u8(vqtbl1q_u8(tbl_lo, lo), vqtbl1q_u8(tbl_hi, hi));
            vst1q_u8(v, prod);
            v = v.add(16);
            whole -= 16;
        }
        while whole >= 32 {
            let s0 = vld1q_u8(v);
            let s1 = vld1q_u8(v.add(16));
            let p0 = veorq_u8(
                vqtbl1q_u8(tbl_lo, vandq_u8(s0, mask)),
                vqtbl1q_u8(tbl_hi, vshrq_n_u8::<4>(s0)),
            );
            let p1 = veorq_u8(
                vqtbl1q_u8(tbl_lo, vandq_u8(s1, mask)),
                vqtbl1q_u8(tbl_hi, vshrq_n_u8::<4>(s1)),
            );
            vst1q_u8(v, p0);
            vst1q_u8(v.add(16), p1);
            v = v.add(32);
            whole -= 32;
        }
    }
}

#[inline]
pub fn gf_add_mul(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 {
        return;
    }
    let len = dst.len().min(src.len());
    if len == 0 {
        return;
    }
    #[allow(unused_mut)]
    let mut done = 0usize;

    if c == 1 {
        #[cfg(target_arch = "x86_64")]
        {
            if len >= 32 && std::arch::is_x86_feature_detected!("avx2") {
                unsafe { simd_x86::xor_avx2(dst.as_mut_ptr(), src.as_ptr(), len) };
                return;
            }
            if len >= 16 {
                let b16 = len / 16;
                unsafe {
                    simd_x86::xor_sse2(dst.as_mut_ptr(), src.as_ptr(), b16);
                }
                done = b16 * 16;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if len >= 16 {
                unsafe { simd_neon::xor_neon(dst.as_mut_ptr(), src.as_ptr(), len) };
                return;
            }
        }
        for i in done..len {
            dst[i] ^= src[i];
        }
        return;
    }

    let tables = gf_tables();
    let nib = &tables.nibbles[c as usize];

    #[cfg(target_arch = "x86_64")]
    {
        if len >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            unsafe { simd_x86::add_mul_avx2(nib, dst.as_mut_ptr(), src.as_ptr(), len) };
            return;
        }
        if len >= 16 && std::arch::is_x86_feature_detected!("ssse3") {
            let b16 = len / 16;
            unsafe {
                simd_x86::add_mul_ssse3(nib, dst.as_mut_ptr(), src.as_ptr(), b16);
            }
            done = b16 * 16;
        }
    }

    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            unsafe { simd_neon::add_mul_neon(nib, dst.as_mut_ptr(), src.as_ptr(), len) };
            return;
        }
    }

    if done < len {
        let row = &tables.mul[(c as usize) << 8..((c as usize) << 8) + 256];
        for i in done..len {
            dst[i] ^= row[src[i] as usize];
        }
    }
}

#[inline]
pub fn gf_scale(v: &mut [u8], c: u8) {
    if c == 1 || v.is_empty() {
        return;
    }
    if c == 0 {
        v.fill(0);
        return;
    }
    let len = v.len();
    #[allow(unused_mut)]
    let mut done = 0usize;
    let tables = gf_tables();
    let nib = &tables.nibbles[c as usize];

    #[cfg(target_arch = "x86_64")]
    {
        if len >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            unsafe { simd_x86::scale_avx2(nib, v.as_mut_ptr(), len) };
            return;
        }
        if len >= 16 && std::arch::is_x86_feature_detected!("ssse3") {
            let b16 = len / 16;
            unsafe { simd_x86::scale_ssse3(nib, v.as_mut_ptr(), b16) };
            done = b16 * 16;
        }
    }

    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            unsafe { simd_neon::scale_neon(nib, v.as_mut_ptr(), len) };
            return;
        }
    }

    if done < len {
        let row = &tables.mul[(c as usize) << 8..((c as usize) << 8) + 256];
        for d in &mut v[done..len] {
            *d = row[*d as usize];
        }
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
    pub r: usize,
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

// MARK: - rc.3 Block & Missing-Only m x m Rebuild (`internal/fec/block.go` & `fec.go:873`)

#[derive(Debug, Clone)]
pub struct BlockRepair {
    pub seed: u32,
    pub coded: Vec<u8>,
}

/// Fixed set of source symbols laid out contiguously for on-demand repair generation (`fec.Block`).
pub struct FECBlock {
    k: usize,
    e: usize,
    syms: Vec<u8>,
}

impl FECBlock {
    pub fn new(src: &[Vec<u8>]) -> Self {
        let e = src
            .iter()
            .map(|s| s.len() + SYM_LEN_HDR)
            .max()
            .unwrap_or(0);
        let k = src.len();
        let mut syms = vec![0u8; k * e];
        for (i, s) in src.iter().enumerate() {
            let sym = &mut syms[i * e..(i + 1) * e];
            sym[0..2].copy_from_slice(&(s.len() as u16).to_be_bytes());
            sym[SYM_LEN_HDR..SYM_LEN_HDR + s.len()].copy_from_slice(s);
        }
        Self { k, e, syms }
    }

    pub fn from_slices(src: &[&[u8]]) -> Self {
        let e = src
            .iter()
            .map(|s| s.len() + SYM_LEN_HDR)
            .max()
            .unwrap_or(0);
        let k = src.len();
        let mut syms = vec![0u8; k * e];
        for (i, s) in src.iter().enumerate() {
            let sym = &mut syms[i * e..(i + 1) * e];
            sym[0..2].copy_from_slice(&(s.len() as u16).to_be_bytes());
            sym[SYM_LEN_HDR..SYM_LEN_HDR + s.len()].copy_from_slice(s);
        }
        Self { k, e, syms }
    }

    #[inline]
    pub fn k(&self) -> usize {
        self.k
    }

    #[inline]
    pub fn e(&self) -> usize {
        self.e
    }

    /// Produces repair `r` using `repair_seed(0, r)` + `gf_gen_coeffs_mixed` (`Block.Repair`).
    pub fn repair(&self, r: usize) -> (u32, Vec<u8>) {
        let seed = FECEncoder::repair_seed(0, r);
        let coeffs = gf_gen_coeffs_mixed(seed, self.k);
        let mut coded = vec![0u8; self.e];
        for (i, &c) in coeffs.iter().enumerate() {
            gf_add_mul(
                &mut coded,
                &self.syms[i * self.e..(i + 1) * self.e],
                c,
            );
        }
        (seed, coded)
    }
}

struct RepairRowRef<'a> {
    seed: u32,
    mixed: bool,
    coded: &'a [u8],
}

/// Solves ONLY for the `m` missing sources in `have` (`None` slots) via incremental echelon
/// row selection + `m x m` Gauss-Jordan elimination (`internal/fec/fec.go:873`).
pub fn fec_rebuild(
    have: &[Option<&[u8]>],
    repairs: &[BlockRepair],
    e: usize,
) -> Option<HashMap<usize, Vec<u8>>> {
    let rows: Vec<RepairRowRef<'_>> = repairs
        .iter()
        .map(|r| RepairRowRef {
            seed: r.seed,
            mixed: true,
            coded: &r.coded,
        })
        .collect();
    rebuild_rows(have, &rows, e)
}

fn rebuild_rows(
    have: &[Option<&[u8]>],
    reps: &[RepairRowRef<'_>],
    e: usize,
) -> Option<HashMap<usize, Vec<u8>>> {
    if e < SYM_LEN_HDR {
        return None;
    }
    let missing: Vec<usize> = have
        .iter()
        .enumerate()
        .filter_map(|(i, slot)| if slot.is_none() { Some(i) } else { None })
        .collect();
    let m = missing.len();
    if m == 0 || reps.len() < m {
        return None;
    }

    let mut picked: Vec<usize> = Vec::with_capacity(m);
    let mut a: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut basis: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut lead: Vec<usize> = Vec::with_capacity(m);

    for (rp_idx, rp) in reps.iter().enumerate() {
        if rp.coded.len() != e {
            continue;
        }
        let c = gf_coeffs_for(rp.seed, have.len(), rp.mixed);
        let mut row = vec![0u8; m];
        for (t, &i) in missing.iter().enumerate() {
            row[t] = c[i];
        }
        let mut red = row.clone();
        for (j, br) in basis.iter().enumerate() {
            let f = red[lead[j]];
            if f != 0 {
                gf_add_mul(&mut red, br, f);
            }
        }
        let Some(col) = red.iter().position(|&v| v != 0) else {
            continue; // linearly dependent on already-picked repairs
        };
        let inv = gf_inv(red[col]);
        gf_scale(&mut red, inv);
        basis.push(red);
        lead.push(col);
        picked.push(rp_idx);
        a.push(row);
        if picked.len() == m {
            break;
        }
    }
    if picked.len() < m {
        return None;
    }

    let mut b: Vec<Vec<u8>> = Vec::with_capacity(m);
    for &rp_idx in &picked {
        let rp = &reps[rp_idx];
        let c = gf_coeffs_for(rp.seed, have.len(), rp.mixed);
        let mut rhs = rp.coded.to_vec();
        for (i, slot) in have.iter().enumerate() {
            let Some(p) = *slot else { continue };
            let f = c[i];
            if f == 0 {
                continue;
            }
            let hdr = (p.len() as u16).to_be_bytes();
            gf_add_mul(&mut rhs[..SYM_LEN_HDR], &hdr, f);
            let n = p.len().min(e - SYM_LEN_HDR);
            if n > 0 {
                gf_add_mul(&mut rhs[SYM_LEN_HDR..SYM_LEN_HDR + n], &p[..n], f);
            }
        }
        b.push(rhs);
    }

    for col in 0..m {
        let sel = (col..m).find(|&s| a[s][col] != 0)?;
        if sel != col {
            a.swap(col, sel);
            b.swap(col, sel);
        }
        let inv = gf_inv(a[col][col]);
        gf_scale(&mut a[col], inv);
        gf_scale(&mut b[col], inv);

        let pivot_a = a[col].clone();
        let pivot_b = b[col].clone();
        for i in 0..m {
            if i != col {
                let f = a[i][col];
                if f != 0 {
                    gf_add_mul(&mut a[i], &pivot_a, f);
                    gf_add_mul(&mut b[i], &pivot_b, f);
                }
            }
        }
    }

    let mut out = HashMap::with_capacity(m);
    for (t, &orig_idx) in missing.iter().enumerate() {
        let n = u16::from_be_bytes([b[t][0], b[t][1]]) as usize;
        if SYM_LEN_HDR + n > b[t].len() {
            return None;
        }
        out.insert(orig_idx, b[t][SYM_LEN_HDR..SYM_LEN_HDR + n].to_vec());
    }
    Some(out)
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
            for r in 0..n_repairs {
                let (m, c) = Self::encode_repair(self.gen, r, &self.cur, e, self.mixed);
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
        for _ in 0..n {
            let (m, c) = Self::encode_repair(sg.gen, sg.next_r, &sg.src, sg.e, mixed);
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

    /// Zero-copy in-place repair encoding (matching upstream `v300.07` `internal/fec/fec.go:encodeRepairs`):
    /// XORs the 2-byte big-endian length header directly and runs SIMD `gf_add_mul` straight over each
    /// source slice without copying into a per-generation scratch buffer.
    fn encode_repair(
        gen: u32,
        r: usize,
        src: &[Vec<u8>],
        e: usize,
        mixed: bool,
    ) -> (RepairMeta, Vec<u8>) {
        let k = src.len();
        let seed = Self::repair_seed(gen, r);
        let mut c = vec![0u8; e];
        let coeffs = gf_coeffs_for(seed, k, mixed);
        let tables = gf_tables();
        for (i, s) in src.iter().enumerate() {
            let f = coeffs[i];
            if f == 0 {
                continue;
            }
            let slen = s.len();
            let row = (f as usize) << 8;
            c[0] ^= tables.mul[row | ((slen >> 8) & 0xFF)];
            c[1] ^= tables.mul[row | (slen & 0xFF)];
            if slen > 0 {
                gf_add_mul(&mut c[SYM_LEN_HDR..SYM_LEN_HDR + slen], s, f);
            }
        }
        (
            RepairMeta {
                gen,
                k: k as u16,
                e: e as u16,
                seed,
                r,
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
        {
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
        }

        let sol = {
            let gs = self.gens.get(&gen).unwrap();
            let mut have_slices: Vec<Option<&[u8]>> = vec![None; gs.k];
            for (&idx, payload) in &gs.have {
                if idx < gs.k {
                    have_slices[idx] = Some(payload.as_slice());
                }
            }
            let rep_refs: Vec<RepairRowRef<'_>> = gs
                .repairs
                .iter()
                .map(|rp| RepairRowRef {
                    seed: rp.seed,
                    mixed: rp.mixed,
                    coded: rp.coded.as_slice(),
                })
                .collect();
            rebuild_rows(&have_slices, &rep_refs, gs.e)
        };
        let Some(mut sol) = sol else {
            return Vec::new();
        };

        let mut out = Vec::new();
        let freed = {
            let gs = self.gens.get_mut(&gen).unwrap();
            gs.solved = true;
            gs.solved_at = now;
            for idx in 0..gs.k {
                if gs.delivered.contains(&idx) {
                    continue;
                }
                if let Some(payload) = sol.remove(&idx) {
                    gs.delivered.insert(idx);
                    out.push(RecoveredSymbol {
                        gen,
                        idx,
                        payload,
                        reconstructed: true,
                    });
                }
            }
            gs.release()
        };
        self.held_bytes = self.held_bytes.saturating_sub(freed);
        self.rebuilt.push_back(gen);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simd_gf256_matches_scalar_all_256_coefficients_and_lengths() {
        let kernel = gf_kernel_name();
        #[cfg(target_arch = "aarch64")]
        assert_eq!(kernel, "neon");

        let lengths = [
            0usize, 1, 2, 7, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 256, 1363,
        ];
        for &len in &lengths {
            let src: Vec<u8> = (0..len).map(|i| (i & 0xFF) as u8).collect();
            let base: Vec<u8> = (0..len)
                .map(|i| ((i.wrapping_mul(73).wrapping_add(19)) & 0xFF) as u8)
                .collect();

            for c in 0u16..=255 {
                let coeff = c as u8;

                let mut dst_simd = base.clone();
                let mut dst_scalar = base.clone();
                gf_add_mul(&mut dst_simd, &src, coeff);
                gf_add_mul_scalar(&mut dst_scalar, &src, coeff);
                assert_eq!(
                    dst_simd, dst_scalar,
                    "gf_add_mul mismatch for coeff={coeff}, len={len}, kernel={kernel}"
                );

                let mut sc_simd = src.clone();
                let mut sc_scalar = src.clone();
                gf_scale(&mut sc_simd, coeff);
                gf_scale_scalar(&mut sc_scalar, coeff);
                assert_eq!(
                    sc_simd, sc_scalar,
                    "gf_scale mismatch for coeff={coeff}, len={len}, kernel={kernel}"
                );
            }
        }
    }

    #[test]
    fn fec_block_and_missing_only_rebuild_256_packet_stripe() {
        // 256 packets -> 512 half-symbols of ~650B each, 30% missing -> m x m rebuild
        let k_pkts = 256usize;
        let mut halves: Vec<Vec<u8>> = Vec::with_capacity(2 * k_pkts);
        for i in 0..(2 * k_pkts) {
            let sz = 600 + (i % 41);
            let sym: Vec<u8> = (0..sz)
                .map(|j| ((i.wrapping_mul(37).wrapping_add(j * 13 + 5)) & 0xFF) as u8)
                .collect();
            halves.push(sym);
        }

        let block = FECBlock::new(&halves);
        assert_eq!(block.k(), 512);
        assert_eq!(block.e(), 640 + SYM_LEN_HDR);

        // Drop every 3rd packet (both halves missing -> ~172 missing symbols out of 512)
        let mut have: Vec<Option<&[u8]>> = vec![None; 2 * k_pkts];
        let mut missing_indices = Vec::new();
        for p in 0..k_pkts {
            if p % 3 == 1 {
                missing_indices.push(2 * p);
                missing_indices.push(2 * p + 1);
            } else {
                have[2 * p] = Some(halves[2 * p].as_slice());
                have[2 * p + 1] = Some(halves[2 * p + 1].as_slice());
            }
        }
        let m = missing_indices.len();

        // Fewer than m repairs -> None
        let mut repairs = Vec::with_capacity(m + 4);
        for r in 0..(m - 1) {
            let (seed, coded) = block.repair(r);
            repairs.push(BlockRepair { seed, coded });
        }
        assert!(fec_rebuild(&have, &repairs, block.e()).is_none());

        // Add a duplicate dependent repair -> still short of m independent repairs -> None
        repairs.push(repairs[0].clone());
        assert!(fec_rebuild(&have, &repairs, block.e()).is_none());

        // Add the m-th independent repair -> solves all m missing symbols byte-for-byte!
        let (seed_m, coded_m) = block.repair(m - 1);
        repairs.push(BlockRepair {
            seed: seed_m,
            coded: coded_m,
        });
        let solved = fec_rebuild(&have, &repairs, block.e()).expect("must solve m x m");
        assert_eq!(solved.len(), m);
        for idx in missing_indices {
            assert_eq!(
                solved.get(&idx).map(|v| v.as_slice()),
                Some(halves[idx].as_slice()),
                "rebuilt symbol {idx} mismatch"
            );
        }
    }

    #[test]
    fn gf_simd_bit_exact_all_lengths_0_to_2048() {
        let coeffs: [u8; 8] = [0, 1, 2, 3, 17, 113, 199, 255];
        for len in 0..=2048usize {
            let src: Vec<u8> = (0..len)
                .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xFF) as u8)
                .collect();
            let base: Vec<u8> = (0..len)
                .map(|i| ((i.wrapping_mul(73).wrapping_add(19)) & 0xFF) as u8)
                .collect();
            for &c in &coeffs {
                let mut d_simd = base.clone();
                let mut d_ref = base.clone();
                gf_add_mul(&mut d_simd, &src, c);
                gf_add_mul_scalar(&mut d_ref, &src, c);
                assert_eq!(d_simd, d_ref, "gf_add_mul len={len} coeff={c}");

                let mut s_simd = src.clone();
                let mut s_ref = src.clone();
                gf_scale(&mut s_simd, c);
                gf_scale_scalar(&mut s_ref, c);
                assert_eq!(s_simd, s_ref, "gf_scale len={len} coeff={c}");
            }
        }
    }
}
