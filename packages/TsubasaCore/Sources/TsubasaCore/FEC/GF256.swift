// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CTsubasaGF
import Foundation

/// GF(256) arithmetic with primitive polynomial 0x11D (x^8 + x^4 + x^3 + x^2 + 1),
/// matching `tsubasa/internal/fec/{gf.go,kernel_arm64.s}` bit-for-bit, accelerated on
/// Apple Silicon / ARM64 via C NEON `vqtbl1q_u8` 16-byte low/high nibble table lookups
/// with a 256x256 flat table fallback on non-arm64 targets.
public enum GF256 {
    public static var kernelName: String {
        String(cString: tsubasa_gf256_kernel_name())
    }

    @inline(__always)
    public static func mul(_ a: UInt8, _ b: UInt8) -> UInt8 {
        tsubasa_gf256_mul_byte(a, b)
    }

    @inline(__always)
    public static func inv(_ a: UInt8) -> UInt8 {
        precondition(a != 0)
        return tsubasa_gf256_inv_byte(a)
    }

    /// `dst[i] ^= src[i] * c` over GF(256) via ARM64 NEON (`vqtbl1q_u8`).
    @inline(__always)
    public static func addMul(dst: inout [UInt8], src: [UInt8], c: UInt8) {
        if c == 0 || dst.isEmpty { return }
        let n = min(dst.count, src.count)
        dst.withUnsafeMutableBufferPointer { dp in
            src.withUnsafeBufferPointer { sp in
                guard let d = dp.baseAddress, let s = sp.baseAddress else { return }
                tsubasa_gf256_mul_add(d, s, n, c)
            }
        }
    }

    /// `v[i] *= c` over GF(256), in place, via ARM64 NEON (`vqtbl1q_u8`).
    @inline(__always)
    public static func scale(_ v: inout [UInt8], c: UInt8) {
        if c == 1 || v.isEmpty { return }
        let n = v.count
        v.withUnsafeMutableBufferPointer { vp in
            guard let d = vp.baseAddress else { return }
            tsubasa_gf256_mul_slice(d, d, n, c)
        }
    }

    /// Pure scalar 256x256 table reference `dst[i] ^= src[i] * c` (for exhaustive 256x256 verification).
    public static func addMulTableReference(dst: inout [UInt8], src: [UInt8], c: UInt8) {
        if c == 0 || dst.isEmpty { return }
        let n = min(dst.count, src.count)
        dst.withUnsafeMutableBufferPointer { dp in
            src.withUnsafeBufferPointer { sp in
                guard let d = dp.baseAddress, let s = sp.baseAddress else { return }
                tsubasa_gf256_mul_add_table(d, s, n, c)
            }
        }
    }

    /// Pure scalar 256x256 table reference `dst[i] = src[i] * c` (for exhaustive 256x256 verification).
    public static func mulSliceTableReference(dst: inout [UInt8], src: [UInt8], c: UInt8) {
        let n = min(dst.count, src.count)
        if n == 0 { return }
        dst.withUnsafeMutableBufferPointer { dp in
            src.withUnsafeBufferPointer { sp in
                guard let d = dp.baseAddress, let s = sp.baseAddress else { return }
                tsubasa_gf256_mul_slice_table(d, s, n, c)
            }
        }
    }

    /// Vectorized `dst[i] = src[i] * c` via active kernel (NEON on arm64).
    public static func mulSlice(dst: inout [UInt8], src: [UInt8], c: UInt8) {
        let n = min(dst.count, src.count)
        if n == 0 { return }
        dst.withUnsafeMutableBufferPointer { dp in
            src.withUnsafeBufferPointer { sp in
                guard let d = dp.baseAddress, let s = sp.baseAddress else { return }
                tsubasa_gf256_mul_slice(d, s, n, c)
            }
        }
    }

    /// Raw pointer `dst[0..<len] ^= src[0..<len] * c`.
    @inline(__always)
    static func addMulPtr(dst: UnsafeMutablePointer<UInt8>, src: UnsafePointer<UInt8>, len: Int, c: UInt8) {
        if c == 0 || len <= 0 { return }
        tsubasa_gf256_mul_add(dst, src, len, c)
    }

    /// Raw pointer in-place `buf[0..<len] *= c`.
    @inline(__always)
    static func scalePtr(buf: UnsafeMutablePointer<UInt8>, len: Int, c: UInt8) {
        if c == 1 || len <= 0 { return }
        tsubasa_gf256_mul_slice(buf, buf, len, c)
    }

    /// Flat-buffer in-place row operation: `buf[dstOff ..< dstOff+len] ^= buf[srcOff ..< srcOff+len] * c`.
    @inline(__always)
    static func addMulFlat(buf: UnsafeMutablePointer<UInt8>, dstOff: Int, srcOff: Int, len: Int, c: UInt8) {
        if c == 0 || len <= 0 { return }
        tsubasa_gf256_mul_add(buf.advanced(by: dstOff), buf.advanced(by: srcOff), len, c)
    }

    /// Flat-buffer in-place row scaling: `buf[off ..< off+len] *= c`.
    @inline(__always)
    static func scaleFlat(buf: UnsafeMutablePointer<UInt8>, off: Int, len: Int, c: UInt8) {
        if c == 1 || len <= 0 { return }
        let p = buf.advanced(by: off)
        tsubasa_gf256_mul_slice(p, p, len, c)
    }

    /// Deterministically derives `n` non-zero GF(256) coefficients from `seed` into `out`,
    /// matching Go's `genCoeffs(seed, n)` bit-for-bit without allocating.
    @inline(__always)
    static func fillCoeffsStandard(into out: UnsafeMutablePointer<UInt8>, seed: UInt32, count n: Int) {
        var s: UInt64 = (UInt64(seed) << 1) | 1
        for i in 0..<n {
            s ^= s << 13
            s ^= s >> 7
            s ^= s << 17
            let c = UInt8(truncatingIfNeeded: s)
            out[i] = c == 0 ? 1 : c
        }
    }

    /// Deterministically derives `n` non-zero GF(256) coefficients via SplitMix64 into `out`,
    /// matching Go's `genCoeffsMixed(seed, n)` bit-for-bit without allocating.
    @inline(__always)
    static func fillCoeffsMixed(into out: UnsafeMutablePointer<UInt8>, seed: UInt32, count n: Int) {
        var x: UInt64 = UInt64(seed) &* 0x9e37_79b9_7f4a_7c15
        var i = 0
        while i < n {
            x &+= 0x9e37_79b9_7f4a_7c15
            var z = x
            z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
            z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
            z ^= z >> 31
            var j = 0
            while j < 8 && i + j < n {
                let c = UInt8(truncatingIfNeeded: z >> UInt64(8 * j))
                out[i + j] = c == 0 ? 1 : c
                j += 1
            }
            i += 8
        }
    }

    @inline(__always)
    static func fillCoeffs(into out: inout [UInt8], seed: UInt32, count n: Int, mixed: Bool) {
        if out.count < n {
            out = [UInt8](repeating: 0, count: n)
        }
        out.withUnsafeMutableBufferPointer { buf in
            guard let ptr = buf.baseAddress else { return }
            if mixed {
                fillCoeffsMixed(into: ptr, seed: seed, count: n)
            } else {
                fillCoeffsStandard(into: ptr, seed: seed, count: n)
            }
        }
    }

    public static func genCoeffs(seed: UInt32, count n: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: n)
        fillCoeffs(into: &out, seed: seed, count: n, mixed: false)
        return out
    }

    public static func genCoeffsMixed(seed: UInt32, count n: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: n)
        fillCoeffs(into: &out, seed: seed, count: n, mixed: true)
        return out
    }

    @inline(__always)
    public static func coeffsFor(seed: UInt32, count n: Int, mixed: Bool) -> [UInt8] {
        mixed ? genCoeffsMixed(seed: seed, count: n) : genCoeffs(seed: seed, count: n)
    }
}
