import Foundation

/// GF(256) arithmetic with primitive polynomial 0x11D (x^8 + x^4 + x^3 + x^2 + 1),
/// matching `tsubasa/internal/fec/gf.go` bit-for-bit, accelerated via a flat 64 KiB
/// branchless multiplication table.
enum GF256 {
    static let expTable: [UInt8] = {
        var exp = [UInt8](repeating: 0, count: 512)
        var x = 1
        for i in 0..<255 {
            exp[i] = UInt8(x)
            x <<= 1
            if (x & 0x100) != 0 {
                x ^= 0x11D
            }
        }
        for i in 255..<512 {
            exp[i] = exp[i - 255]
        }
        return exp
    }()

    static let logTable: [UInt8] = {
        var log = [UInt8](repeating: 0, count: 256)
        var x = 1
        for i in 0..<255 {
            log[x] = UInt8(i)
            x <<= 1
            if (x & 0x100) != 0 {
                x ^= 0x11D
            }
        }
        return log
    }()

    /// Flat 256 x 256 multiplication table: mulTable[(Int(c) << 8) | Int(x)] = c * x in GF(256).
    static let mulTable: [UInt8] = {
        var tbl = [UInt8](repeating: 0, count: 65536)
        for a in 1..<256 {
            let la = Int(logTable[a])
            let row = a << 8
            for b in 1..<256 {
                tbl[row | b] = expTable[la + Int(logTable[b])]
            }
        }
        return tbl
    }()

    @inline(__always)
    static func mul(_ a: UInt8, _ b: UInt8) -> UInt8 {
        mulTable[(Int(a) << 8) | Int(b)]
    }

    @inline(__always)
    static func inv(_ a: UInt8) -> UInt8 {
        precondition(a != 0)
        return expTable[255 - Int(logTable[Int(a)])]
    }

    /// `dst[i] ^= src[i] * c` over GF(256).
    @inline(__always)
    static func addMul(dst: inout [UInt8], src: [UInt8], c: UInt8) {
        if c == 0 { return }
        let n = dst.count
        if c == 1 {
            dst.withUnsafeMutableBufferPointer { dp in
                src.withUnsafeBufferPointer { sp in
                    guard let d = dp.baseAddress, let s = sp.baseAddress else { return }
                    for i in 0..<n {
                        d[i] ^= s[i]
                    }
                }
            }
            return
        }
        let rowOffset = Int(c) << 8
        mulTable.withUnsafeBufferPointer { tp in
            dst.withUnsafeMutableBufferPointer { dp in
                src.withUnsafeBufferPointer { sp in
                    guard let t = tp.baseAddress?.advanced(by: rowOffset),
                          let d = dp.baseAddress,
                          let s = sp.baseAddress else { return }
                    for i in 0..<n {
                        d[i] ^= t[Int(s[i])]
                    }
                }
            }
        }
    }

    /// `v[i] *= c` over GF(256), in place.
    @inline(__always)
    static func scale(_ v: inout [UInt8], c: UInt8) {
        if c == 1 { return }
        let n = v.count
        if c == 0 {
            v.withUnsafeMutableBufferPointer { vp in
                vp.initialize(repeating: 0)
            }
            return
        }
        let rowOffset = Int(c) << 8
        mulTable.withUnsafeBufferPointer { tp in
            v.withUnsafeMutableBufferPointer { vp in
                guard let t = tp.baseAddress?.advanced(by: rowOffset),
                      let d = vp.baseAddress else { return }
                for i in 0..<n {
                    d[i] = t[Int(d[i])]
                }
            }
        }
    }

    /// Flat-buffer in-place row operation: `buf[dstOff ..< dstOff+len] ^= buf[srcOff ..< srcOff+len] * c`.
    /// Requires `dstOff` and `srcOff` to be non-overlapping rows inside `buf`.
    @inline(__always)
    static func addMulFlat(buf: UnsafeMutablePointer<UInt8>, dstOff: Int, srcOff: Int, len: Int, c: UInt8) {
        if c == 0 { return }
        let d = buf.advanced(by: dstOff)
        let s = buf.advanced(by: srcOff)
        if c == 1 {
            for i in 0..<len {
                d[i] ^= s[i]
            }
            return
        }
        let rowOffset = Int(c) << 8
        mulTable.withUnsafeBufferPointer { tp in
            guard let t = tp.baseAddress?.advanced(by: rowOffset) else { return }
            for i in 0..<len {
                d[i] ^= t[Int(s[i])]
            }
        }
    }

    /// Flat-buffer in-place row scaling: `buf[off ..< off+len] *= c`.
    @inline(__always)
    static func scaleFlat(buf: UnsafeMutablePointer<UInt8>, off: Int, len: Int, c: UInt8) {
        if c == 1 { return }
        let d = buf.advanced(by: off)
        if c == 0 {
            d.initialize(repeating: 0, count: len)
            return
        }
        let rowOffset = Int(c) << 8
        mulTable.withUnsafeBufferPointer { tp in
            guard let t = tp.baseAddress?.advanced(by: rowOffset) else { return }
            for i in 0..<len {
                d[i] = t[Int(d[i])]
            }
        }
    }

    /// Deterministically derives `n` non-zero GF(256) coefficients from `seed`,
    /// matching Go's `genCoeffs(seed, n)` bit-for-bit.
    static func genCoeffs(seed: UInt32, count n: Int) -> [UInt8] {
        var s: UInt64 = (UInt64(seed) << 1) | 1
        var out = [UInt8](repeating: 0, count: n)
        for i in 0..<n {
            s ^= s << 13
            s ^= s >> 7
            s ^= s << 17
            let c = UInt8(truncatingIfNeeded: s)
            out[i] = c == 0 ? 1 : c
        }
        return out
    }

    /// Deterministically derives `n` non-zero GF(256) coefficients via SplitMix64,
    /// eliminating xorshift's GF(2) linear dependence limit, matching Go's `genCoeffsMixed`.
    static func genCoeffsMixed(seed: UInt32, count n: Int) -> [UInt8] {
        var x: UInt64 = UInt64(seed) &* 0x9e37_79b9_7f4a_7c15
        var out = [UInt8](repeating: 0, count: n)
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
        return out
    }

    @inline(__always)
    static func coeffsFor(seed: UInt32, count n: Int, mixed: Bool) -> [UInt8] {
        mixed ? genCoeffsMixed(seed: seed, count: n) : genCoeffs(seed: seed, count: n)
    }
}
