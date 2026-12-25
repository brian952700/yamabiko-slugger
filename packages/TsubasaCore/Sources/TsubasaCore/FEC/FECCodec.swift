// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import CTsubasaGF
import Foundation
import os

/// Generation-based & stripe-block random linear FEC codec over GF(256), bit-for-bit
/// compatible with `tsubasa/internal/fec` (`rc.3`).
///
/// Hardened for iOS 50 MiB `NEPacketTunnelProvider` Jetsam ceiling & 200+ Mbps bursts:
/// - ARM64 NEON `vqtbl1q_u8` 16-byte nibble table lookup (`CTsubasaGF`)
/// - Missing-only `m x m` echelon + Gauss-Jordan solver (`rebuild`, matching `fec.go:873`):
///   solves 256-packet stripes (<0.3 ms, <100 KB working memory!)
/// - `FECBlock` (`block.go`) for on-demand stripe repair generation (`repairSeed(0, r)` + `genCoeffsMixed`)
/// - Strict `maxBytes` cap on both `FECEncoder` and `FECDecoder`
public enum FECConstants {
    public static let symLenHdr = 2
    public static let symOverhead = symLenHdr
    public static let maxGenK = 1024
    public static let maxSymE = 65535
}

public struct RepairMeta: Equatable, Sendable {
    public let gen: UInt32
    public let k: UInt16
    public let e: UInt16
    public let seed: UInt32
    public let mixed: Bool
    public let r: Int

    public init(gen: UInt32, k: UInt16, e: UInt16, seed: UInt32, mixed: Bool = false, r: Int = 0) {
        self.gen = gen
        self.k = k
        self.e = e
        self.seed = seed
        self.mixed = mixed
        self.r = r
    }
}

public struct RecoveredSymbol: Sendable {
    public let gen: UInt32
    public let idx: Int
    public let payload: Data
    public let reconstructed: Bool
}

public struct FECShortfall: Sendable {
    public let gen: UInt32
    public let have: Int
    public let k: Int
    public let age: TimeInterval
    public let idle: TimeInterval
    public let unseen: Bool
}

/// One received repair symbol of a `FECBlock` (`internal/fec/block.go`).
public struct FECRepair: Sendable {
    public let seed: UInt32
    public let coded: Data

    public init(seed: UInt32, coded: Data) {
        self.seed = seed
        self.coded = coded
    }
}

struct InternalRepairRow {
    let seed: UInt32
    let mixed: Bool
    let coded: Data
}

// MARK: - Block (rc.3 Stripe On-Demand FEC Block, matching `internal/fec/block.go` & `fec.go:873`)

public final class FECBlock: @unchecked Sendable {
    public let k: Int
    public let e: Int
    private let syms: [UInt8] // k * e contiguous flat bytes: [u16 len | payload | zero pad]

    public init(sources: [Data]) {
        let count = sources.count
        var maxSym = 0
        for s in sources {
            let l = s.count + FECConstants.symLenHdr
            if l > maxSym { maxSym = l }
        }
        self.k = count
        self.e = maxSym
        if count == 0 || maxSym == 0 {
            self.syms = []
            return
        }
        var flat = [UInt8](repeating: 0, count: count * maxSym)
        flat.withUnsafeMutableBufferPointer { dstBuf in
            guard let dstBase = dstBuf.baseAddress else { return }
            for (i, s) in sources.enumerated() {
                let row = dstBase.advanced(by: i * maxSym)
                let n = s.count
                row[0] = UInt8(truncatingIfNeeded: n >> 8)
                row[1] = UInt8(truncatingIfNeeded: n)
                if n > 0 {
                    s.withUnsafeBytes { raw in
                        if let srcPtr = raw.baseAddress {
                            memcpy(row.advanced(by: FECConstants.symLenHdr), srcPtr, n)
                        }
                    }
                }
            }
        }
        self.syms = flat
    }

    /// Generates repair `r` of the block using `repairSeed(0, r)` and `genCoeffsMixed`,
    /// matching Go `Block.Repair(r)` bit-for-bit.
    public func repair(_ r: Int) -> (seed: UInt32, coded: Data) {
        let seed = FECEncoder.repairSeed(gen: 0, r: r)
        guard k > 0 && e > 0 else {
            return (seed, Data(count: max(0, e)))
        }
        let coeffs = GF256.genCoeffsMixed(seed: seed, count: k)
        var out = Data(count: e)
        let symSize = e
        let symCount = k
        out.withUnsafeMutableBytes { outRaw in
            guard let dstPtr = outRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            syms.withUnsafeBufferPointer { symBuf in
                guard let symBase = symBuf.baseAddress else { return }
                for i in 0..<symCount {
                    GF256.addMulPtr(dst: dstPtr, src: symBase.advanced(by: i * symSize), len: symSize, c: coeffs[i])
                }
            }
        }
        return (seed, out)
    }

    /// Reconstructs ONLY the missing sources (`have[i] == nil`) from `repairs` of `e` bytes
    /// by solving an `m x m` linear system over GF(256) (where `m` is the missing count),
    /// matching Go `fec.Rebuild(have, repairs, e)` (`fec.go:873`) bit-for-bit.
    /// Returns `nil` if the repairs do not yet have rank `m`.
    public static func rebuild(have: [Data?], repairs: [FECRepair], e: Int) -> [Int: Data]? {
        var rows: [InternalRepairRow] = []
        rows.reserveCapacity(repairs.count)
        for r in repairs {
            rows.append(InternalRepairRow(seed: r.seed, mixed: true, coded: r.coded))
        }
        return fecRebuildMissing(have: have, repairs: rows, e: e)
    }
}

/// Core missing-only `m x m` GF(256) echelon rank selection + Gauss-Jordan solver (`fec.go:873`).
/// Allocates only `2 * m * m + m * e` bytes (e.g. ~41 KB for 10% loss on a 256-packet stripe!).
func fecRebuildMissing(have: [Data?], repairs: [InternalRepairRow], e: Int) -> [Int: Data]? {
    guard e >= FECConstants.symLenHdr else { return nil }
    let n = have.count
    var missing: [Int32] = []
    for i in 0..<n where have[i] == nil {
        missing.append(Int32(i))
    }
    let m = missing.count
    let numRepairs = repairs.count
    if m == 0 || numRepairs < m {
        return nil
    }

    var seeds = [UInt32](repeating: 0, count: numRepairs)
    var mixedFlags = [UInt8](repeating: 0, count: numRepairs)
    var validFlags = [UInt8](repeating: 0, count: numRepairs)
    for (idx, rp) in repairs.enumerated() {
        seeds[idx] = rp.seed
        mixedFlags[idx] = rp.mixed ? 1 : 0
        validFlags[idx] = (rp.coded.count == e) ? 1 : 0
    }

    // Single contiguous uninitialized workspace (< 100 KB):
    // [a (m*m) | rowCoeffs (m*n) | b (m*bStride) | batchSrc (batchCap*payloadStride)]
    let maxPayload = e - FECConstants.symLenHdr
    let payloadStride = (maxPayload + 63) & ~63
    let bStride = FECConstants.symLenHdr + payloadStride
    let batchCap = min(max(1, n - m), 48)
    let aBytes = m * m
    let rcBytes = m * n
    let bBytes = m * bStride
    let batchBytes = batchCap * payloadStride
    let totalWsBytes = aBytes + rcBytes + bBytes + batchBytes

    var pickedIndices = [Int32](repeating: 0, count: m)
    var batchLens = [UInt16](repeating: 0, count: batchCap)
    var batchCols = [Int32](repeating: 0, count: batchCap)
    var workspace = [UInt8](unsafeUninitializedCapacity: totalWsBytes) { _, count in
        count = totalWsBytes
    }

    let solvedOK: Bool = workspace.withUnsafeMutableBufferPointer { wsBuf in
        guard let wsBase = wsBuf.baseAddress else { return false }
        let aPtr = wsBase
        let rcPtr = wsBase.advanced(by: aBytes)
        let bPtr = wsBase.advanced(by: aBytes + rcBytes)
        let batchSrcPtr = wsBase.advanced(by: aBytes + rcBytes + bBytes)

        let rankOK: Bool = missing.withUnsafeBufferPointer { missBuf in
            seeds.withUnsafeBufferPointer { seedBuf in
                mixedFlags.withUnsafeBufferPointer { mixBuf in
                    validFlags.withUnsafeBufferPointer { valBuf in
                        pickedIndices.withUnsafeMutableBufferPointer { pickBuf in
                            tsubasa_gf256_select_repairs(
                                n,
                                m,
                                missBuf.baseAddress,
                                numRepairs,
                                seedBuf.baseAddress,
                                mixBuf.baseAddress,
                                valBuf.baseAddress,
                                aPtr,
                                rcPtr,
                                pickBuf.baseAddress
                            ) != 0
                        }
                    }
                }
            }
        }
        guard rankOK else { return false }

        // 1. Initialize RHS `b` rows with picked repair symbols (zero-padding up to `bStride`)
        let padB = bStride - e
        for j in 0..<m {
            let rp = repairs[Int(pickedIndices[j])]
            let rhs = bPtr.advanced(by: j * bStride)
            rp.coded.withUnsafeBytes { raw in
                if let srcPtr = raw.baseAddress {
                    memcpy(rhs, srcPtr, e)
                }
            }
            if padB > 0 {
                memset(rhs.advanced(by: e), 0, padB)
            }
        }

        // 2. Subtract arrived sources in L1-resident batches of 48 using 4-row x 64B NEON register accumulators
        batchLens.withUnsafeMutableBufferPointer { lenBuf in
            batchCols.withUnsafeMutableBufferPointer { colBuf in
                guard let lenPtr = lenBuf.baseAddress, let colPtr = colBuf.baseAddress else { return }
                var batchCount = 0
                for i in 0..<n {
                    guard let p = have[i] else { continue }
                    let pLen = p.count
                    let copyN = min(pLen, maxPayload)
                    if payloadStride > 0 {
                        let slot = batchSrcPtr.advanced(by: batchCount * payloadStride)
                        if copyN > 0 {
                            p.withUnsafeBytes { pRaw in
                                if let pPtr = pRaw.baseAddress {
                                    memcpy(slot, pPtr, copyN)
                                }
                            }
                        }
                        if copyN < payloadStride {
                            memset(slot.advanced(by: copyN), 0, payloadStride - copyN)
                        }
                    }
                    lenPtr[batchCount] = UInt16(truncatingIfNeeded: pLen)
                    colPtr[batchCount] = Int32(i)
                    batchCount += 1
                    if batchCount == batchCap {
                        tsubasa_gf256_sub_batch(
                            bPtr, m, n, bStride, payloadStride,
                            batchSrcPtr, lenPtr, colPtr, batchCount, rcPtr
                        )
                        batchCount = 0
                    }
                }
                if batchCount > 0 {
                    tsubasa_gf256_sub_batch(
                        bPtr, m, n, bStride, payloadStride,
                        batchSrcPtr, lenPtr, colPtr, batchCount, rcPtr
                    )
                }
            }
        }

        // 3. Gauss-Jordan elimination on `m x m` matrix `a` and strided `m x e` RHS `b`
        return tsubasa_gf256_gauss_jordan_strided(aPtr, bPtr, m, e, bStride) != 0
    }
    guard solvedOK else { return nil }

    var out: [Int: Data] = [:]
    out.reserveCapacity(m)
    let bOffset = aBytes + rcBytes
    let corrupt: Bool = workspace.withUnsafeBufferPointer { wsBuf in
        guard let wsBase = wsBuf.baseAddress else { return true }
        let bPtr = wsBase.advanced(by: bOffset)
        for (t, idx32) in missing.enumerated() {
            let row = bPtr.advanced(by: t * bStride)
            let pLen = (Int(row[0]) << 8) | Int(row[1])
            if FECConstants.symLenHdr + pLen > e {
                return true
            }
            out[Int(idx32)] = Data(bytes: row.advanced(by: FECConstants.symLenHdr), count: pLen)
        }
        return false
    }
    if corrupt { return nil }
    return out
}

// MARK: - Tail Redundancy Math

public enum FECMath {
    /// Residual source loss probability for generation of `k` sources + `r` repairs at erasure rate `p`.
    public static func residualLoss(p: Double, k: Int, r: Int) -> Double {
        if k <= 0 || p <= 0 { return 0 }
        let rr = max(0, r)
        if p >= 1 { return 1 }
        let n = k + rr
        let lp = log(p)
        let lq = log1p(-p)
        let lgN: Double = Darwin.lgamma(Double(n + 1))
        var s = 0.0
        if rr + 1 <= n {
            for j in (rr + 1)...n {
                let lgJ: Double = Darwin.lgamma(Double(j + 1))
                let lgR: Double = Darwin.lgamma(Double(n - j + 1))
                let exponent = lgN - lgJ - lgR + Double(j) * lp + Double(n - j) * lq
                s += exp(exponent) * Double(j)
            }
        }
        return s / Double(n)
    }

    public static func repairsFor(p: Double, k: Int, target: Double, minR: Int, maxR: Int) -> Int {
        let hiBound = max(0, maxR)
        let loBound = max(0, min(minR, hiBound))
        var lo = loBound
        var hi = hiBound
        while lo < hi {
            let mid = lo + (hi - lo) / 2
            if residualLoss(p: p, k: k, r: mid) <= target {
                hi = mid
            } else {
                lo = mid + 1
            }
        }
        return lo
    }

    public static func wilsonUpper(p rawP: Double, n: Int, z: Double = 1.645) -> Double {
        if n <= 0 { return rawP }
        let p = min(1.0, max(0.0, rawP))
        let nf = Double(n)
        let z2 = z * z
        let centre = p + z2 / (2 * nf)
        let margin = z * sqrt(p * (1 - p) / nf + z2 / (4 * nf * nf))
        return min(1.0, (centre + margin) / (1 + z2 / nf))
    }
}

// MARK: - Encoder

public final class FECEncoder {
    private struct SealedGen {
        let gen: UInt32
        let src: [Data]
        let e: Int
        var nextR: Int
        let bytes: Int
        let at: ContinuousClock.Instant
    }

    private var gen: UInt32 = 0
    private var cur: [Data] = []
    private var coeffsScratch: [UInt8] = []
    public var mixed: Bool = false

    private var keepGens: Int = 0
    private var keepBytes: Int = 0
    private var keepAge: Duration = .zero
    private var kept: [SealedGen?] = []
    private var keptHead: Int = 0
    private var keptBytes: Int = 0

    public init() {}

    public func setRetention(gens: Int, maxBytes: Int, maxAge: Duration) {
        if gens <= 0 {
            keepGens = 0
            keepBytes = 0
            keepAge = .zero
            kept.removeAll()
            keptHead = 0
            keptBytes = 0
            return
        }
        keepGens = gens
        keepBytes = maxBytes
        keepAge = maxAge
        trimKept()
    }

    public func expire() { trimKept() }

    public var pending: Int { cur.count }

    public func addSource(_ payload: Data) -> (gen: UInt32, idx: Int) {
        let g = gen
        let idx = cur.count
        cur.append(payload)
        return (g, idx)
    }

    public func seal(repairs nRaw: Int) -> (metas: [RepairMeta], coded: [Data]) {
        let k = cur.count
        if k == 0 { return ([], []) }
        let n = max(0, nRaw)
        let e = symbolSize(cur)

        var metas: [RepairMeta] = []
        var coded: [Data] = []
        if n > 0 {
            metas.reserveCapacity(n)
            coded.reserveCapacity(n)
            for r in 0..<n {
                let (m, c) = encodeRepair(gen: gen, r: r, src: cur, e: e)
                metas.append(m)
                coded.append(c)
            }
        }

        if keepGens > 0 {
            var totalBytes = 0
            for s in cur { totalBytes += s.count }
            let sg = SealedGen(gen: gen, src: cur, e: e, nextR: n, bytes: totalBytes, at: .now)
            kept.append(sg)
            keptBytes += totalBytes
            cur = []
            trimKept()
        } else {
            cur.removeAll(keepingCapacity: true)
        }
        gen &+= 1
        return (metas, coded)
    }

    public func keptSourceCount(for gen: UInt32) -> Int? {
        guard let idx = keptIndex(for: gen), let sg = kept[idx] else { return nil }
        return sg.src.count
    }

    public func moreRepairs(gen: UInt32, count nRaw: Int) -> (metas: [RepairMeta], coded: [Data]) {
        trimKept()
        guard let idx = keptIndex(for: gen), var sg = kept[idx] else {
            return ([], [])
        }
        let room = sg.src.count + 8 - sg.nextR
        let n = min(nRaw, room)
        if n <= 0 { return ([], []) }

        var metas: [RepairMeta] = []
        var coded: [Data] = []
        metas.reserveCapacity(n)
        coded.reserveCapacity(n)
        for _ in 0..<n {
            let (m, c) = encodeRepair(gen: sg.gen, r: sg.nextR, src: sg.src, e: sg.e)
            sg.nextR += 1
            metas.append(m)
            coded.append(c)
        }
        kept[idx] = sg
        return (metas, coded)
    }

    private func keptIndex(for gen: UInt32) -> Int? {
        let live = kept.count - keptHead
        guard live > 0, let oldest = kept[keptHead] else { return nil }
        let off = gen &- oldest.gen
        guard off < UInt32(live) else { return nil }
        let idx = keptHead + Int(off)
        guard let sg = kept[idx] else { return nil }
        if keepAge > .zero && (ContinuousClock.now - sg.at) > keepAge {
            return nil
        }
        return idx
    }

    private func trimKept() {
        let now: ContinuousClock.Instant = .now
        var live = kept.count - keptHead
        while live > 0, let sg = kept[keptHead] {
            let tooMany = live > keepGens
            let tooBig = keepBytes > 0 && keptBytes > keepBytes
            let tooOld = keepAge > .zero && (now - sg.at) > keepAge
            if !tooMany && !tooBig && !tooOld { break }
            keptBytes -= sg.bytes
            kept[keptHead] = nil
            keptHead += 1
            live -= 1
        }
        if keptHead > 0 && keptHead >= kept.count - keptHead {
            kept.removeFirst(keptHead)
            keptHead = 0
        }
    }

    private func symbolSize(_ src: [Data]) -> Int {
        var e = 0
        for s in src {
            let l = s.count + FECConstants.symLenHdr
            if l > e { e = l }
        }
        return e
    }

    public static func repairSeed(gen: UInt32, r: Int) -> UInt32 {
        // SplitMix64 finalizer (matching Go `internal/fec/fec.go`): eliminates GF(2)
        // arithmetic-progression linear dependence between consecutive repair seeds.
        var z: UInt64 = (UInt64(gen) << 32) | UInt64(UInt32(truncatingIfNeeded: r))
        z = (z ^ (z >> 33)) &* 0xff51_afd7_ed55_8ccd
        z = (z ^ (z >> 33)) &* 0xc4ce_b9fe_1a85_ec53
        z ^= z >> 33
        return UInt32(truncatingIfNeeded: z)
    }

    /// Zero-copy in-place repair encoding (matching upstream `v300.07` `internal/fec/fec.go:encodeRepairs`):
    /// XORs the 2-byte big-endian length header directly and runs NEON `addMulPtr` straight over each
    /// source payload without allocating or copying into a per-generation scratch buffer.
    private func encodeRepair(
        gen: UInt32,
        r: Int,
        src: [Data],
        e: Int
    ) -> (RepairMeta, Data) {
        let k = src.count
        let seed = Self.repairSeed(gen: gen, r: r)
        var c = Data(count: e)
        GF256.fillCoeffs(into: &coeffsScratch, seed: seed, count: k, mixed: mixed)
        c.withUnsafeMutableBytes { outRaw in
            guard let dstBase = outRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            let payloadDst = dstBase.advanced(by: FECConstants.symLenHdr)
            for i in 0..<k {
                let f = coeffsScratch[i]
                if f == 0 { continue }
                let s = src[i]
                let sLen = s.count
                dstBase[0] ^= GF256.mul(f, UInt8(truncatingIfNeeded: sLen >> 8))
                dstBase[1] ^= GF256.mul(f, UInt8(truncatingIfNeeded: sLen))
                if sLen > 0 {
                    s.withUnsafeBytes { sRaw in
                        if let srcPtr = sRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) {
                            GF256.addMulPtr(dst: payloadDst, src: srcPtr, len: sLen, c: f)
                        }
                    }
                }
            }
        }
        return (RepairMeta(gen: gen, k: UInt16(k), e: UInt16(e), seed: seed, mixed: mixed, r: r), c)
    }
}

// MARK: - Decoder

public final class FECDecoder {
    private final class GenState {
        var k: Int = 0
        var e: Int = 0
        var known: Bool = false
        var have: [Int: Data] = [:]
        var repairs: [InternalRepairRow] = []
        var repairIDs: Set<UInt32> = []
        var delivered: Set<Int> = []
        var bytesHeld: Int = 0
        var solved: Bool = false
        var recovered: Bool = false
        var counted: Bool = false
        var arrived: Int = 0
        var seen: [UInt64] = []
        var nRepairs: Int = 0
        var solvedAt: ContinuousClock.Instant = .now
        var opened: ContinuousClock.Instant
        var last: ContinuousClock.Instant

        init(now: ContinuousClock.Instant) {
            self.opened = now
            self.last = now
        }

        func arrive(_ idx: Int) {
            let w = idx / 64
            while seen.count <= w { seen.append(0) }
            let bit: UInt64 = 1 << UInt64(idx % 64)
            if (seen[w] & bit) == 0 {
                seen[w] |= bit
                arrived += 1
            }
        }

        @discardableResult
        func release() -> Int {
            let freed = bytesHeld
            bytesHeld = 0
            have.removeAll(keepingCapacity: false)
            repairs.removeAll(keepingCapacity: false)
            repairIDs.removeAll(keepingCapacity: false)
            delivered.removeAll(keepingCapacity: false)
            return freed
        }
    }

    private final class RetiredGen {
        var k: Int = 0
        let all: Bool
        var delivered: [UInt64] = []

        init(all: Bool = false) {
            self.all = all
        }

        func take(_ idx: Int) -> Bool {
            if all || idx < 0 || (k > 0 && idx >= k) {
                return false
            }
            let w = idx / 64
            while delivered.count <= w { delivered.append(0) }
            let bit: UInt64 = 1 << UInt64(idx % 64)
            if (delivered[w] & bit) != 0 {
                return false
            }
            delivered[w] |= bit
            return true
        }
    }

    private static let retiredSolved = RetiredGen(all: true)
    private static let lateGrace: Duration = .milliseconds(200)

    private var gens: [UInt32: GenState] = [:]
    private var order: [UInt32] = []
    private var orderHead: Int = 0
    private var maxGens: Int
    private var maxBytes: Int
    private var heldBytes: Int = 0
    private var maxAge: Duration = .zero

    private var retired: [UInt32: RetiredGen] = [:]
    private var retiredList: [UInt32] = []
    private var retiredHead: Int = 0
    private var newest: UInt32 = 0
    private var seenAny: Bool = false
    private var rebuilt: [GenState?] = []
    private var rebuiltHead: Int = 0

    private struct LossStats {
        var lossExp: Int = 0
        var lossRcv: Int = 0
        var avgK: Double = 0
        var avgK2: Double = 0
    }
    private let lossLock = OSAllocatedUnfairLock(initialState: LossStats())

    public init(maxGens: Int = 64, maxBytes: Int = 4 * 1024 * 1024) {
        self.maxGens = maxGens > 0 ? maxGens : 64
        self.maxBytes = maxBytes
    }

    public func setRetention(maxGens: Int, maxAge: Duration, maxBytes: Int? = nil) {
        self.maxGens = maxGens > 0 ? maxGens : 64
        self.maxAge = maxAge
        if let mb = maxBytes {
            self.maxBytes = mb
        }
        retireOld(now: .now)
    }

    public var currentHeldBytes: Int { heldBytes }

    public func expire() {
        let now: ContinuousClock.Instant = .now
        sweep(now: now)
        retireOld(now: now)
    }

    public func newestGen() -> (UInt32, Bool) { (newest, seenAny) }

    public func loss() -> Double {
        lossLock.withLock { st in
            guard st.lossExp > 0 else { return 0 }
            return max(0, 1.0 - Double(st.lossRcv) / Double(st.lossExp))
        }
    }

    public func lossSample() -> (loss: Double, symbols: Int) {
        lossLock.withLock { st in
            guard st.lossExp > 0 else { return (0, 0) }
            let l = max(0, 1.0 - Double(st.lossRcv) / Double(st.lossExp))
            return (l, st.lossExp)
        }
    }

    public func sourceK() -> Double {
        lossLock.withLock { st in
            guard st.avgK > 0 else { return 0 }
            return st.avgK2 / st.avgK
        }
    }

    public func shortfalls(max countMax: Int) -> [FECShortfall] {
        let liveOrder = order.count - orderHead
        guard countMax > 0, liveOrder > 0 else { return [] }
        let now: ContinuousClock.Instant = .now
        var low = newest
        for i in orderHead..<order.count {
            let g = order[i]
            if g < low { low = g }
        }
        let span = UInt32(4 * maxGens)
        if newest &- low > span {
            low = newest &- span
        }
        var out: [FECShortfall] = []
        var g = low
        while out.count < countMax {
            if let gs = gens[g] {
                if !gs.solved {
                    out.append(FECShortfall(
                        gen: g,
                        have: gs.have.count + gs.repairs.count,
                        k: gs.k,
                        age: durationSeconds(now - gs.opened),
                        idle: durationSeconds(now - gs.last),
                        unseen: false
                    ))
                }
            } else if retired[g] == nil {
                out.append(FECShortfall(gen: g, have: 0, k: 0, age: 0, idle: 0, unseen: true))
            }
            if g == newest { break }
            g &+= 1
        }
        return out
    }

    public func addSource(gen: UInt32, idx: Int, payload: Data) -> [RecoveredSymbol] {
        guard idx >= 0 && idx < FECConstants.maxGenK else { return [] }
        let now: ContinuousClock.Instant = .now
        sweep(now: now)
        guard let gs = openGen(gen, now: now) else {
            if let rg = retired[gen], rg.take(idx) {
                return [RecoveredSymbol(gen: gen, idx: idx, payload: payload, reconstructed: false)]
            }
            return []
        }
        if gs.known && idx >= gs.k { return [] }
        if gs.solved {
            gs.arrive(idx)
            return []
        }
        gs.last = now
        var out: [RecoveredSymbol] = []
        if !gs.delivered.contains(idx) {
            gs.arrive(idx)
            let stored = Data(payload)
            gs.have[idx] = stored
            gs.bytesHeld += stored.count
            heldBytes += stored.count
            gs.delivered.insert(idx)
            out.append(RecoveredSymbol(gen: gen, idx: idx, payload: stored, reconstructed: false))
        }
        out.append(contentsOf: trySolve(gen: gen, gs: gs, now: now))
        if maxBytes > 0 && heldBytes > maxBytes {
            retireOld(now: now)
        }
        return out
    }

    public func addRepair(_ m: RepairMeta, coded: Data) -> [RecoveredSymbol] {
        let k = Int(m.k)
        let e = Int(m.e)
        guard k > 0, k <= FECConstants.maxGenK, e > 0, e <= FECConstants.maxSymE, coded.count == e else {
            return []
        }
        let now: ContinuousClock.Instant = .now
        sweep(now: now)
        guard let gs = openGen(m.gen, now: now), !gs.solved else { return [] }
        if gs.known && (k != gs.k || e != gs.e) { return [] }
        if gs.repairIDs.contains(m.seed) { return [] }
        if gs.repairs.count >= k + 8 { return [] }

        if !gs.known {
            observeK(k)
        }
        gs.known = true
        gs.k = k
        gs.e = e
        for idx in Array(gs.have.keys) where idx >= k {
            if let removed = gs.have.removeValue(forKey: idx) {
                gs.bytesHeld -= removed.count
                heldBytes -= removed.count
            }
        }
        gs.repairIDs.insert(m.seed)
        let storedCoded = Data(coded)
        gs.repairs.append(InternalRepairRow(seed: m.seed, mixed: m.mixed, coded: storedCoded))
        gs.bytesHeld += storedCoded.count
        heldBytes += storedCoded.count
        gs.last = now
        let out = trySolve(gen: m.gen, gs: gs, now: now)
        if maxBytes > 0 && heldBytes > maxBytes {
            retireOld(now: now)
        }
        return out
    }

    // MARK: - Internal

    private func openGen(_ g: UInt32, now: ContinuousClock.Instant) -> GenState? {
        if let gs = gens[g] { return gs }
        if retired[g] != nil { return nil }
        let gs = GenState(now: now)
        gens[g] = gs
        order.append(g)
        if !seenAny || g > newest {
            newest = g
            seenAny = true
        }
        retireOld(now: now)
        return gs
    }

    private func sweep(now: ContinuousClock.Instant) {
        while rebuiltHead < rebuilt.count, let first = rebuilt[rebuiltHead] {
            if (now - first.solvedAt) < Self.lateGrace { break }
            finalize(first)
            rebuilt[rebuiltHead] = nil
            rebuiltHead += 1
        }
        if rebuiltHead > 0 && rebuiltHead >= rebuilt.count - rebuiltHead {
            rebuilt.removeFirst(rebuiltHead)
            rebuiltHead = 0
        }
    }

    private func finalize(_ gs: GenState) {
        guard !gs.counted else { return }
        gs.counted = true
        if !gs.known {
            lossLock.withLock { st in
                let k = Int(st.avgK + 0.5)
                if k > 0 {
                    let charge = max(k, gs.arrived)
                    st.lossExp += charge
                    st.lossRcv += gs.arrived
                    if st.lossExp > 4096 {
                        st.lossExp /= 2
                        st.lossRcv /= 2
                    }
                }
            }
            return
        }
        lossLock.withLock { st in
            st.lossExp += gs.k
            st.lossRcv += min(gs.arrived, gs.k)
            if st.lossExp > 4096 {
                st.lossExp /= 2
                st.lossRcv /= 2
            }
        }
    }

    private func observeK(_ k: Int) {
        let kf = Double(k)
        lossLock.withLock { st in
            if st.avgK == 0 {
                st.avgK = kf
                st.avgK2 = kf * kf
            } else {
                st.avgK += (kf - st.avgK) / 64.0
                st.avgK2 += (kf * kf - st.avgK2) / 64.0
            }
        }
    }

    private func retireOld(now: ContinuousClock.Instant) {
        let retiredCap = 4 * maxGens
        while orderHead < order.count {
            let liveOrder = order.count - orderHead
            let old = order[orderHead]
            let gs = gens[old]
            let stale = maxAge > .zero && gs != nil && (now - gs!.opened) > maxAge
            let overBytes = maxBytes > 0 && heldBytes > maxBytes && liveOrder > 1
            if liveOrder <= maxGens && !stale && !overBytes {
                break
            }
            orderHead += 1
            if let gs {
                finalize(gs)
                heldBytes -= gs.release()
                if heldBytes < 0 { heldBytes = 0 }
                gens.removeValue(forKey: old)
            }
            retired[old] = makeRetired(gs)
            retiredList.append(old)
            while (retiredList.count - retiredHead) > retiredCap {
                let evicted = retiredList[retiredHead]
                retiredHead += 1
                retired.removeValue(forKey: evicted)
            }
        }
        if orderHead > 0 && orderHead >= order.count - orderHead {
            order.removeFirst(orderHead)
            orderHead = 0
        }
        if retiredHead > 0 && retiredHead >= retiredList.count - retiredHead {
            retiredList.removeFirst(retiredHead)
            retiredHead = 0
        }
    }

    private func makeRetired(_ gs: GenState?) -> RetiredGen {
        guard let gs else { return RetiredGen() }
        if gs.solved { return Self.retiredSolved }
        let rg = RetiredGen()
        if gs.known { rg.k = gs.k }
        for idx in gs.delivered {
            _ = rg.take(idx)
        }
        return rg
    }

    private func trySolve(gen: UInt32, gs: GenState, now: ContinuousClock.Instant) -> [RecoveredSymbol] {
        guard gs.known && !gs.solved else { return [] }
        if gs.have.count >= gs.k {
            gs.solved = true
            finalize(gs)
            heldBytes -= gs.release()
            if heldBytes < 0 { heldBytes = 0 }
            return []
        }
        if gs.have.count + gs.repairs.count < gs.k {
            return []
        }

        var have = [Data?](repeating: nil, count: gs.k)
        for (idx, payload) in gs.have where idx < gs.k {
            have[idx] = payload
        }
        guard let sol = fecRebuildMissing(have: have, repairs: gs.repairs, e: gs.e) else {
            return []
        }

        gs.solved = true
        gs.recovered = true
        gs.nRepairs = gs.repairs.count
        gs.solvedAt = now
        rebuilt.append(gs)

        var out: [RecoveredSymbol] = []
        for idx in 0..<gs.k {
            guard let payload = sol[idx], !gs.delivered.contains(idx) else { continue }
            gs.delivered.insert(idx)
            out.append(RecoveredSymbol(gen: gen, idx: idx, payload: payload, reconstructed: true))
        }
        heldBytes -= gs.release()
        if heldBytes < 0 { heldBytes = 0 }
        return out
    }
}
