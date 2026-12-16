import Darwin
import Foundation
import os

/// Generation-based random linear FEC codec over GF(256), bit-for-bit compatible
/// with `tsubasa/internal/fec`.
///
/// Hardened for iOS 50 MiB `NEPacketTunnelProvider` Jetsam ceiling & 200+ Mbps bursts:
/// - Strict `maxBytes` cap on both `FECEncoder` and `FECDecoder`
/// - O(1) head-indexed ring compaction (zero O(N) `removeFirst()` shifts)
/// - Zero-copy `Data` storage for received symbols
/// - Flat contiguous-matrix Gauss-Jordan elimination (2 allocations per solve vs ~250)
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

    public init(gen: UInt32, k: UInt16, e: UInt16, seed: UInt32, mixed: Bool = false) {
        self.gen = gen
        self.k = k
        self.e = e
        self.seed = seed
        self.mixed = mixed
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
            var tmp = [UInt8](repeating: 0, count: e)
            for r in 0..<n {
                let (m, c) = encodeRepair(gen: gen, r: r, src: cur, e: e, tmp: &tmp)
                metas.append(m)
                coded.append(Data(c))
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
        var tmp = [UInt8](repeating: 0, count: sg.e)
        for _ in 0..<n {
            let (m, c) = encodeRepair(gen: sg.gen, r: sg.nextR, src: sg.src, e: sg.e, tmp: &tmp)
            sg.nextR += 1
            metas.append(m)
            coded.append(Data(c))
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

    static func repairSeed(gen: UInt32, r: Int) -> UInt32 {
        // SplitMix64 finalizer (matching Go `internal/fec/fec.go`): eliminates GF(2)
        // arithmetic-progression linear dependence between consecutive repair seeds.
        var z: UInt64 = (UInt64(gen) << 32) | UInt64(UInt32(truncatingIfNeeded: r))
        z = (z ^ (z >> 33)) &* 0xff51_afd7_ed55_8ccd
        z = (z ^ (z >> 33)) &* 0xc4ce_b9fe_1a85_ec53
        z ^= z >> 33
        return UInt32(truncatingIfNeeded: z)
    }

    private func encodeRepair(
        gen: UInt32,
        r: Int,
        src: [Data],
        e: Int,
        tmp: inout [UInt8]
    ) -> (RepairMeta, [UInt8]) {
        let k = src.count
        let seed = Self.repairSeed(gen: gen, r: r)
        var c = [UInt8](repeating: 0, count: e)
        let coeffs = GF256.coeffsFor(seed: seed, count: k, mixed: mixed)
        for i in 0..<k {
            let s = src[i]
            let sLen = s.count
            tmp[0] = UInt8(truncatingIfNeeded: sLen >> 8)
            tmp[1] = UInt8(truncatingIfNeeded: sLen)
            if sLen > 0 {
                s.withUnsafeBytes { raw in
                    guard let srcPtr = raw.baseAddress else { return }
                    tmp.withUnsafeMutableBytes { dstRaw in
                        guard let dstPtr = dstRaw.baseAddress else { return }
                        memcpy(dstPtr.advanced(by: FECConstants.symLenHdr), srcPtr, sLen)
                    }
                }
            }
            if FECConstants.symLenHdr + sLen < e {
                tmp.withUnsafeMutableBytes { dstRaw in
                    guard let dstPtr = dstRaw.baseAddress else { return }
                    memset(dstPtr.advanced(by: FECConstants.symLenHdr + sLen), 0, e - (FECConstants.symLenHdr + sLen))
                }
            }
            GF256.addMul(dst: &c, src: tmp, c: coeffs[i])
        }
        return (RepairMeta(gen: gen, k: UInt16(k), e: UInt16(e), seed: seed, mixed: mixed), c)
    }
}

// MARK: - Decoder

public final class FECDecoder {
    private struct RepairRow {
        let seed: UInt32
        let mixed: Bool
        let coded: Data
    }

    private final class GenState {
        var k: Int = 0
        var e: Int = 0
        var known: Bool = false
        var have: [Int: Data] = [:]
        var repairs: [RepairRow] = []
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
            // Materialize compact standalone Data slice so we never pin an oversized outer buffer.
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
        gs.repairs.append(RepairRow(seed: m.seed, mixed: m.mixed, coded: storedCoded))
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

        let k = gs.k
        let e = gs.e
        let m = gs.have.count + gs.repairs.count
        var a = [UInt8](repeating: 0, count: m * k)
        var b = [UInt8](repeating: 0, count: m * e)

        var rowIdx = 0
        for (idx, payload) in gs.have where idx < k {
            a[rowIdx * k + idx] = 1
            let pLen = payload.count
            let bOff = rowIdx * e
            b[bOff] = UInt8(truncatingIfNeeded: pLen >> 8)
            b[bOff + 1] = UInt8(truncatingIfNeeded: pLen)
            if pLen > 0 {
                payload.withUnsafeBytes { raw in
                    guard let srcPtr = raw.baseAddress else { return }
                    b.withUnsafeMutableBytes { dstRaw in
                        guard let dstPtr = dstRaw.baseAddress else { return }
                        memcpy(dstPtr.advanced(by: bOff + FECConstants.symLenHdr), srcPtr, min(pLen, e - FECConstants.symLenHdr))
                    }
                }
            }
            rowIdx += 1
        }
        for rp in gs.repairs {
            let coeffs = GF256.coeffsFor(seed: rp.seed, count: k, mixed: rp.mixed)
            let aOff = rowIdx * k
            for col in 0..<k {
                a[aOff + col] = coeffs[col]
            }
            let bOff = rowIdx * e
            rp.coded.withUnsafeBytes { raw in
                guard let srcPtr = raw.baseAddress else { return }
                b.withUnsafeMutableBytes { dstRaw in
                    guard let dstPtr = dstRaw.baseAddress else { return }
                    memcpy(dstPtr.advanced(by: bOff), srcPtr, min(rp.coded.count, e))
                }
            }
            rowIdx += 1
        }

        guard let pivotRow = gaussJordanSolveFlat(a: &a, b: &b, m: rowIdx, k: k, e: e) else {
            return []
        }
        gs.solved = true
        gs.recovered = true
        gs.nRepairs = gs.repairs.count
        gs.solvedAt = now
        rebuilt.append(gs)

        var out: [RecoveredSymbol] = []
        for idx in 0..<k {
            if gs.delivered.contains(idx) { continue }
            let pr = pivotRow[idx]
            let bOff = pr * e
            let n = (Int(b[bOff]) << 8) | Int(b[bOff + 1])
            if FECConstants.symLenHdr + n > e { continue }
            gs.delivered.insert(idx)
            let payload = b.withUnsafeBytes { raw in
                Data(bytes: raw.baseAddress!.advanced(by: bOff + FECConstants.symLenHdr), count: n)
            }
            out.append(RecoveredSymbol(gen: gen, idx: idx, payload: payload, reconstructed: true))
        }
        heldBytes -= gs.release()
        if heldBytes < 0 { heldBytes = 0 }
        return out
    }

    /// Zero-allocation in-place flat-matrix Gauss-Jordan elimination over GF(256).
    private func gaussJordanSolveFlat(a: inout [UInt8], b: inout [UInt8], m: Int, k: Int, e: Int) -> [Int]? {
        var pivotRow = [Int](repeating: -1, count: k)
        a.withUnsafeMutableBufferPointer { aBuf in
            b.withUnsafeMutableBufferPointer { bBuf in
                guard let aPtr = aBuf.baseAddress, let bPtr = bBuf.baseAddress else { return }
                var r = 0
                for col in 0..<k {
                    if r >= m { break }
                    var sel = -1
                    for i in r..<m {
                        if aPtr[i * k + col] != 0 {
                            sel = i
                            break
                        }
                    }
                    if sel == -1 { continue }
                    if sel != r {
                        // Swap row `r` and row `sel` in-place
                        let rA = r * k
                        let sA = sel * k
                        for j in 0..<k {
                            let t = aPtr[rA + j]
                            aPtr[rA + j] = aPtr[sA + j]
                            aPtr[sA + j] = t
                        }
                        let rB = r * e
                        let sB = sel * e
                        for j in 0..<e {
                            let t = bPtr[rB + j]
                            bPtr[rB + j] = bPtr[sB + j]
                            bPtr[sB + j] = t
                        }
                    }
                    let inv = GF256.inv(aPtr[r * k + col])
                    GF256.scaleFlat(buf: aPtr, off: r * k, len: k, c: inv)
                    GF256.scaleFlat(buf: bPtr, off: r * e, len: e, c: inv)
                    let rA = r * k
                    let rB = r * e
                    for i in 0..<m where i != r {
                        let f = aPtr[i * k + col]
                        if f != 0 {
                            GF256.addMulFlat(buf: aPtr, dstOff: i * k, srcOff: rA, len: k, c: f)
                            GF256.addMulFlat(buf: bPtr, dstOff: i * e, srcOff: rB, len: e, c: f)
                        }
                    }
                    pivotRow[col] = r
                    r += 1
                }
            }
        }
        for col in 0..<k {
            if pivotRow[col] == -1 { return nil }
        }
        return pivotRow
    }
}

@inline(__always)
func durationSeconds(_ d: Duration) -> TimeInterval {
    let (secs, attos) = d.components
    return Double(secs) + Double(attos) * 1e-18
}
