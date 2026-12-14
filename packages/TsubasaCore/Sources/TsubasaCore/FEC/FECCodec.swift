import Darwin
import Foundation
import os

/// Generation-based random linear FEC codec over GF(256), bit-for-bit compatible
/// with `tsubasa/internal/fec`.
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

    public init(gen: UInt32, k: UInt16, e: UInt16, seed: UInt32) {
        self.gen = gen
        self.k = k
        self.e = e
        self.seed = seed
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
        let src: [[UInt8]]
        let e: Int
        var nextR: Int
        let bytes: Int
        let at: ContinuousClock.Instant
    }

    private var gen: UInt32 = 0
    private var cur: [[UInt8]] = []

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
        cur.append(Array(payload))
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
        let now: ContinuousClock.Instant = keepAge > .zero ? .now : .now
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

    private func symbolSize(_ src: [[UInt8]]) -> Int {
        var e = 0
        for s in src {
            let l = s.count + FECConstants.symLenHdr
            if l > e { e = l }
        }
        return e
    }

    static func repairSeed(gen: UInt32, r: Int) -> UInt32 {
        gen &* 2654435761 &+ UInt32(truncatingIfNeeded: r) &* 40503 &+ 1
    }

    private func encodeRepair(
        gen: UInt32,
        r: Int,
        src: [[UInt8]],
        e: Int,
        tmp: inout [UInt8]
    ) -> (RepairMeta, [UInt8]) {
        let k = src.count
        let seed = Self.repairSeed(gen: gen, r: r)
        var c = [UInt8](repeating: 0, count: e)
        let coeffs = GF256.genCoeffs(seed: seed, count: k)
        for i in 0..<k {
            let s = src[i]
            let sLen = s.count
            tmp[0] = UInt8(truncatingIfNeeded: sLen >> 8)
            tmp[1] = UInt8(truncatingIfNeeded: sLen)
            for j in 0..<sLen {
                tmp[FECConstants.symLenHdr + j] = s[j]
            }
            if FECConstants.symLenHdr + sLen < e {
                for j in (FECConstants.symLenHdr + sLen)..<e {
                    tmp[j] = 0
                }
            }
            GF256.addMul(dst: &c, src: tmp, c: coeffs[i])
        }
        return (RepairMeta(gen: gen, k: UInt16(k), e: UInt16(e), seed: seed), c)
    }
}

// MARK: - Decoder

public final class FECDecoder {
    private struct RepairRow {
        let seed: UInt32
        let coded: [UInt8]
    }

    private final class GenState {
        var k: Int = 0
        var e: Int = 0
        var known: Bool = false
        var have: [Int: [UInt8]] = [:]
        var repairs: [RepairRow] = []
        var repairIDs: Set<UInt32> = []
        var delivered: Set<Int> = []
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

        func release() {
            have.removeAll()
            repairs.removeAll()
            repairIDs.removeAll()
            delivered.removeAll()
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
    private var maxGens: Int
    private var maxAge: Duration = .zero

    private var retired: [UInt32: RetiredGen] = [:]
    private var retiredList: [UInt32] = []
    private var newest: UInt32 = 0
    private var seenAny: Bool = false
    private var rebuilt: [GenState] = []

    private struct LossStats {
        var lossExp: Int = 0
        var lossRcv: Int = 0
        var avgK: Double = 0
        var avgK2: Double = 0
    }
    private let lossLock = OSAllocatedUnfairLock(initialState: LossStats())

    public init(maxGens: Int = 64) {
        self.maxGens = maxGens > 0 ? maxGens : 64
    }

    public func setRetention(maxGens: Int, maxAge: Duration) {
        self.maxGens = maxGens > 0 ? maxGens : 64
        self.maxAge = maxAge
        retireOld(now: .now)
    }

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
        guard countMax > 0, !order.isEmpty else { return [] }
        let now: ContinuousClock.Instant = .now
        var low = newest
        for g in order {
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
            gs.have[idx] = Array(payload)
            gs.delivered.insert(idx)
            out.append(RecoveredSymbol(gen: gen, idx: idx, payload: payload, reconstructed: false))
        }
        out.append(contentsOf: trySolve(gen: gen, gs: gs, now: now))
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
            gs.have.removeValue(forKey: idx)
        }
        gs.repairIDs.insert(m.seed)
        gs.repairs.append(RepairRow(seed: m.seed, coded: Array(coded)))
        gs.last = now
        return trySolve(gen: m.gen, gs: gs, now: now)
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
        while let first = rebuilt.first, (now - first.solvedAt) >= Self.lateGrace {
            finalize(first)
            rebuilt.removeFirst()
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
        while !order.isEmpty {
            let old = order[0]
            let gs = gens[old]
            let stale = maxAge > .zero && gs != nil && (now - gs!.opened) > maxAge
            if order.count <= maxGens && !stale {
                return
            }
            order.removeFirst()
            if let gs {
                finalize(gs)
                gens.removeValue(forKey: old)
            }
            retired[old] = makeRetired(gs)
            retiredList.append(old)
            if retiredList.count > 4 * maxGens {
                let evicted = retiredList.removeFirst()
                retired.removeValue(forKey: evicted)
            }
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
            gs.release()
            return []
        }
        if gs.have.count + gs.repairs.count < gs.k {
            return []
        }

        var rows: [[UInt8]] = []
        var rhs: [[UInt8]] = []
        rows.reserveCapacity(gs.have.count + gs.repairs.count)
        rhs.reserveCapacity(gs.have.count + gs.repairs.count)

        for (idx, payload) in gs.have where idx < gs.k {
            var row = [UInt8](repeating: 0, count: gs.k)
            row[idx] = 1
            var sym = [UInt8](repeating: 0, count: gs.e)
            let pLen = payload.count
            sym[0] = UInt8(truncatingIfNeeded: pLen >> 8)
            sym[1] = UInt8(truncatingIfNeeded: pLen)
            for i in 0..<pLen {
                sym[FECConstants.symLenHdr + i] = payload[i]
            }
            rows.append(row)
            rhs.append(sym)
        }
        for rp in gs.repairs {
            rows.append(GF256.genCoeffs(seed: rp.seed, count: gs.k))
            rhs.append(rp.coded)
        }

        guard let sol = gaussJordanSolve(rows: rows, rhs: rhs, k: gs.k) else {
            return []
        }
        gs.solved = true
        gs.recovered = true
        gs.nRepairs = gs.repairs.count
        gs.solvedAt = now
        rebuilt.append(gs)

        var out: [RecoveredSymbol] = []
        for idx in 0..<gs.k {
            if gs.delivered.contains(idx) { continue }
            let row = sol[idx]
            let n = (Int(row[0]) << 8) | Int(row[1])
            if FECConstants.symLenHdr + n > row.count { continue }
            gs.delivered.insert(idx)
            let payload = Data(row[FECConstants.symLenHdr..<(FECConstants.symLenHdr + n)])
            out.append(RecoveredSymbol(gen: gen, idx: idx, payload: payload, reconstructed: true))
        }
        gs.release()
        return out
    }

    private func gaussJordanSolve(rows: [[UInt8]], rhs: [[UInt8]], k: Int) -> [[UInt8]]? {
        var a = rows
        var b = rhs
        let m = a.count
        var pivotRow = [Int](repeating: -1, count: k)
        var r = 0
        for col in 0..<k {
            if r >= m { break }
            var sel = -1
            for i in r..<m {
                if a[i][col] != 0 {
                    sel = i
                    break
                }
            }
            if sel == -1 { continue }
            if sel != r {
                a.swapAt(r, sel)
                b.swapAt(r, sel)
            }
            let inv = GF256.inv(a[r][col])
            GF256.scale(&a[r], c: inv)
            GF256.scale(&b[r], c: inv)
            let pivotA = a[r]
            let pivotB = b[r]
            for i in 0..<m where i != r {
                let f = a[i][col]
                if f != 0 {
                    GF256.addMul(dst: &a[i], src: pivotA, c: f)
                    GF256.addMul(dst: &b[i], src: pivotB, c: f)
                }
            }
            pivotRow[col] = r
            r += 1
        }
        var sol: [[UInt8]] = []
        sol.reserveCapacity(k)
        for col in 0..<k {
            let pr = pivotRow[col]
            if pr == -1 { return nil }
            sol.append(b[pr])
        }
        return sol
    }
}

@inline(__always)
func durationSeconds(_ d: Duration) -> TimeInterval {
    let (secs, attos) = d.components
    return Double(secs) + Double(attos) * 1e-18
}
