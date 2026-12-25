// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os

public enum TsubasaLinkError: Error, LocalizedError, Equatable {
    case notReady
    case firstKeys
    case pqAlreadyInitiated

    public var errorDescription: String? {
        switch self {
        case .notReady: return "link: the post-quantum exchange has not finished"
        case .firstKeys: return "link: frame under the wrong keys for a post-quantum session"
        case .pqAlreadyInitiated: return "link: the post-quantum exchange was begun already"
        }
    }
}

public enum LinkEvent: Sendable {
    case data(payload: Data, seq: UInt32, ordered: Bool)
    case stream(token: UInt32, data: Data)
    case probeReq(gen: UInt32, specs: [ProbeSpec])
    case probe(gen: UInt32, size: Int)
    case shapeCfg(win: DropWindow, maxWire: Int)
    case fecCfg(redundancy: Int, lossPPM: Int)
    case nack(entries: [NackEntry])
    case ack(path: UInt8, number: UInt64)
    case keepalive(token: UInt32)
    case reply([Data])
    case carry(Int)
    case ports([UInt16])
    case addrs(prefixes: [String], isIPv6: Bool)
    case place(Data)
    case hops([HopStatus])
    case answer(path: UInt8)
}

public struct HARQConfig: Sendable {
    public var deadline: Duration = .milliseconds(400)
    public var settle: Duration = .milliseconds(50)
    public var tries: Int = 3
    #if os(iOS)
    public var keepBytes: Int = 2 * 1024 * 1024      // 2 MiB encoder cap on iOS 50 MiB extension ceiling
    public var decodeMaxBytes: Int = 4 * 1024 * 1024 // 4 MiB decoder cap on iOS 50 MiB extension ceiling
    #else
    public var keepBytes: Int = 6 * 1024 * 1024
    public var decodeMaxBytes: Int = 12 * 1024 * 1024
    #endif
    public var share: Double = 0.5

    public init() {}
}

/// Wire v2 protocol link binding sizing, inner framing, trailing TLV fields, FEC + HARQ,
/// unified per-path CC (`PathEstimator`), statistical `10^-6` failover (`PathSet`),
/// and AEAD session — matching `third_party/tsubasa/link/{link,fields,paths}.go` (v310.29).
public final class TsubasaLink: @unchecked Sendable {
    private static let fecLongMTUReserve = (FrameCodec.fecRepairHdr - FrameCodec.fecDataHdr) + FECConstants.symOverhead // 8
    private static let fecShortMTUReserve = (FrameCodec.fecRepairShortHdr - FrameCodec.fecDataShortHdr) + FECConstants.symOverhead // 3
    #if os(iOS)
    private static let harqKeepGens = 256
    #else
    private static let harqKeepGens = 1024
    #endif
    private static let harqBurst = 256.0
    private static let harqSparePPM = 30000 // 3%
    private static let harqCopyGap: Duration = .milliseconds(20)
    private static let harqMinWait: Duration = .milliseconds(60)
    private static let nackScanMax = 64
    private static let nackPerFrame = 32
    private static let wideGen = 128
    private static let busyAt: Double = 16.0

    // Two-step post-quantum KEM exchange constants (`third_party/tsubasa/link/pq.go`).
    public static let pqFrame = TsubasaCrypto.hsPadMin - TsubasaCrypto.overhead     // 100
    public static let pqFrameMax = TsubasaCrypto.hsPadMax - TsubasaCrypto.overhead  // 252
    public static let pqSymbol = pqFrame - FrameCodec.kemHdr - 2                    // 89
    public static let pqExtra = 8
    public static let pqTimeoutSeconds: Double = 8.0

    /// 8-slot MRU ring of stream connection tokens for `Cap312` `TypeStreamShort` compression.
    private final class TokenRing: @unchecked Sendable {
        private let lock = OSAllocatedUnfairLock<[UInt32]>(initialState: [])

        func has(_ token: UInt32) -> Bool {
            lock.withLock { $0.contains(token) }
        }

        func add(_ token: UInt32) {
            guard token != 0 else { return }
            lock.withLock { ring in
                if ring.first == token { return }
                ring.removeAll { $0 == token }
                ring.insert(token, at: 0)
                if ring.count > 8 {
                    ring.removeLast(ring.count - 8)
                }
            }
        }

        func ending(_ lastByte: UInt8) -> UInt32? {
            lock.withLock { ring in
                for tok in ring where tok != 0 && UInt8(truncatingIfNeeded: tok) == lastByte {
                    return tok
                }
                return nil
            }
        }
    }

    public static func pqWaitSeconds(rttSeconds: Double) -> Double {
        min(max(rttSeconds + rttSeconds / 4.0 + 0.020, 0.060), 1.0)
    }

    private final class PQSender {
        let frames: [Data]
        let n: Int
        var next: Int = 0

        init(blob: Data, sourceKind: UInt8, repairKind: UInt8) {
            let sym = TsubasaLink.pqSymbol
            let count = (blob.count + sym - 1) / sym
            var padded = Data(count: count * sym)
            if !blob.isEmpty {
                padded.replaceSubrange(0..<blob.count, with: blob)
            }
            self.n = count
            let enc = FECEncoder()
            enc.mixed = false
            var built: [Data] = []
            built.reserveCapacity(2 * count + TsubasaLink.pqExtra)
            for i in 0..<count {
                let start = i * sym
                let src = Data(padded[start..<(start + sym)])
                _ = enc.addSource(src)
                let padTo = Int.random(in: TsubasaLink.pqFrame...TsubasaLink.pqFrameMax)
                let f = try! FrameCodec.buildKEM(kind: sourceKind, n: UInt8(count), idx: UInt8(i), seed: 0, data: src, padTo: padTo)
                built.append(f)
            }
            let (metas, coded) = enc.seal(repairs: count + TsubasaLink.pqExtra)
            for (i, m) in metas.enumerated() {
                let padTo = Int.random(in: TsubasaLink.pqFrame...TsubasaLink.pqFrameMax)
                let f = try! FrameCodec.buildKEM(kind: repairKind, n: UInt8(count), idx: 0, seed: m.seed, data: coded[i], padTo: padTo)
                built.append(f)
            }
            self.frames = built
        }

        func take(_ count: Int) -> [Data] {
            var out: [Data] = []
            out.reserveCapacity(count)
            for _ in 0..<count {
                out.append(frames[next % frames.count])
                next += 1
            }
            return out
        }
    }

    private final class PQReceiver {
        let n: Int
        let size: Int
        let sourceKind: UInt8
        let repairKind: UInt8
        let dec = FECDecoder(maxGens: 1)
        var got: [Int: Data] = [:]
        var seen: Set<UInt32> = []

        init(size: Int, sourceKind: UInt8, repairKind: UInt8) {
            let sym = TsubasaLink.pqSymbol
            self.n = (size + sym - 1) / sym
            self.size = size
            self.sourceKind = sourceKind
            self.repairKind = repairKind
        }

        func add(_ f: ParsedFrame) -> Bool {
            if Int(f.kemN) != n || got.count == n {
                return got.count == n
            }
            let sym = TsubasaLink.pqSymbol
            var recs: [RecoveredSymbol] = []
            if f.kemKind == sourceKind {
                guard f.data.count == sym, Int(f.kemIdx) < n else { return false }
                if got[Int(f.kemIdx)] != nil { return false }
                recs = dec.addSource(gen: 0, idx: Int(f.kemIdx), payload: f.data)
            } else if f.kemKind == repairKind {
                guard f.data.count == sym + 2 else { return false }
                seen.insert(f.kemSeed)
                let meta = RepairMeta(gen: 0, k: UInt16(n), e: UInt16(f.data.count), seed: f.kemSeed, mixed: false)
                recs = dec.addRepair(meta, coded: f.data)
            }
            for rec in recs {
                if rec.idx < n && rec.payload.count == sym {
                    got[rec.idx] = rec.payload
                }
            }
            return got.count == n
        }

        func held() -> Int {
            if got.count == n { return n }
            return min(got.count + seen.count, n - 1)
        }

        func blob() -> Data {
            var b = Data(capacity: n * TsubasaLink.pqSymbol)
            for i in 0..<n {
                if let s = got[i] {
                    b.append(s)
                }
            }
            return Data(b.prefix(size))
        }
    }

    private final class PQState: @unchecked Sendable {
        struct Inner {
            var initiator: Bool = false
            var dk: MLKEM768.DecapsulationKey?
            var key: Data = Data()
            var tryNum: UInt8 = 0
            var out: PQSender?
            var inp: PQReceiver?
            var done: Bool = false
            var confirmed: Bool = false
            var answered: Set<UInt8> = []
            var failed: Error?
            var lossless: Bool = false
        }

        let lock = OSAllocatedUnfairLock(initialState: Inner())

        var isDone: Bool { lock.withLock { $0.done } }
        var error: Error? { lock.withLock { $0.failed } }

        func setLossless(_ v: Bool) {
            lock.withLock { $0.lossless = v }
        }

        static func flightLocked(_ st: Inner) -> Int {
            guard let out = st.out else { return 0 }
            if st.lossless { return out.n }
            return 2 * out.n + Int.random(in: 0...(TsubasaLink.pqExtra / 2))
        }

        func confirm() {
            lock.withLock { st in
                if st.confirmed { return }
                if st.done {
                    st.out = nil
                    st.answered.removeAll()
                    st.confirmed = true
                }
            }
        }
    }

    private struct RepairItem {
        let gen: UInt32
        let k: UInt16
        let e: UInt16
        let seed: UInt32
        let r: Int
        let coded: Data
    }

    struct NackState {
        var tryNum: Int = 0
        var sent: Int = 0
        var last: ContinuousClock.Instant = .now
    }

    struct PathRecv {
        var high: UInt64 = 0
        var highAt: ContinuousClock.Instant = .now
        var dataAt: ContinuousClock.Instant?
        var toldAt: ContinuousClock.Instant?
        var toldPkts: UInt64 = 0
        var pkts: UInt64 = 0
        var bytes: UInt64 = 0
        var inbound = CCTally()
    }

    struct RecvState {
        var paths: [PathRecv] = [PathRecv](repeating: PathRecv(), count: TsubasaCrypto.maxPaths)
        var retold: UInt32 = 0
        var useGot: UInt64 = 0
        var useOf: UInt64 = 0
    }

    struct ParamsState {
        var params: SizingParams
        var baseMaxWire: Int
        var fecOn: Bool = false
        var obfsOverhead: Int = 0
    }

    struct SendState {
        var nextMsgID: UInt16 = 0
        var sendSeq: UInt32 = 0
        var enc: FECEncoder?
        var maxGen: Int = 16
        var redundancy: Int = 1
        var egressPPM: Int = 0
        var rest: Bool = false
        var wide: Bool = false
        var sinceFlush: Int = 0
        var perFlush: Double = 0
        var harqOn: Bool = false
        var harq = HARQConfig()
        var answered: [UInt32: Int] = [:]
        var harqTokens: Double = 0
        var nGensSealed: UInt64 = 0
        var nSourcesSealed: UInt64 = 0
        var nRepairsMade: UInt64 = 0
        var nAnswered: UInt64 = 0
    }

    struct DecodeState {
        let reassembler = Reassembler()
        var dec: FECDecoder?
        var nacks: [UInt32: NackState] = [:]
    }

    struct Counters {
        var timed: Bool = false
        var hsRTTNs: Int64 = 0
        var peerHARQ: Bool = false
        var nDelivered: UInt64 = 0
        var nRecovered: UInt64 = 0
        var nRebuilt: UInt64 = 0
        var nNacks: UInt64 = 0
        var symbolsIn: UInt64 = 0
        var peerSent: UInt64 = 0
        var vanishedLength: Int = 0
        var lastStreamRecvPath: UInt8 = 0
    }

    /// Struct wrapper prevents Swift reabstraction-thunk stack overflow when storing
    /// closures inside `OSAllocatedUnfairLock`.
    struct ReportCallbackBox {
        var callbacks: [@Sendable () -> Void] = []
    }

    public let session: TsubasaSession
    let epoch: ContinuousClock.Instant = .now
    let estimators: [PathEstimator]
    let pathSet = PathSet()
    let ctl = LinkControl()
    let shortFramesEnabled: Bool
    private let saidTokens = TokenRing()
    private let heardTokens = TokenRing()

    let paramsLock: OSAllocatedUnfairLock<ParamsState>
    let sendLock = OSAllocatedUnfairLock(initialState: SendState())
    let decodeLock = OSAllocatedUnfairLock(initialState: DecodeState())
    let recvLock = OSAllocatedUnfairLock(initialState: RecvState())
    let counterLock = OSAllocatedUnfairLock(initialState: Counters())
    let onReportLock = OSAllocatedUnfairLock(initialState: ReportCallbackBox())
    private let pq: PQState?

    public init(
        session: TsubasaSession,
        win: DropWindow = DropWindow(),
        maxWire: Int = 1360,
        policy: SizingPolicy = .auto
    ) throws {
        let p = SizingParams(
            overhead: session.overhead,
            dataHdr: FrameCodec.dataHdr,
            fragHdr: FrameCodec.fragHdr,
            maxWire: maxWire,
            win: win,
            policy: policy
        )
        try p.validate()
        self.session = session
        self.shortFramesEnabled = session.hasCapability(TsubasaCrypto.cap312) && !session.hasCapability(TsubasaCrypto.capCarry)
        let sharedEpoch = self.epoch
        self.estimators = (0..<TsubasaCrypto.maxPaths).map { _ in
            let est = PathEstimator(epoch: sharedEpoch)
            est.sizes(mss: maxWire)
            return est
        }
        self.paramsLock = OSAllocatedUnfairLock(initialState: ParamsState(params: p, baseMaxWire: maxWire))
        if session.hasCapability(TsubasaCrypto.capPQ) && !session.isUpgraded {
            self.pq = PQState()
        } else {
            self.pq = nil
        }
    }

    /// Overhead around an inner plaintext frame (`session.overhead + obfsOverhead`), caller holds `paramsLock`.
    func aroundLocked(_ ps: ParamsState) -> Int {
        session.overhead + ps.obfsOverhead
    }

    private var fecReserve: Int {
        session.hasCapability(TsubasaCrypto.cap312) ? Self.fecShortMTUReserve : Self.fecLongMTUReserve
    }

    private var fecSourceHdr: Int {
        session.hasCapability(TsubasaCrypto.cap312) ? FrameCodec.fecDataShortHdr : FrameCodec.fecDataHdr
    }

    private var fecRepairHdr: Int {
        session.hasCapability(TsubasaCrypto.cap312) ? FrameCodec.fecRepairShortHdr : FrameCodec.fecRepairHdr
    }

    private func streamHdrLen(for token: UInt32) -> Int {
        if shortFramesEnabled && heardTokens.has(token) {
            return FrameCodec.streamShortHdr
        }
        return FrameCodec.streamHdr
    }

    /// Plans `n` bytes using `shortHdr` when `shortHdr < p.dataHdr` and no padding is needed
    /// (matching `third_party/tsubasa/link/link.go:planned`).
    private static func planned(params: SizingParams, shortHdr: Int, length n: Int) throws -> (chunks: [SizingChunk], short: Bool) {
        let longHdr = params.dataHdr
        var p = params
        if shortHdr < longHdr {
            p.dataHdr = shortHdr
            let chunks = try p.plan(appLength: n)
            if chunks.count != 1 || chunks[0].isFrag || chunks[0].padTo == shortHdr + n {
                return (chunks, true)
            }
            p.dataHdr = longHdr
        }
        return (try p.plan(appLength: n), false)
    }

    public var id: UInt32 { session.id }
    public var isMultipath: Bool { pathSet.isMultipath }
    public var isTimed: Bool { counterLock.withLock { $0.timed } }
    public var isSecured: Bool { session.isUpgraded }
    public var isPQPending: Bool {
        guard let pq else { return false }
        return !pq.isDone
    }
    public func pqError() -> Error? { pq?.error }

    public func pqInitiate() throws -> [Data] {
        guard let pq else { return [] }
        let frames: [Data] = try pq.lock.withLock { st in
            if st.initiator {
                throw TsubasaLinkError.pqAlreadyInitiated
            }
            let dk = try MLKEM768.generateKey()
            st.initiator = true
            st.dk = dk
            st.key = dk.encapsulationKey.bytes
            let sender = PQSender(blob: st.key, sourceKind: FrameCodec.kemKeySource, repairKind: FrameCodec.kemKeyRepair)
            st.out = sender
            st.inp = PQReceiver(size: MLKEM768.ciphertextSize, sourceKind: FrameCodec.kemCipherSource, repairKind: FrameCodec.kemCipherRepair)
            return sender.take(PQState.flightLocked(st))
        }
        return sealInitialFrames(frames)
    }

    public func pqTick() -> [Data] {
        guard let pq else { return [] }
        let frames: [Data] = pq.lock.withLock { st in
            guard st.initiator, !st.done, let inp = st.inp, let out = st.out else { return [] }
            var list: [Data] = []
            let held = inp.held()
            if held == 0 {
                list.append(contentsOf: out.take((out.n + 1) / 2))
            }
            st.tryNum &+= 1
            let padTo = Int.random(in: Self.pqFrame...Self.pqFrameMax)
            let have = try! FrameCodec.buildKEM(kind: FrameCodec.kemHave, n: UInt8(held), idx: st.tryNum, seed: 0, data: Data(), padTo: padTo)
            list.append(have)
            return list
        }
        return sealInitialFrames(frames)
    }

    private func sealInitialFrames(_ frames: [Data]) -> [Data] {
        frames.map { session.sealInitial(plaintext: $0) }
    }

    private func pqHandle(_ f: ParsedFrame, pq: PQState) -> [Data] {
        enum Action {
            case none
            case initial([Data])
            case confirmPhase1
        }
        let action: Action = pq.lock.withLock { st in
            if st.failed != nil { return .none }
            switch f.kemKind {
            case FrameCodec.kemKeySource, FrameCodec.kemKeyRepair:
                if st.initiator || st.done { return .none }
                if st.inp == nil {
                    st.inp = PQReceiver(size: MLKEM768.encapsulationKeySize, sourceKind: FrameCodec.kemKeySource, repairKind: FrameCodec.kemKeyRepair)
                }
                guard let inp = st.inp, inp.add(f) else { return .none }
                let key = inp.blob()
                do {
                    let ek = try MLKEM768.EncapsulationKey(bytes: key)
                    let (shared, ct) = try ek.encapsulate()
                    var transcript = Data(capacity: key.count + ct.count)
                    transcript.append(key)
                    transcript.append(ct)
                    try session.upgrade(shared: shared, transcript: transcript)
                    let sender = PQSender(blob: ct, sourceKind: FrameCodec.kemCipherSource, repairKind: FrameCodec.kemCipherRepair)
                    st.out = sender
                    st.inp = nil
                    st.answered.removeAll()
                    st.done = true
                    return .initial(sender.take(PQState.flightLocked(st)))
                } catch {
                    st.failed = error
                    return .none
                }

            case FrameCodec.kemHave:
                if st.initiator || !st.done || st.out == nil || st.answered.contains(f.kemIdx) {
                    return .none
                }
                st.answered.insert(f.kemIdx)
                guard let out = st.out else { return .none }
                let missing = out.n - Int(f.kemN)
                if missing <= 0 { return .none }
                return .initial(out.take(missing + 2))

            case FrameCodec.kemCipherSource, FrameCodec.kemCipherRepair:
                if !st.initiator || st.done { return .none }
                guard let inp = st.inp, inp.add(f), let dk = st.dk else { return .none }
                let ct = inp.blob()
                do {
                    let shared = try dk.decapsulate(ciphertext: ct)
                    var transcript = Data(capacity: st.key.count + ct.count)
                    transcript.append(st.key)
                    transcript.append(ct)
                    try session.upgrade(shared: shared, transcript: transcript)
                    st.dk = nil
                    st.out = nil
                    st.inp = nil
                    st.done = true
                    return .confirmPhase1
                } catch {
                    st.failed = error
                    return .none
                }

            default:
                return .none
            }
        }

        switch action {
        case .none:
            return []
        case .initial(let frames):
            return sealInitialFrames(frames)
        case .confirmPhase1:
            return [sealWith(path: pathSet.pick(), payload: FrameCodec.buildNone(padTo: 1), flags: 0, traffic: false)]
        }
    }

    func setTimed(_ v: Bool) {
        counterLock.withLock { $0.timed = v }
    }

    public func hasCapability(_ cap: UInt64) -> Bool { session.hasCapability(cap) }
    public func peerAnnounced(_ cap: UInt64) -> Bool { session.peerAnnounced(cap) }

    public func setHandshakeRTT(_ seconds: Double) {
        let ns = Int64(max(0.0, seconds) * 1e9)
        counterLock.withLock { $0.hsRTTNs = ns }
        estimators[0].seed(rttSeconds: seconds)
    }

    public func handshakeRTTSeconds() -> Double {
        Double(handshakeRTTNanos()) * 1e-9
    }

    func handshakeRTTNanos() -> Int64 {
        counterLock.withLock { $0.hsRTTNs }
    }

    /// Marks the underlying wire as a lossless stream (TCP/TLS) whose unanswered
    /// questions back off exponentially up to `waitMostSeconds` (e.g. `5.0`).
    public func setLossless(waitMostSeconds: Double = 5.0) {
        pq?.setLossless(true)
        pathSet.setLossless(waitMostNanos: Int64(max(0.020, waitMostSeconds) * 1e9))
    }

    public func lateness() -> (late: UInt64, answers: UInt64) {
        pathSet.lateness()
    }

    public func seedLateness(late: UInt64, answers: UInt64) {
        pathSet.seedLateness(late: late, answers: answers)
    }

    public func sentAt() -> ContinuousClock.Instant? {
        pathSet.sentAt()
    }

    public func arrived() -> (got: UInt64, of: UInt64) {
        if pathSet.isWatched {
            return recvLock.withLock { ($0.useGot, $0.useOf) }
        }
        return session.arrived()
    }

    public var isResting: Bool { sendLock.withLock { $0.rest } }

    /// Unified CC estimator of the steady path used by `StreamConn`.
    public func steadyEstimator() -> PathEstimator {
        estimators[Int(pathSet.pickSteady())]
    }

    /// Per-path CC estimator (`Link.Account(path)`).
    public func estimator(on path: UInt8) -> PathEstimator {
        estimators[min(Int(path), estimators.count - 1)]
    }

    /// Active stream paths available for `Cap312` multi-path stream striping (`Link.StreamPaths`).
    public func streamPaths() -> (paths: [UInt8], most: Int) {
        pathSet.streamPaths(cap312: session.hasCapability(TsubasaCrypto.cap312))
    }

    /// Consumes a passive length-drop detection (`vanished` wire size) reported by `PathEstimator`, or `0` if none.
    public func popVanishedLength() -> Int {
        counterLock.withLock { c in
            let v = c.vanishedLength
            c.vanishedLength = 0
            return v
        }
    }

    /// Path ID on which the most recent `.stream` frame was decoded.
    public func lastStreamReceivePath() -> UInt8 {
        counterLock.withLock { $0.lastStreamRecvPath }
    }

    private func streamParams(hdr: Int = FrameCodec.streamHdr) -> SizingParams {
        paramsLock.withLock { ps in
            var p = ps.params
            p.maxWire = ps.baseMaxWire
            p.overhead = aroundLocked(ps)
            p.dataHdr = hdr
            return p
        }
    }

    public func streamOverhead() -> Int {
        let hdr = shortFramesEnabled ? FrameCodec.streamShortHdr : FrameCodec.streamHdr
        let p = streamParams(hdr: hdr)
        return p.overhead + hdr
    }

    /// Largest stream-layer payload fitting in one datagram, reserving room for owed `FieldReport`s.
    public func maxStreamPayload(token: UInt32 = 0) -> Int {
        let hdr = token != 0 ? streamHdrLen(for: token) : FrameCodec.streamHdr
        let p = streamParams(hdr: hdr)
        var top = p.maxWire
        if p.win.isActive && p.win.hi >= top {
            top = p.win.lo - 1
        }
        let owed = ctl.owedMask
        if owed != 0 {
            top -= ((2 + FrameCodec.ackLen) * owed.nonzeroBitCount + 2)
        }
        return max(0, top - p.overhead - hdr)
    }

    public func encodeStream(token: UInt32, packet: Data, filler: Bool = false) throws -> Data {
        try encodeStream(on: pathSet.pickSteady(), token: token, packet: packet, filler: filler)
    }

    public func encodeStream(on path: UInt8, token: UInt32, packet: Data, filler: Bool = false) throws -> Data {
        if isPQPending {
            throw TsubasaLinkError.notReady
        }
        let (chunks, isShort) = try Self.planned(
            params: streamParams(hdr: FrameCodec.streamHdr),
            shortHdr: streamHdrLen(for: token),
            length: packet.count
        )
        guard chunks.count == 1, !chunks[0].isFrag else {
            throw FrameError.outOfBounds
        }
        saidTokens.add(token)
        let plain: Data
        if isShort {
            plain = FrameCodec.buildStreamShort(token: token, data: packet)
        } else {
            plain = try FrameCodec.buildStream(token: token, data: packet, padTo: chunks[0].padTo)
        }
        if !filler {
            pathSet.noteDataActivity()
        }
        return sealAs(path: path, payload: plain, flags: 0, traffic: true, filler: filler)
    }

    public func encodeStreamBatch(token: UInt32, packets: [Data], fillers: [Bool]? = nil) -> [Data] {
        encodeStreamBatch(on: pathSet.pickSteady(), token: token, packets: packets, fillers: fillers)
    }

    public func encodeStreamBatch(on path: UInt8, token: UInt32, packets: [Data], fillers: [Bool]? = nil) -> [Data] {
        guard !packets.isEmpty, !isPQPending else { return [] }
        let baseParams = streamParams(hdr: FrameCodec.streamHdr)
        let shortHdr = streamHdrLen(for: token)
        let now: ContinuousClock.Instant = .now
        saidTokens.add(token)
        var noted = false
        var out: [Data] = []
        out.reserveCapacity(packets.count)
        for (i, pkt) in packets.enumerated() {
            guard let (chunks, isShort) = try? Self.planned(params: baseParams, shortHdr: shortHdr, length: pkt.count),
                  chunks.count == 1, !chunks[0].isFrag else {
                continue
            }
            let plain: Data
            if isShort {
                plain = FrameCodec.buildStreamShort(token: token, data: pkt)
            } else if let full = try? FrameCodec.buildStream(token: token, data: pkt, padTo: chunks[0].padTo) {
                plain = full
            } else {
                continue
            }
            let isFiller = (fillers != nil && i < fillers!.count) ? fillers![i] : false
            if !isFiller && !noted {
                pathSet.noteDataActivity(now: now)
                noted = true
            }
            out.append(sealAs(path: path, payload: plain, flags: 0, traffic: true, filler: isFiller))
        }
        return out
    }

    public var isSilent: Bool { pathSet.silent() }
    public func allPathsDead() -> Bool { pathSet.silent() }
    public var isAsking: Bool { pathSet.asking(timed: isTimed) }

    public func answerTimeSeconds() -> Double {
        let inbound = inboundLossSnapshot()
        let timed = isTimed
        let retell1 = retellNanos(tries: 1)
        var maxNs: Int64 = 0
        for p in pathSet.openIDs() {
            let (_, w) = pathSet.questionTerms(
                path: Int(p),
                timed: timed,
                retell1Ns: retell1,
                estimators: estimators,
                inboundLosses: inbound
            )
            if w > maxNs { maxNs = w }
        }
        return Double(maxNs) * 1e-9
    }

    public func currentParams() -> SizingParams {
        paramsLock.withLock { $0.params }
    }

    public func enableFEC(maxGen rawMaxGen: Int, redundancy rawRedundancy: Int) {
        var mg = rawMaxGen < 1 ? 8 : min(rawMaxGen, FECConstants.maxGenK)
        if session.hasCapability(TsubasaCrypto.cap312) {
            mg = min(mg, 256)
        }
        let red = max(0, min(rawRedundancy, mg))
        let srcHdr = fecSourceHdr
        let reserve = fecReserve
        paramsLock.withLock { ps in
            ps.fecOn = true
            ps.params.overhead = aroundLocked(ps) + srcHdr
            ps.params.maxWire = ps.baseMaxWire - reserve
        }
        let finalMG = mg
        sendLock.withLock { st in
            st.enc = FECEncoder()
            st.maxGen = finalMG
            st.redundancy = red
        }
        decodeLock.withLock { dst in
            #if os(iOS)
            dst.dec = FECDecoder(maxGens: 64, maxBytes: 4 * 1024 * 1024)
            #else
            dst.dec = FECDecoder(maxGens: 64, maxBytes: 12 * 1024 * 1024)
            #endif
        }
    }

    public func enableHARQ(_ cfg: HARQConfig = HARQConfig()) {
        let hasEnc = sendLock.withLock { st -> Bool in
            guard let enc = st.enc else { return false }
            st.harqOn = true
            st.harq = cfg
            enc.setRetention(gens: Self.harqKeepGens, maxBytes: cfg.keepBytes, maxAge: cfg.deadline * 2)
            st.answered.removeAll()
            st.harqTokens = Self.harqBurst
            return true
        }
        guard hasEnc else { return }
        decodeLock.withLock { dst in
            dst.dec?.setRetention(maxGens: Self.harqKeepGens, maxAge: cfg.deadline, maxBytes: cfg.decodeMaxBytes)
            dst.nacks.removeAll()
        }
    }

    public func enableObfs(overhead: Int) {
        setObfsOverhead(overhead)
    }

    /// Sets the outer obfuscation/shaper overhead in place (replacing any prior value, matching Go `Link.EnableObfs`).
    public func setObfsOverhead(_ overhead: Int) {
        let clamped = max(0, overhead)
        paramsLock.withLock { ps in
            ps.params.overhead += (clamped - ps.obfsOverhead)
            ps.obfsOverhead = clamped
        }
    }

    public func openPaths(_ n: Int) {
        pathSet.openPaths(n)
        if n > 1 {
            wantReports(PathSet.reportEverySeconds)
        }
    }

    public func setWindow(_ win: DropWindow, maxWire: Int) throws {
        let reserve = fecReserve
        let base = try paramsLock.withLock { ps -> Int in
            let b = maxWire > 0 ? maxWire : ps.baseMaxWire
            var np = ps.params
            np.win = win
            np.maxWire = ps.fecOn ? (b - reserve) : b
            try np.validate()
            ps.baseMaxWire = b
            ps.params = np
            return b
        }
        for est in estimators {
            est.sizes(mss: base)
        }
    }

    public func setRedundancy(_ n: Int) {
        sendLock.withLock { st in
            st.redundancy = max(0, min(n, st.maxGen))
        }
    }

    public func setEgressLoss(ppm: Int) {
        sendLock.withLock { st in
            st.egressPPM = ppm
        }
    }

    public func inheritRate(from old: TsubasaLink) {
        var best = CCResume()
        for est in old.estimators {
            if let r = est.retained(), r.bandwidth > best.bandwidth {
                best = r
            }
        }
        if best.bandwidth > 0 {
            steadyEstimator().resume(best)
        }
    }

    // MARK: - Sealing & Metrics

    private func seal(_ payload: Data) -> Data {
        sealOn(path: pathSet.pick(), payload: payload)
    }

    private func sealOn(path: UInt8, payload: Data) -> Data {
        sealWith(path: path, payload: payload, flags: 0, traffic: true)
    }

    func sealWith(path: UInt8, payload: Data, flags: UInt8, traffic: Bool) -> Data {
        sealWithCounter(path: path, payload: payload, flags: flags, traffic: traffic).wire
    }

    func sealWithCounter(path: UInt8, payload: Data, flags: UInt8, traffic: Bool) -> (wire: Data, counter: UInt64) {
        var carries = false
        if let ft = FrameCodec.canonicalType(of: payload) {
            switch ft {
            case .data, .frag, .fecData, .fecRepair, .stream:
                carries = true
            default:
                break
            }
        }
        return sealAsWithCounter(path: path, payload: payload, flags: flags, traffic: traffic, filler: !carries)
    }

    func sealAs(path: UInt8, payload rawPayload: Data, flags: UInt8, traffic: Bool, filler: Bool) -> Data {
        sealAsWithCounter(path: path, payload: rawPayload, flags: flags, traffic: traffic, filler: filler).wire
    }

    func sealAsWithCounter(path: UInt8, payload rawPayload: Data, flags: UInt8, traffic: Bool, filler: Bool) -> (wire: Data, counter: UInt64) {
        let timed = isTimed
        let now: ContinuousClock.Instant = .now
        var pl = rawPayload

        if traffic && !isPQPending {
            let bit = UInt32(1) << UInt32(path)
            if (ctl.owedMask & bit) != 0 || ctl.dueMask != 0 {
                let room = roomBehind(pl.count)
                if room > 0 {
                    let fields = gather(path: path, now: now, room: room, alone: false)
                    if !fields.isEmpty {
                        pl = FrameCodec.joinFields(body: pl, fields: fields)
                    }
                }
            }
        }

        if flags != 0 && !pl.isEmpty {
            pl[pl.startIndex] |= flags
        }
        let (wire, ctr) = session.sealWithCounter(path: path, plaintext: pl)
        let wantsAnswer = (flags & FrameCodec.flagWant) != 0

        if !timed {
            if wantsAnswer {
                pathSet.asked(
                    path: path,
                    now: now,
                    timed: false,
                    retell1Ns: retellNanos(tries: 1),
                    estimators: estimators,
                    inboundLosses: inboundLossSnapshot()
                )
            }
            return (wire, ctr)
        }

        estimators[Int(path)].onSend(ctr: ctr, bytes: wire.count, now: now, filler: filler)
        if traffic {
            pathSet.noteSend(path: path, now: now)
        }
        if wantsAnswer {
            pathSet.asked(
                path: path,
                now: now,
                timed: true,
                retell1Ns: retellNanos(tries: 1),
                estimators: estimators,
                inboundLosses: inboundLossSnapshot()
            )
        }
        return (wire, ctr)
    }

    private func inboundLossSnapshot() -> [(loss: Double, n: Double)] {
        recvLock.withLock { st in
            st.paths.map {
                let (l, n, _) = $0.inbound.loss()
                return (l, n)
            }
        }
    }

    public func hasReceived() -> Bool {
        recvLock.withLock { st in st.paths.contains { $0.pkts > 0 } }
    }

    /// Reports whether any short-timescale work still needs the fast timer.
    /// Includes `isDue || isAsking` so coarse NAT keepalives (`FlagWant`) and
    /// unacknowledged declarations finish promptly, then disarm back to strict **0 Hz**!
    public func hasPendingFastWork() -> Bool {
        let hasSendWork = sendLock.withLock { st -> Bool in
            if let enc = st.enc, enc.pending > 0 { return true }
            return false
        }
        if hasSendWork { return true }

        let hasDecodeWork = decodeLock.withLock { dst -> Bool in
            if !dst.nacks.isEmpty { return true }
            if let dec = dst.dec, !dec.shortfalls(max: 1).isEmpty { return true }
            return false
        }
        if hasDecodeWork { return true }

        return isDue || isAsking
    }

    public func minRTTSeconds() -> Double {
        let active = pathSet.activeIDs()
        var m = 0.0
        for id in active {
            let r = estimators[Int(id)].minRTTSeconds()
            if r > 0 && (m == 0 || r < m) { m = r }
        }
        return m
    }

    public func lastRTTSeconds() -> Double {
        let active = pathSet.activeIDs()
        guard let first = active.first else { return 0 }
        return estimators[Int(first)].lastRTTSeconds()
    }

    public func btlBwBytesPerSec() -> Double {
        var sum = 0.0
        for id in pathSet.activeIDs() {
            sum += estimators[Int(id)].btlBwBytesPerSec()
        }
        return sum
    }

    public func pacingRateBytesPerSec() -> Double {
        var sum = 0.0
        for id in pathSet.activeIDs() {
            let est = estimators[Int(id)]
            if est.minRTTSeconds() <= 0 { return 0 }
            sum += est.pacingRate()
        }
        return sum
    }

    private func slowestRTTSeconds() -> Double {
        var m = 0.0
        for id in pathSet.activeIDs() {
            let r = estimators[Int(id)].minRTTSeconds()
            if r > m { m = r }
        }
        return m
    }

    public func inboundLoss() -> Double { decodeLock.withLock { $0.dec?.loss() ?? 0 } }
    public func inboundLossSample() -> (loss: Double, symbols: Int) { decodeLock.withLock { $0.dec?.lossSample() ?? (0, 0) } }
    public func peerGenerationSize() -> Double { decodeLock.withLock { $0.dec?.sourceK() ?? 0 } }
    public func deliveryStats() -> (delivered: UInt64, recovered: UInt64) { counterLock.withLock { ($0.nDelivered, $0.nRecovered) } }
    public func repairStats() -> (gens: UInt64, sources: UInt64, repairs: UInt64, redundancy: Int, answered: UInt64) {
        sendLock.withLock { ($0.nGensSealed, $0.nSourcesSealed, $0.nRepairsMade, $0.redundancy, $0.nAnswered) }
    }
    public func nackCount() -> UInt64 { counterLock.withLock { $0.nNacks } }

    public func pathsSnapshot() -> [PathStat] {
        let (counts, bytes) = recvLock.withLock { ($0.paths.map(\.pkts), $0.paths.map(\.bytes)) }
        return pathSet.snapshot(estimators: estimators, recvCounts: counts, recvBytes: bytes)
    }

    // MARK: - Encoding

    public func encode(_ app: Data) throws -> [Data] {
        guard app.count <= 0xFFFF else { throw FrameError.outOfBounds }
        if isPQPending {
            throw TsubasaLinkError.notReady
        }
        pathSet.noteDataActivity()
        let ps = paramsLock.withLock { $0 }
        let shortDataHdr = session.hasCapability(TsubasaCrypto.cap312) ? FrameCodec.dataShortHdr : FrameCodec.dataHdr
        let (chunks, useShortData) = try Self.planned(params: ps.params, shortHdr: shortDataHdr, length: app.count)

        let (seq, msgID): (UInt32, UInt16) = sendLock.withLock { st in
            let s = st.sendSeq
            st.sendSeq &+= 1
            var m: UInt16 = 0
            if chunks.count > 1 || (chunks.count == 1 && chunks[0].isFrag) {
                m = st.nextMsgID
                st.nextMsgID &+= 1
            }
            return (s, m)
        }

        var inners: [Data] = []
        inners.reserveCapacity(chunks.count)
        if chunks.count == 1 && !chunks[0].isFrag {
            if useShortData {
                inners.append(FrameCodec.buildDataShort(app, seq: seq))
            } else {
                inners.append(try FrameCodec.buildData(app, seq: seq, padTo: chunks[0].padTo))
            }
        } else {
            let total = UInt16(app.count)
            for c in chunks {
                let slice = app[app.startIndex.advanced(by: c.offset)..<app.startIndex.advanced(by: c.offset + c.length)]
                inners.append(try FrameCodec.buildFrag(
                    msgID: msgID, seq: seq, off: UInt16(c.offset), total: total,
                    data: Data(slice), padTo: c.padTo
                ))
            }
        }

        let finalInners = inners
        if !ps.fecOn {
            return finalInners.map { seal($0) }
        }

        let useShortFEC = (fecSourceHdr == FrameCodec.fecDataShortHdr)
        let plains: [Data] = sendLock.withLock { st in
            guard let enc = st.enc else { return finalInners }
            st.sinceFlush += finalInners.count
            var genLimit = st.maxGen
            if st.wide {
                if st.perFlush >= Self.busyAt {
                    genLimit = max(Self.wideGen, st.maxGen)
                } else if st.rest && enc.pending == 0 {
                    return finalInners
                }
            }
            var out: [Data] = []
            out.reserveCapacity(finalInners.count + 2)
            for f in finalInners {
                let (gen, idx) = enc.addSource(f)
                if useShortFEC {
                    out.append(FrameCodec.buildFecDataShort(gen: gen, idx: UInt8(truncatingIfNeeded: idx), inner: f))
                } else {
                    out.append(FrameCodec.buildFecData(gen: gen, idx: UInt16(idx), inner: f))
                }
                if enc.pending >= genLimit {
                    let items = closeGenLocked(st: &st, enc: enc)
                    for it in items {
                        out.append(buildRepairPlain(it, ps: ps))
                    }
                }
            }
            return out
        }
        return plains.map { seal($0) }
    }

    public func flush() -> [Data] {
        let ps = paramsLock.withLock { $0 }
        guard ps.fecOn else { return [] }
        let plains: [Data] = sendLock.withLock { st in
            st.perFlush += (Double(st.sinceFlush) - st.perFlush) / 4.0
            st.sinceFlush = 0
            guard let enc = st.enc else { return [] }
            if st.harqOn { enc.expire() }
            var out: [Data] = []
            if enc.pending > 0 {
                let items = closeGenLocked(st: &st, enc: enc)
                for it in items {
                    out.append(buildRepairPlain(it, ps: ps))
                }
            }
            return out
        }
        return plains.map { seal($0) }
    }

    /// Seals a keepalive (`0x43 = TypeKeepalive | FlagWant`) that asks for an immediate `FieldReport`.
    public func keepalive() -> Data {
        keepaliveOn(path: pathSet.pick()).wire
    }

    /// Seals a `TypeKeepalive | FlagWant` (`0x43`) specifically on `path` and returns `(wire, packetNumber)`.
    public func keepaliveOn(path: UInt8) -> (wire: Data, number: UInt64) {
        let (wire, ctr) = sealWithCounter(path: path, payload: FrameCodec.buildKeepalive(padTo: 1), flags: FrameCodec.flagWant, traffic: true)
        return (wire, TsubasaPacketHeader.parse(counter: ctr).number)
    }

    /// Sends a `FlagWant` keepalive on every open path.
    public func ask() -> [Data] {
        pathSet.openIDs().map { keepaliveOn(path: $0).wire }
    }

    public static func packetNumber(_ wire: Data) -> UInt64 {
        guard wire.count >= 12 else { return 0 }
        var ctr: UInt64 = 0
        for i in 0..<8 {
            ctr = (ctr << 8) | UInt64(wire[wire.startIndex + 4 + i])
        }
        return TsubasaPacketHeader.parse(counter: ctr).number
    }

    /// Emits active `FlagWant` failover questions and (when busy) standby path probes.
    public func pathProbes() -> [Data] {
        let (askPaths, probePaths) = pathSet.dueProbes(
            timed: isTimed,
            retell1Ns: retellNanos(tries: 1),
            estimators: estimators,
            inboundLosses: inboundLossSnapshot()
        )
        if askPaths.isEmpty && probePaths.isEmpty { return [] }
        var out: [Data] = []
        out.reserveCapacity(askPaths.count + probePaths.count)
        for p in askPaths {
            out.append(keepaliveOn(path: p).wire)
        }
        if !probePaths.isEmpty {
            let ka = FrameCodec.buildKeepalive(padTo: 1)
            for p in probePaths {
                out.append(sealOn(path: p, payload: ka))
            }
        }
        return out
    }

    // MARK: - Declaration Helpers (return nil if unchanged, else standalone TypeNone datagram)

    public func encodeFecCfg(redundancy: Int, lossPPM: Int) -> Data? {
        guard askFEC(redundancy: redundancy, lossPPM: lossPPM, flags: 0) else { return nil }
        return tellOn(path: pathSet.pick())
    }

    public func encodeFecWide(redundancy: Int, lossPPM: Int) -> Data? {
        guard askFEC(redundancy: redundancy, lossPPM: lossPPM, flags: FrameCodec.fecCfgWide) else { return nil }
        return tellOn(path: pathSet.pick())
    }

    public func encodeFecRest(redundancy: Int) -> Data? {
        guard askFEC(redundancy: redundancy, lossPPM: 0, flags: FrameCodec.fecCfgRest) else { return nil }
        return tellOn(path: pathSet.pick())
    }

    public func encodeFecKeep(least: Int, wide: Bool = false) -> Data? {
        var flags = FrameCodec.fecCfgKeep
        if wide { flags |= FrameCodec.fecCfgWide }
        guard askFEC(redundancy: least, lossPPM: 0, flags: flags) else { return nil }
        return tellOn(path: pathSet.pick())
    }

    public func encodeShapeCfg(win: DropWindow, maxWire: Int) -> Data? {
        guard askShape(win: win, maxWire: maxWire) else { return nil }
        return tellOn(path: pathSet.pick())
    }

    public func encodePortsAsk(carry: Int) -> Data? {
        guard sayCarry(carry) else { return nil }
        return tellOn(path: pathSet.pick())
    }

    public func encodeProbeReq(gen: UInt32, specs: [ProbeSpec]) throws -> Data {
        seal(try FrameCodec.buildProbeReq(gen: gen, specs: specs))
    }

    public func encodeProbe(gen: UInt32, targetWire: Int) -> Data? {
        let tw = min(0xFFFF, targetWire)
        let ps = paramsLock.withLock { $0 }
        let plain = tw - aroundLocked(ps)
        guard plain >= 0 else { return nil }
        // Exact wire size probe: nothing rides behind it (`traffic: false`).
        return sealWith(path: pathSet.pick(), payload: FrameCodec.buildProbe(gen: gen, size: UInt16(tw), padTo: plain), flags: 0, traffic: false)
    }

    public func answerNack(_ entries: [NackEntry]) -> [Data] {
        let ps = paramsLock.withLock { $0 }
        let plains: [Data] = sendLock.withLock { st in
            guard st.harqOn, let enc = st.enc else { return [] }
            let spare = st.egressPPM >= Self.harqSparePPM ? 1 : 0
            var out: [Data] = []
            for e in entries {
                if Int(e.tryNum) < (st.answered[e.gen] ?? 0) { continue }
                guard let k = enc.keptSourceCount(for: e.gen) else { continue }
                var n = k - Int(e.have) + spare
                if e.tryNum > 0 { n += 1 }
                if n < 1 { n = 1 }
                let budget = Int(st.harqTokens)
                if n > budget { n = budget }
                if n <= 0 { break }
                let (metas, coded) = enc.moreRepairs(gen: e.gen, count: n)
                if metas.isEmpty { continue }
                st.answered[e.gen] = Int(e.tryNum) + 1
                st.harqTokens -= Double(metas.count)
                st.nAnswered &+= UInt64(metas.count)
                for (i, m) in metas.enumerated() {
                    out.append(buildRepairPlain(RepairItem(gen: m.gen, k: m.k, e: m.e, seed: m.seed, r: m.r, coded: coded[i]), ps: ps))
                }
            }
            if st.answered.count > Self.harqKeepGens {
                st.answered = st.answered.filter { enc.keptSourceCount(for: $0.key) != nil }
            }
            return out
        }
        return plains.map { seal($0) }
    }

    public func nackScan() -> [Data] {
        let (harqOn, settleSec, tries) = sendLock.withLock { ($0.harqOn, durationSeconds($0.harq.settle), $0.harq.tries) }
        let peerHARQ = counterLock.withLock { $0.peerHARQ }
        guard harqOn && peerHARQ else { return [] }

        let now: ContinuousClock.Instant = .now
        let waitSec = max(durationSeconds(Self.harqMinWait), 2.0 * slowestRTTSeconds())

        let entries: [NackEntry] = decodeLock.withLock { dst in
            guard let dec = dst.dec else { return [] }
            dec.expire()
            let short = dec.shortfalls(max: Self.nackScanMax)
            let (newest, _) = dec.newestGen()
            var live = Set<UInt32>()
            live.reserveCapacity(short.count)
            var list: [NackEntry] = []

            for s in short {
                live.insert(s.gen)
                if (newest &- s.gen) < 2 && (s.unseen || s.idle < settleSec) { continue }
                var st = dst.nacks[s.gen] ?? NackState()
                if st.sent == 1 && (now - st.last) < Self.harqCopyGap {
                    continue
                } else if st.sent >= 2 && durationSeconds(now - st.last) < waitSec {
                    continue
                } else if st.sent >= 2 {
                    st.tryNum += 1
                    st.sent = 0
                }
                if st.tryNum >= tries {
                    dst.nacks[s.gen] = st
                    continue
                }
                list.append(NackEntry(
                    gen: s.gen,
                    have: UInt16(max(0, min(0xFFFF, s.have))),
                    tryNum: UInt8(st.tryNum)
                ))
                st.sent += 1
                st.last = now
                dst.nacks[s.gen] = st
            }
            for g in Array(dst.nacks.keys) where !live.contains(g) {
                dst.nacks.removeValue(forKey: g)
            }
            return list
        }

        guard !entries.isEmpty else { return [] }
        counterLock.withLock { $0.nNacks &+= UInt64(entries.count) }

        let ps = paramsLock.withLock { $0 }
        var out: [Data] = []
        var idx = 0
        while idx < entries.count {
            let end = min(idx + Self.nackPerFrame, entries.count)
            let batch = Array(entries[idx..<end])
            if let sealed = sealNack(batch, ps: ps) {
                out.append(sealed)
            }
            idx = end
        }
        return out
    }

    // MARK: - Decoding (Wire v2)

    private func expand(_ f: inout ParsedFrame) -> Bool {
        guard f.isShort else { return true }
        func near(_ at: UInt32, _ last: UInt32, bits: Int) -> UInt32 {
            let shift = 32 - bits
            let diff = Int32(bitPattern: (last &- at) << shift) >> shift
            return at &+ UInt32(bitPattern: diff)
        }
        switch f.type {
        case .stream:
            guard let fullTok = saidTokens.ending(UInt8(truncatingIfNeeded: f.token)) else {
                return false
            }
            f.token = fullTok
        case .data:
            let cur = counterLock.withLock { UInt32(truncatingIfNeeded: $0.peerSent) }
            f.seq = near(cur, f.seq, bits: 24)
        case .fecData, .fecRepair:
            let newest = decodeLock.withLock { $0.dec?.newestGen().0 ?? 0 }
            f.fecGen = near(newest, f.fecGen, bits: 16)
            f.fecSeed = FECEncoder.repairSeed(gen: f.fecGen, r: Int(f.fecIdx))
        default:
            break
        }
        return true
    }

    private func notePeerSent(_ seq: UInt32) {
        counterLock.withLock { c in
            let now = c.peerSent
            let delta = Int64(Int32(bitPattern: (seq &+ 1) &- UInt32(truncatingIfNeeded: now)))
            if delta > 0 {
                c.peerSent = now &+ UInt64(delta)
            }
        }
    }

    public func decode(_ wire: Data) throws -> [LinkEvent] {
        let (plain, pk) = try session.openPacket(wire)
        let (body, fields, want) = try FrameCodec.splitFields(plain)
        var parsed = try? FrameCodec.parse(body)
        if var p = parsed {
            if expand(&p) {
                parsed = p
                if p.type == .stream {
                    heardTokens.add(p.token)
                    counterLock.withLock { $0.lastStreamRecvPath = pk.path }
                }
            } else {
                parsed = nil
            }
        }
        if let pq {
            let isKEM = (parsed?.type == .kem)
            if isKEM != !pk.upgraded {
                throw TsubasaLinkError.firstKeys
            }
            if isKEM, let frame = parsed {
                let reply = pqHandle(frame, pq: pq)
                if !reply.isEmpty {
                    return [.reply(reply)]
                }
                return []
            }
            pq.confirm()
        }
        let now: ContinuousClock.Instant = .now

        do {
            let ctr = pk.counter
            var isTraffic = false
            if let f = parsed {
                switch f.type {
                case .data, .frag, .fecData, .fecRepair, .stream:
                    isTraffic = true
                default:
                    break
                }
            }
            let watched = pathSet.isWatched
            let everyNs = ctl.everyNanos
            let hasParsed = (parsed != nil)
            let isTypeNone = (parsed?.type == FrameType.none)
            let traffic = isTraffic

            recvLock.withLock { st in
                let idx = Int(pk.path)
                var ahead: UInt64 = 0
                if st.paths[idx].pkts == 0 || ctr > st.paths[idx].high {
                    if st.paths[idx].pkts == 0 {
                        ahead = 1
                    } else {
                        let newNum = TsubasaPacketHeader.parse(counter: ctr).number
                        let oldNum = TsubasaPacketHeader.parse(counter: st.paths[idx].high).number
                        ahead = newNum >= oldNum ? (newNum - oldNum) : 0
                    }
                    st.paths[idx].high = ctr
                    st.paths[idx].highAt = now
                }
                st.paths[idx].pkts &+= 1
                st.paths[idx].bytes &+= UInt64(wire.count)

                // TypeNone (0x00) NEVER triggers periodic FieldReports (avoids idle ping-pong!).
                let periodicDue: Bool
                if everyNs > 0 && hasParsed && !isTypeNone {
                    if let lastTold = st.paths[idx].toldAt {
                        periodicDue = durationNanos(now - lastTold) >= everyNs
                    } else {
                        periodicDue = true
                    }
                } else {
                    periodicDue = false
                }
                if want || periodicDue {
                    ctl.orOwed(UInt32(1) << UInt32(pk.path))
                }

                let highNum = TsubasaPacketHeader.parse(counter: st.paths[idx].high).number
                st.paths[idx].inbound.add(sent: highNum, recv: st.paths[idx].pkts, now: now)

                if watched {
                    if traffic {
                        st.paths[idx].dataAt = now
                    }
                    if let dAt = st.paths[idx].dataAt, durationSeconds(now - dAt) < PathSet.busyForSeconds {
                        st.useGot &+= 1
                        st.useOf &+= ahead
                    }
                }
            }
            if pathSet.pathHeard(pk.path) {
                wantReports(PathSet.reportEverySeconds)
            }
            if isTraffic && watched {
                pathSet.noteDataActivity(now: now)
            }
        }

        guard let frame = parsed else {
            throw FrameError.unknownType(body.first ?? 0)
        }

        var evs = route(frame)
        if !fields.isEmpty || want {
            let wake = frame.type != .stream
            let (more, fresh, repeatDecl) = told(fields: fields, path: pk.path, now: .now, wake: wake)
            evs.append(contentsOf: more)
            if want || fresh || (repeatDecl && frame.type == .none) {
                evs.append(.answer(path: pk.path))
            }
        }
        return evs
    }

    private func route(_ f: ParsedFrame) -> [LinkEvent] {
        switch f.type {
        case .none:
            return []
        case .data, .frag:
            let evs = decodeLock.withLock { routeDataLocked(f, dst: &$0) }
            countDelivered(evs, reconstructed: false)
            return evs
        case .probeReq:
            return [.probeReq(gen: f.gen, specs: f.specs)]
        case .probe:
            return [.probe(gen: f.gen, size: Int(f.probeSize))]
        case .nack:
            return [.nack(entries: f.nacks)]
        case .keepalive:
            return [.keepalive(token: f.keep == FrameCodec.keepMoved ? f.token : 0)]
        case .stream:
            return [.stream(token: f.token, data: f.data)]
        case .kem:
            return []
        case .fecData:
            let results: [(events: [LinkEvent], reconstructed: Bool)] = decodeLock.withLock { dst in
                guard let dec = dst.dec else {
                    return [(routeInnerLocked(f.data, dst: &dst), false)]
                }
                guard Int(f.fecIdx) < FECConstants.maxGenK else { return [] }
                counterLock.withLock { $0.symbolsIn &+= 1 }
                let recs = dec.addSource(gen: f.fecGen, idx: Int(f.fecIdx), payload: f.data)
                return recs.map { (routeInnerLocked($0.payload, dst: &dst), $0.reconstructed) }
            }
            var out: [LinkEvent] = []
            for r in results {
                countDelivered(r.events, reconstructed: r.reconstructed)
                out.append(contentsOf: r.events)
            }
            return out
        case .fecRepair:
            let results: [(events: [LinkEvent], reconstructed: Bool)] = decodeLock.withLock { dst in
                guard let dec = dst.dec, Int(f.fecK) <= FECConstants.maxGenK else { return [] }
                counterLock.withLock { $0.symbolsIn &+= 1 }
                let meta = RepairMeta(gen: f.fecGen, k: f.fecK, e: f.fecE, seed: f.fecSeed)
                let recs = dec.addRepair(meta, coded: f.data)
                return recs.map { (routeInnerLocked($0.payload, dst: &dst), $0.reconstructed) }
            }
            var out: [LinkEvent] = []
            for r in results {
                countDelivered(r.events, reconstructed: r.reconstructed)
                out.append(contentsOf: r.events)
            }
            return out
        case .streamShort, .dataShort, .fecDataShort, .fecRepairShort:
            return []
        }
    }

    private func routeDataLocked(_ f: ParsedFrame, dst: inout DecodeState) -> [LinkEvent] {
        switch f.type {
        case .data:
            return [.data(payload: f.data, seq: f.seq, ordered: true)]
        case .frag:
            if let msg = dst.reassembler.push(f) {
                return [.data(payload: msg, seq: f.seq, ordered: true)]
            }
            return []
        default:
            return []
        }
    }

    private func routeInnerLocked(_ inner: Data, dst: inout DecodeState) -> [LinkEvent] {
        guard var f = try? FrameCodec.parse(inner), expand(&f) else { return [] }
        return routeDataLocked(f, dst: &dst)
    }

    private func countDelivered(_ evs: [LinkEvent], reconstructed: Bool) {
        if reconstructed {
            counterLock.withLock { $0.nRebuilt &+= 1 }
        }
        var dataCount: UInt64 = 0
        for ev in evs {
            if case .data(_, let seq, _) = ev {
                notePeerSent(seq)
                dataCount &+= 1
            }
        }
        let deliveredDelta = dataCount
        guard deliveredDelta > 0 else { return }
        counterLock.withLock { c in
            c.nDelivered &+= deliveredDelta
            if reconstructed { c.nRecovered &+= deliveredDelta }
        }
    }

    // MARK: - FEC / HARQ Internals

    private func closeGenLocked(st: inout SendState, enc: FECEncoder) -> [RepairItem] {
        let k = enc.pending
        let (metas, coded) = enc.seal(repairs: st.redundancy)
        if st.harqOn {
            st.harqTokens = min(Self.harqBurst, st.harqTokens + st.harq.share * Double(k))
        }
        guard !metas.isEmpty else { return [] }
        st.nGensSealed &+= 1
        st.nSourcesSealed &+= UInt64(k)
        st.nRepairsMade &+= UInt64(metas.count)
        var items: [RepairItem] = []
        items.reserveCapacity(metas.count)
        for (i, m) in metas.enumerated() {
            items.append(RepairItem(gen: m.gen, k: m.k, e: m.e, seed: m.seed, r: m.r, coded: coded[i]))
        }
        return items
    }

    private func buildRepairPlain(_ it: RepairItem, ps: ParamsState) -> Data {
        let rp = SizingParams(
            overhead: aroundLocked(ps),
            dataHdr: FrameCodec.fecRepairHdr,
            fragHdr: FrameCodec.fecRepairHdr,
            maxWire: ps.baseMaxWire,
            win: ps.params.win,
            policy: .padUp
        )
        let shortHdr = it.r <= 255 ? fecRepairHdr : FrameCodec.fecRepairHdr
        if let (plan, isShort) = try? Self.planned(params: rp, shortHdr: shortHdr, length: Int(it.e)) {
            if isShort {
                return FrameCodec.buildFecRepairShort(gen: it.gen, k: it.k, idx: UInt8(it.r), coded: it.coded)
            }
            let padTo = plan.count == 1 ? plan[0].padTo : (FrameCodec.fecRepairHdr + Int(it.e))
            return FrameCodec.buildFecRepair(gen: it.gen, k: it.k, e: it.e, seed: it.seed, coded: it.coded, padTo: padTo)
        }
        return FrameCodec.buildFecRepair(gen: it.gen, k: it.k, e: it.e, seed: it.seed, coded: it.coded, padTo: FrameCodec.fecRepairHdr + Int(it.e))
    }

    private func sealNack(_ entries: [NackEntry], ps: ParamsState) -> Data? {
        let payload = FrameCodec.nackEntryLen * entries.count
        let rp = SizingParams(
            overhead: aroundLocked(ps),
            dataHdr: FrameCodec.nackHdr,
            fragHdr: FrameCodec.nackHdr,
            maxWire: ps.baseMaxWire,
            win: ps.params.win,
            policy: .padUp
        )
        var padTo = FrameCodec.nackHdr + payload
        if let plan = try? rp.plan(appLength: payload), plan.count == 1 {
            padTo = plan[0].padTo
        }
        guard let pl = try? FrameCodec.buildNack(entries, padTo: padTo) else { return nil }
        return seal(pl)
    }

    static func lossPPMToQ16(_ ppm: Int) -> UInt16 {
        if ppm <= 0 { return 0 }
        if ppm >= 1_000_000 { return 0xFFFF }
        return UInt16((Int64(ppm) * 0xFFFF + 500_000) / 1_000_000)
    }

    static func lossQ16ToPPM(_ q: UInt16) -> Int {
        Int((Int64(q) * 1_000_000 + 0x7FFF) / 0xFFFF)
    }

    private func durationSeconds(_ d: Duration) -> Double {
        let (s, a) = d.components
        return Double(s) + Double(a) * 1e-18
    }
}
