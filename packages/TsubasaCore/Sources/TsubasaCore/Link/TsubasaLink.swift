import Foundation
import os

public enum LinkEvent: Sendable {
    case data(payload: Data, seq: UInt32, ordered: Bool)
    case stream(token: UInt32, data: Data)
    case probeReq(gen: UInt32, specs: [ProbeSpec])
    case probe(gen: UInt32, size: Int)
    case shapeCfg(win: DropWindow, maxWire: Int)
    case fecCfg(redundancy: Int, lossPPM: Int)
    case nack(entries: [NackEntry])
    case ack(path: UInt8, number: UInt64)
    case keepalive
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

/// Binds sizing, inner framing, FEC + HARQ, multi-path RTT/loss tracking, and AEAD session
/// into one thread-safe protocol link, matching `tsubasa/link/link.go`.
public final class TsubasaLink: @unchecked Sendable {
    private static let fecMTUReserve = (FrameCodec.fecRepairHdr - FrameCodec.fecDataHdr) + FECConstants.symOverhead // 8
    private static let embedLossThresholdPPM = 3000 // 0.3%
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

    private struct RepairItem {
        let gen: UInt32
        let k: UInt16
        let e: UInt16
        let seed: UInt32
        let coded: Data
    }

    private struct NackState {
        var tryNum: Int = 0
        var sent: Int = 0
        var last: ContinuousClock.Instant = .now
    }

    private struct PathRecv {
        var high: UInt64 = 0
        var highAt: ContinuousClock.Instant = .now
        var dataAt: ContinuousClock.Instant? = nil
        var pkts: UInt64 = 0
        var bytes: UInt64 = 0
        var owed: Bool = false
    }

    private struct RecvState {
        var paths: [PathRecv] = [PathRecv](repeating: PathRecv(), count: TsubasaCrypto.maxPaths)
        var useGot: UInt64 = 0
        var useOf: UInt64 = 0
    }

    private struct ParamsState {
        var params: SizingParams
        var baseMaxWire: Int
        var fecOn: Bool = false
        var obfsOverhead: Int = 0
    }

    private struct SendState {
        var nextMsgID: UInt16 = 0
        var sendSeq: UInt32 = 0
        var enc: FECEncoder?
        var maxGen: Int = 16
        var redundancy: Int = 1
        var pendingRepairs: [RepairItem] = []
        var embedFEC: Bool = false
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

    private struct DecodeState {
        let reassembler = Reassembler()
        var dec: FECDecoder?
        var nacks: [UInt32: NackState] = [:]
    }

    private struct Counters {
        var acksOn: Bool = false
        var peerHARQ: Bool = false
        var nDelivered: UInt64 = 0
        var nRecovered: UInt64 = 0
        var nNacks: UInt64 = 0
    }

    public let session: TsubasaSession
    private let epoch: ContinuousClock.Instant = .now
    private let estimators: [PathEstimator]
    private let pathSet = PathSet()

    private let paramsLock: OSAllocatedUnfairLock<ParamsState>
    private let sendLock = OSAllocatedUnfairLock(initialState: SendState())
    private let decodeLock = OSAllocatedUnfairLock(initialState: DecodeState())
    private let recvLock = OSAllocatedUnfairLock(initialState: RecvState())
    private let counterLock = OSAllocatedUnfairLock(initialState: Counters())

    public init(
        session: TsubasaSession,
        win: DropWindow = DropWindow(),
        maxWire: Int = 1360,
        policy: SizingPolicy = .auto
    ) throws {
        let p = SizingParams(
            overhead: TsubasaCrypto.overhead,
            dataHdr: FrameCodec.dataHdr,
            fragHdr: FrameCodec.fragHdr,
            maxWire: maxWire,
            win: win,
            policy: policy
        )
        try p.validate()
        self.session = session
        self.estimators = (0..<TsubasaCrypto.maxPaths).map { _ in PathEstimator() }
        self.paramsLock = OSAllocatedUnfairLock(initialState: ParamsState(params: p, baseMaxWire: maxWire))
    }

    public var id: UInt32 { session.id }

    public var isMultipath: Bool { pathSet.isMultipath }

    public func hasCapability(_ cap: UInt64) -> Bool {
        session.hasCapability(cap)
    }

    public func peerAnnounced(_ cap: UInt64) -> Bool {
        session.peerAnnounced(cap)
    }

    /// Returns `(got, of)` datagrams received from the peer. On multi-path sessions,
    /// counts strictly paths that have carried real traffic within `PathSet.busyForSeconds`
    /// so keepalive losses on unused standby paths never pollute `StreamConn` `fSeen` or FEC (`link.go:685-690`).
    public func arrived() -> (got: UInt64, of: UInt64) {
        if pathSet.isMultipath {
            return recvLock.withLock { ($0.useGot, $0.useOf) }
        }
        return session.arrived()
    }

    public var isResting: Bool {
        sendLock.withLock { $0.rest }
    }

    private func streamParams() -> SizingParams {
        paramsLock.withLock { ps in
            var p = ps.params
            p.maxWire = ps.baseMaxWire
            p.overhead = TsubasaCrypto.overhead + ps.obfsOverhead
            p.dataHdr = FrameCodec.streamHdr
            return p
        }
    }

    public func maxStreamPayload() -> Int {
        let p = streamParams()
        var top = p.maxWire
        if p.win.isActive && p.win.hi >= top {
            top = p.win.lo - 1
        }
        return max(0, top - p.overhead - FrameCodec.streamHdr)
    }

    /// Seals a stream-layer packet onto the steady single path, bypassing FEC/reordering
    /// while respecting the calibrated forbidden drop-window.
    public func encodeStream(token: UInt32, packet: Data) throws -> Data {
        let p = streamParams()
        let chunks = try p.plan(appLength: packet.count)
        guard chunks.count == 1, !chunks[0].isFrag else {
            throw FrameError.outOfBounds
        }
        let plain = try FrameCodec.buildStream(token: token, data: packet, padTo: chunks[0].padTo)
        pathSet.noteDataActivity()
        return sealOn(path: pathSet.pickSteady(), payload: plain)
    }

    /// Seals a stream-layer packet pinned onto `path` when valid, open, and not dead,
    /// falling back to `pickSteady()` otherwise. Enables zero-reordering per-flow multi-path sharding.
    public func encodeStreamOn(path: UInt8, token: UInt32, packet: Data) throws -> Data {
        let p = streamParams()
        let chunks = try p.plan(appLength: packet.count)
        guard chunks.count == 1, !chunks[0].isFrag else {
            throw FrameError.outOfBounds
        }
        let plain = try FrameCodec.buildStream(token: token, data: packet, padTo: chunks[0].padTo)
        let now: ContinuousClock.Instant = .now
        pathSet.noteDataActivity(now: now)
        let resolved = pathSet.resolveStreamPath(path, now: now)
        return sealOn(path: resolved, payload: plain)
    }

    /// Seals a batch of stream-layer packets onto `path` (falling back to `pickSteady()` if dead),
    /// resolving `streamParams()` and path state once for the entire batch.
    public func encodeStreamBatchOn(path: UInt8, token: UInt32, packets: [Data]) -> [Data] {
        guard !packets.isEmpty else { return [] }
        let p = streamParams()
        let now: ContinuousClock.Instant = .now
        pathSet.noteDataActivity(now: now)
        let resolved = pathSet.resolveStreamPath(path, now: now)
        var out: [Data] = []
        out.reserveCapacity(packets.count)
        for pkt in packets {
            guard let chunks = try? p.plan(appLength: pkt.count),
                  chunks.count == 1, !chunks[0].isFrag,
                  let plain = try? FrameCodec.buildStream(token: token, data: pkt, padTo: chunks[0].padTo) else {
                continue
            }
            out.append(sealOn(path: resolved, payload: plain))
        }
        return out
    }

    public func allPathsDead() -> Bool {
        pathSet.allPathsDead()
    }

    public func currentParams() -> SizingParams {
        paramsLock.withLock { $0.params }
    }

    public func enableFEC(maxGen rawMaxGen: Int, redundancy rawRedundancy: Int) {
        let mg = rawMaxGen < 1 ? 8 : min(rawMaxGen, FECConstants.maxGenK)
        let red = max(0, min(rawRedundancy, mg))
        paramsLock.withLock { ps in
            ps.fecOn = true
            ps.params.overhead = TsubasaCrypto.overhead + FrameCodec.fecDataHdr + ps.obfsOverhead
            ps.params.maxWire = ps.baseMaxWire - Self.fecMTUReserve
        }
        sendLock.withLock { st in
            st.enc = FECEncoder()
            st.maxGen = mg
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
        paramsLock.withLock { ps in
            ps.obfsOverhead = overhead
            ps.params.overhead += overhead
        }
    }

    public func openPaths(_ n: Int) {
        pathSet.openPaths(n)
        if n > 1 {
            enableAcks()
        }
    }

    public func enableAcks() {
        counterLock.withLock { $0.acksOn = true }
    }

    public func setWindow(_ win: DropWindow, maxWire: Int) throws {
        try paramsLock.withLock { ps in
            let base = maxWire > 0 ? maxWire : ps.baseMaxWire
            var np = ps.params
            np.win = win
            np.maxWire = ps.fecOn ? (base - Self.fecMTUReserve) : base
            try np.validate()
            ps.baseMaxWire = base
            ps.params = np
        }
    }

    public func setRedundancy(_ n: Int) {
        sendLock.withLock { st in
            st.redundancy = max(0, min(n, st.maxGen))
        }
    }

    public func setEgressLoss(ppm: Int) {
        sendLock.withLock { st in
            st.embedFEC = ppm > Self.embedLossThresholdPPM
            st.egressPPM = ppm
        }
    }

    // MARK: - Sealing & Metrics

    private func seal(_ payload: Data) -> Data {
        sealOn(path: pathSet.pick(), payload: payload)
    }

    private func sealOn(path: UInt8, payload: Data) -> Data {
        let wire = session.seal(path: path, plaintext: payload)
        let now: ContinuousClock.Instant = .now
        var ctr: UInt64 = 0
        for i in 0..<8 {
            ctr = (ctr << 8) | UInt64(wire[wire.startIndex + 4 + i])
        }
        estimators[Int(path)].onSend(ctr: ctr, bytes: wire.count, now: now)
        if let first = payload.first, first != FrameType.ack.rawValue {
            let isData = first != FrameType.keepalive.rawValue
            pathSet.noteSend(path: path, isData: isData, now: now)
        }
        return wire
    }

    public func hasReceived() -> Bool {
        recvLock.withLock { st in
            st.paths.contains { $0.pkts > 0 }
        }
    }

    /// Reports whether any path currently owes an ACK back to the peer.
    public func hasOwedAcks() -> Bool {
        guard counterLock.withLock({ $0.acksOn }) else { return false }
        return recvLock.withLock { st in
            st.paths.contains { $0.owed }
        }
    }

    /// Reports whether any short-timescale work (partial FEC generation, pending embedded
    /// repairs, active HARQ shortfalls/NACKs, or owed ACKs) still needs the 25ms fast timer.
    public func hasPendingFastWork() -> Bool {
        let hasSendWork = sendLock.withLock { st -> Bool in
            if let enc = st.enc, enc.pending > 0 { return true }
            return !st.pendingRepairs.isEmpty
        }
        if hasSendWork { return true }

        let hasDecodeWork = decodeLock.withLock { dst -> Bool in
            if !dst.nacks.isEmpty { return true }
            if let dec = dst.dec, !dec.shortfalls(max: 1).isEmpty { return true }
            return false
        }
        if hasDecodeWork { return true }

        return hasOwedAcks()
    }

    public func minRTTSeconds() -> Double {
        let active = pathSet.activeIDs()
        var m = 0.0
        for id in active {
            let r = estimators[Int(id)].minRTTSeconds()
            if r > 0 && (m == 0 || r < m) {
                m = r
            }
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

    private func slowestRTTSeconds() -> Double {
        var m = 0.0
        for id in pathSet.activeIDs() {
            let r = estimators[Int(id)].minRTTSeconds()
            if r > m { m = r }
        }
        return m
    }

    public func inboundLoss() -> Double {
        decodeLock.withLock { $0.dec?.loss() ?? 0 }
    }

    public func inboundLossSample() -> (loss: Double, symbols: Int) {
        decodeLock.withLock { $0.dec?.lossSample() ?? (0, 0) }
    }

    public func peerGenerationSize() -> Double {
        decodeLock.withLock { $0.dec?.sourceK() ?? 0 }
    }

    public func deliveryStats() -> (delivered: UInt64, recovered: UInt64) {
        counterLock.withLock { ($0.nDelivered, $0.nRecovered) }
    }

    public func repairStats() -> (gens: UInt64, sources: UInt64, repairs: UInt64, redundancy: Int, answered: UInt64) {
        sendLock.withLock { ($0.nGensSealed, $0.nSourcesSealed, $0.nRepairsMade, $0.redundancy, $0.nAnswered) }
    }

    public func nackCount() -> UInt64 {
        counterLock.withLock { $0.nNacks }
    }

    public func pathsSnapshot() -> [PathStat] {
        let recvCounts = recvLock.withLock { $0.paths.map { $0.pkts } }
        return pathSet.snapshot(estimators: estimators, recvCounts: recvCounts)
    }

    // MARK: - Encoding

    public func encode(_ app: Data) throws -> [Data] {
        guard app.count <= 0xFFFF else {
            throw FrameError.outOfBounds
        }
        pathSet.noteDataActivity()
        let ps = paramsLock.withLock { $0 }
        let chunks = try ps.params.plan(appLength: app.count)

        let seq: UInt32
        let msgID: UInt16
        (seq, msgID) = sendLock.withLock { st in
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
            inners.append(try FrameCodec.buildData(app, seq: seq, padTo: chunks[0].padTo))
        } else {
            let total = UInt16(app.count)
            for c in chunks {
                let slice = app[app.startIndex.advanced(by: c.offset)..<app.startIndex.advanced(by: c.offset + c.length)]
                inners.append(try FrameCodec.buildFrag(
                    msgID: msgID,
                    seq: seq,
                    off: UInt16(c.offset),
                    total: total,
                    data: Data(slice),
                    padTo: c.padTo
                ))
            }
        }

        let finalInners = inners
        if !ps.fecOn {
            return finalInners.map { seal($0) }
        }

        let (plains, bypassFEC): ([Data], Bool) = sendLock.withLock { st in
            guard let enc = st.enc else {
                return (finalInners, true)
            }
            st.sinceFlush += finalInners.count
            var genLimit = st.maxGen
            if st.wide {
                if st.perFlush >= Self.busyAt {
                    genLimit = max(Self.wideGen, st.maxGen)
                } else if st.rest && enc.pending == 0 {
                    return (finalInners, true)
                }
            }
            var out: [Data] = []
            out.reserveCapacity(finalInners.count + 1)
            for f in finalInners {
                let (gen, idx) = enc.addSource(f)
                if let embedded = tryEmbedPlainLocked(
                    st: &st,
                    gen: gen,
                    idx: UInt16(idx),
                    inner: f,
                    ps: ps
                ) {
                    out.append(embedded)
                } else {
                    out.append(FrameCodec.buildFecData(gen: gen, idx: UInt16(idx), inner: f))
                }
                if enc.pending >= genLimit {
                    let items = closeGenLocked(st: &st, enc: enc)
                    out.append(contentsOf: dispatchRepairPlainsLocked(st: &st, items: items, ps: ps))
                }
            }
            return (out, false)
        }
        if bypassFEC {
            return plains.map { seal($0) }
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
            if st.harqOn {
                enc.expire()
            }
            var out: [Data] = []
            if enc.pending > 0 {
                let items = closeGenLocked(st: &st, enc: enc)
                out.append(contentsOf: dispatchRepairPlainsLocked(st: &st, items: items, ps: ps))
            }
            for it in st.pendingRepairs {
                out.append(buildRepairPlain(it, ps: ps))
            }
            st.pendingRepairs.removeAll(keepingCapacity: true)
            return out
        }
        return plains.map { seal($0) }
    }

    public func keepalive() -> Data {
        seal(FrameCodec.buildKeepalive(padTo: 1))
    }

    /// Seals a 1-byte keepalive specifically on `path` and returns `(wire, packetNumber)`
    /// for post-handshake DPI/firewall survival verification (e.g. 5-packet UDP blackholes).
    public func keepaliveOn(path: UInt8) -> (wire: Data, number: UInt64) {
        let wire = sealOn(path: path, payload: FrameCodec.buildKeepalive(padTo: 1))
        return (wire, Self.packetNumber(wire))
    }

    public static func packetNumber(_ wire: Data) -> UInt64 {
        guard wire.count >= 12 else { return 0 }
        var ctr: UInt64 = 0
        for i in 0..<8 {
            ctr = (ctr << 8) | UInt64(wire[wire.startIndex + 4 + i])
        }
        return TsubasaPacketHeader.parse(counter: ctr).number
    }

    public func encodeAcks() -> [Data] {
        let enabled = counterLock.withLock { $0.acksOn }
        guard enabled else { return [] }
        let now: ContinuousClock.Instant = .now
        let acks: [AckPayload] = recvLock.withLock { st in
            var list: [AckPayload] = []
            for i in 0..<st.paths.count where st.paths[i].owed {
                st.paths[i].owed = false
                let recvAt = max(0, durationSeconds(st.paths[i].highAt - epoch) * 1_000_000.0)
                let hold = max(0, min(Double(UInt32.max), durationSeconds(now - st.paths[i].highAt) * 1_000_000.0))
                list.append(AckPayload(
                    path: UInt8(i),
                    ctr: st.paths[i].high,
                    packets: st.paths[i].pkts,
                    bytes: st.paths[i].bytes,
                    recvAtMicros: UInt64(recvAt),
                    holdMicros: UInt32(hold)
                ))
            }
            return list
        }
        return acks.map { sealOn(path: $0.path, payload: FrameCodec.buildAck($0)) }
    }

    public func pathProbes() -> [Data] {
        let due = pathSet.dueProbes(estimators: estimators)
        guard !due.isEmpty else { return [] }
        let ka = FrameCodec.buildKeepalive(padTo: 1)
        return due.map { sealOn(path: $0, payload: ka) }
    }

    public func encodeFecCfg(redundancy: Int, lossPPM: Int) -> Data {
        let harqOn = sendLock.withLock { $0.harqOn }
        let flags: UInt8 = harqOn ? FrameCodec.fecCfgHARQ : 0
        let red = UInt16(max(0, min(0xFFFF, redundancy)))
        let q16 = Self.lossPPMToQ16(lossPPM)
        return seal(FrameCodec.buildFecCfg(redundancy: red, lossQ16: q16, flags: flags))
    }

    public func encodeFecWide(redundancy: Int, lossPPM: Int) -> Data {
        let harqOn = sendLock.withLock { $0.harqOn }
        var flags: UInt8 = FrameCodec.fecCfgWide
        if harqOn { flags |= FrameCodec.fecCfgHARQ }
        let red = UInt16(max(0, min(0xFFFF, redundancy)))
        let q16 = Self.lossPPMToQ16(lossPPM)
        return seal(FrameCodec.buildFecCfg(redundancy: red, lossQ16: q16, flags: flags))
    }

    public func encodeFecRest(redundancy: Int) -> Data {
        let harqOn = sendLock.withLock { $0.harqOn }
        var flags: UInt8 = FrameCodec.fecCfgRest
        if harqOn { flags |= FrameCodec.fecCfgHARQ }
        let red = UInt16(max(0, min(0xFFFF, redundancy)))
        return seal(FrameCodec.buildFecCfg(redundancy: red, lossQ16: 0, flags: flags))
    }

    public func encodeFecKeep(least: Int, wide: Bool = false) -> Data {
        let harqOn = sendLock.withLock { $0.harqOn }
        var flags: UInt8 = FrameCodec.fecCfgKeep
        if wide { flags |= FrameCodec.fecCfgWide }
        if harqOn { flags |= FrameCodec.fecCfgHARQ }
        let red = UInt16(max(0, min(0xFFFF, least)))
        return seal(FrameCodec.buildFecCfg(redundancy: red, lossQ16: 0, flags: flags))
    }

    public func encodeProbeReq(gen: UInt32, specs: [ProbeSpec]) throws -> Data {
        let plain = try FrameCodec.buildProbeReq(gen: gen, specs: specs)
        return seal(plain)
    }

    public func encodeProbe(gen: UInt32, targetWire: Int) -> Data? {
        let tw = min(0xFFFF, targetWire)
        let ps = paramsLock.withLock { $0 }
        let plain = tw - TsubasaCrypto.overhead - ps.obfsOverhead
        guard plain >= 0 else { return nil }
        return seal(FrameCodec.buildProbe(gen: gen, size: UInt16(tw), padTo: plain))
    }

    public func encodeShapeCfg(win: DropWindow, maxWire: Int) -> Data {
        seal(FrameCodec.buildShapeCfg(
            winLo: UInt16(max(0, min(0xFFFF, win.lo))),
            winHi: UInt16(max(0, min(0xFFFF, win.hi))),
            maxWire: UInt16(max(0, min(0xFFFF, maxWire)))
        ))
    }

    public func answerNack(_ entries: [NackEntry]) -> [Data] {
        let ps = paramsLock.withLock { $0 }
        let plains: [Data] = sendLock.withLock { st in
            guard st.harqOn, let enc = st.enc else { return [] }
            let spare = st.egressPPM >= Self.harqSparePPM ? 1 : 0
            var out: [Data] = []
            for e in entries {
                if Int(e.tryNum) < (st.answered[e.gen] ?? 0) {
                    continue
                }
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
                    out.append(buildRepairPlain(RepairItem(gen: m.gen, k: m.k, e: m.e, seed: m.seed, coded: coded[i]), ps: ps))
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
                if (newest &- s.gen) < 2 && (s.unseen || s.idle < settleSec) {
                    continue
                }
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

    // MARK: - Decoding

    public func decode(_ wire: Data) throws -> [LinkEvent] {
        let (plain, pk) = try session.openPacket(wire)
        let parsed = try? FrameCodec.parse(plain)

        if wire.count >= 12 {
            var rawCtr: UInt64 = 0
            for i in 0..<8 {
                rawCtr = (rawCtr << 8) | UInt64(wire[wire.startIndex + 4 + i])
            }
            let ctr = rawCtr
            let now: ContinuousClock.Instant = .now
            let isAck = parsed?.type == .ack
            var isTraffic = false
            if let f = parsed {
                switch f.type {
                case .data, .frag, .fecData, .fecDataR, .fecRepair, .stream:
                    isTraffic = true
                default:
                    break
                }
            }
            let multi = pathSet.isMultipath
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
                if !isAck {
                    st.paths[idx].owed = true
                }
                if multi {
                    if traffic {
                        st.paths[idx].dataAt = now
                    }
                    if let da = st.paths[idx].dataAt, durationSeconds(now - da) < PathSet.busyForSeconds {
                        st.useGot &+= 1
                        st.useOf &+= ahead
                    }
                }
            }
            if pathSet.pathHeard(pk.path) {
                enableAcks()
            }
            if traffic {
                pathSet.noteDataActivity(now: now)
            }
        }

        guard let frame = parsed else {
            throw FrameError.truncated
        }
        return route(frame)
    }

    private func route(_ f: ParsedFrame) -> [LinkEvent] {
        switch f.type {
        case .data, .frag:
            return decodeLock.withLock { dst in
                let evs = routeData(f, reassembler: dst.reassembler)
                tally(evs, reconstructed: false)
                return evs
            }

        case .probeReq:
            return [.probeReq(gen: f.gen, specs: f.specs)]

        case .probe:
            return [.probe(gen: f.gen, size: Int(f.probeSize))]

        case .shapeCfg:
            return [.shapeCfg(win: DropWindow(lo: Int(f.winLo), hi: Int(f.winHi)), maxWire: Int(f.maxWire))]

        case .fecCfg:
            let hasHARQ = (f.fecFlags & FrameCodec.fecCfgHARQ) != 0
            let hasRest = (f.fecFlags & FrameCodec.fecCfgRest) != 0
            let hasWide = (f.fecFlags & (FrameCodec.fecCfgRest | FrameCodec.fecCfgWide)) != 0
            let hasKeep = (f.fecFlags & FrameCodec.fecCfgKeep) != 0
            counterLock.withLock { $0.peerHARQ = hasHARQ }
            let requestedRed = Int(f.redundancy)
            sendLock.withLock { st in
                st.rest = hasRest
                st.wide = hasWide
                if hasKeep && st.redundancy < requestedRed {
                    st.redundancy = min(requestedRed, st.maxGen)
                }
            }
            if hasKeep {
                return []
            }
            return [.fecCfg(redundancy: requestedRed, lossPPM: Self.lossQ16ToPPM(f.fecLossQ16))]

        case .nack:
            return [.nack(entries: f.nacks)]

        case .keepalive:
            return [.keepalive]

        case .ack:
            guard let ack = f.ack, Int(ack.path) < TsubasaCrypto.maxPaths else { return [] }
            let now: ContinuousClock.Instant = .now
            if pathSet.wasDead(path: ack.path, now: now) {
                estimators[Int(ack.path)].skipOutage()
            }
            let num = TsubasaPacketHeader.parse(counter: ack.ctr).number
            _ = estimators[Int(ack.path)].onAck(
                PathEstimator.AckReport(
                    ctr: ack.ctr,
                    number: num,
                    packets: ack.packets,
                    bytes: ack.bytes,
                    recvAtMicros: ack.recvAtMicros,
                    holdMicros: ack.holdMicros
                ),
                now: now
            )
            pathSet.pathAcked(path: ack.path, estimators: estimators, now: now)
            return [.ack(path: ack.path, number: num)]

        case .fecData:
            return decodeLock.withLock { dst in
                guard let dec = dst.dec else {
                    let evs = routeInner(f.data, reassembler: dst.reassembler)
                    tally(evs, reconstructed: false)
                    return evs
                }
                guard Int(f.fecIdx) < FECConstants.maxGenK else { return [] }
                var out: [LinkEvent] = []
                for r in dec.addSource(gen: f.fecGen, idx: Int(f.fecIdx), payload: f.data) {
                    let evs = routeInner(r.payload, reassembler: dst.reassembler)
                    tally(evs, reconstructed: r.reconstructed)
                    out.append(contentsOf: evs)
                }
                return out
            }

        case .fecRepair:
            return decodeLock.withLock { dst in
                guard let dec = dst.dec, Int(f.fecK) <= FECConstants.maxGenK else { return [] }
                let meta = RepairMeta(gen: f.fecGen, k: f.fecK, e: f.fecE, seed: f.fecSeed)
                var out: [LinkEvent] = []
                for r in dec.addRepair(meta, coded: f.data) {
                    let evs = routeInner(r.payload, reassembler: dst.reassembler)
                    tally(evs, reconstructed: r.reconstructed)
                    out.append(contentsOf: evs)
                }
                return out
            }

        case .fecDataR:
            return decodeLock.withLock { dst in
                guard let dec = dst.dec else {
                    let evs = routeInner(f.data, reassembler: dst.reassembler)
                    tally(evs, reconstructed: false)
                    return evs
                }
                guard Int(f.fecIdx) < FECConstants.maxGenK, Int(f.fecK) <= FECConstants.maxGenK else { return [] }
                var out: [LinkEvent] = []
                for r in dec.addSource(gen: f.fecGen, idx: Int(f.fecIdx), payload: f.data) {
                    let evs = routeInner(r.payload, reassembler: dst.reassembler)
                    tally(evs, reconstructed: r.reconstructed)
                    out.append(contentsOf: evs)
                }
                let meta = RepairMeta(gen: f.fecRGen, k: f.fecK, e: f.fecE, seed: f.fecSeed)
                for r in dec.addRepair(meta, coded: f.repair) {
                    let evs = routeInner(r.payload, reassembler: dst.reassembler)
                    tally(evs, reconstructed: r.reconstructed)
                    out.append(contentsOf: evs)
                }
                return out
            }

        case .status, .kem, .ports:
            return []

        case .stream:
            return [.stream(token: f.token, data: f.data)]
        }
    }

    private func routeData(_ f: ParsedFrame, reassembler: Reassembler) -> [LinkEvent] {
        switch f.type {
        case .data:
            return [.data(payload: f.data, seq: f.seq, ordered: true)]
        case .frag:
            if let msg = reassembler.push(f) {
                return [.data(payload: msg, seq: f.seq, ordered: true)]
            }
            return []
        default:
            return []
        }
    }

    private func routeInner(_ inner: Data, reassembler: Reassembler) -> [LinkEvent] {
        guard let f = try? FrameCodec.parse(inner) else { return [] }
        return routeData(f, reassembler: reassembler)
    }

    private func tally(_ evs: [LinkEvent], reconstructed: Bool) {
        var del: UInt64 = 0
        for ev in evs {
            if case .data = ev { del += 1 }
        }
        guard del > 0 else { return }
        let delta = del
        counterLock.withLock { ct in
            ct.nDelivered &+= delta
            if reconstructed {
                ct.nRecovered &+= delta
            }
        }
    }

    // MARK: - Private FEC Helpers (Caller holds sendLock)

    private func tryEmbedPlainLocked(
        st: inout SendState,
        gen: UInt32,
        idx: UInt16,
        inner: Data,
        ps: ParamsState
    ) -> Data? {
        guard st.embedFEC, !st.pendingRepairs.isEmpty else { return nil }
        let ovh = TsubasaCrypto.overhead + ps.obfsOverhead
        let it = st.pendingRepairs[0]
        let plain = FrameCodec.fecDataRHdr + inner.count + FrameCodec.embRepairHdr + it.coded.count
        let wire = ovh + plain
        if wire > ps.baseMaxWire { return nil }
        var padPlain = plain
        if ps.params.win.isActive && wire >= ps.params.win.lo && wire <= ps.params.win.hi {
            let padWire = ps.params.win.hi + 1
            if padWire > ps.baseMaxWire { return nil }
            padPlain = padWire - ovh
        }
        guard let frame = try? FrameCodec.buildFecDataR(
            gen: gen, idx: idx, inner: inner,
            rGen: it.gen, rK: it.k, rE: it.e, rSeed: it.seed, coded: it.coded,
            padTo: padPlain
        ) else {
            return nil
        }
        st.pendingRepairs.removeFirst()
        return frame
    }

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
        return zip(metas, coded).map { m, c in
            RepairItem(gen: m.gen, k: m.k, e: m.e, seed: m.seed, coded: c)
        }
    }

    private func dispatchRepairPlainsLocked(st: inout SendState, items: [RepairItem], ps: ParamsState) -> [Data] {
        guard !items.isEmpty else { return [] }
        if !st.embedFEC {
            return items.map { buildRepairPlain($0, ps: ps) }
        }
        st.pendingRepairs.append(contentsOf: items)
        let maxPending = 64
        var out: [Data] = []
        while st.pendingRepairs.count > maxPending {
            let first = st.pendingRepairs.removeFirst()
            out.append(buildRepairPlain(first, ps: ps))
        }
        return out
    }

    private func buildRepairPlain(_ it: RepairItem, ps: ParamsState) -> Data {
        let rp = SizingParams(
            overhead: TsubasaCrypto.overhead + ps.obfsOverhead,
            dataHdr: FrameCodec.fecRepairHdr,
            fragHdr: FrameCodec.fecRepairHdr,
            maxWire: ps.baseMaxWire,
            win: ps.params.win,
            policy: .padUp
        )
        var padTo = FrameCodec.fecRepairHdr + Int(it.e)
        if let plan = try? rp.plan(appLength: Int(it.e)), plan.count == 1 {
            padTo = plan[0].padTo
        }
        return FrameCodec.buildFecRepair(gen: it.gen, k: it.k, e: it.e, seed: it.seed, coded: it.coded, padTo: padTo)
    }

    private func sealNack(_ entries: [NackEntry], ps: ParamsState) -> Data? {
        let payloadLen = FrameCodec.nackEntryLen * entries.count
        let rp = SizingParams(
            overhead: TsubasaCrypto.overhead + ps.obfsOverhead,
            dataHdr: FrameCodec.nackHdr,
            fragHdr: FrameCodec.nackHdr,
            maxWire: ps.baseMaxWire,
            win: ps.params.win,
            policy: .padUp
        )
        var padTo = FrameCodec.nackHdr + payloadLen
        if let plan = try? rp.plan(appLength: payloadLen), plan.count == 1 {
            padTo = plan[0].padTo
        }
        guard let pl = try? FrameCodec.buildNack(entries, padTo: padTo) else { return nil }
        return seal(pl)
    }

    private static func lossPPMToQ16(_ ppm: Int) -> UInt16 {
        if ppm <= 0 { return 0 }
        if ppm >= 1_000_000 { return 0xFFFF }
        return UInt16((Int64(ppm) * 0xFFFF + 500_000) / 1_000_000)
    }

    private static func lossQ16ToPPM(_ q: UInt16) -> Int {
        Int((Int64(q) * 1_000_000 + 0x7FFF) / 0xFFFF)
    }
}
