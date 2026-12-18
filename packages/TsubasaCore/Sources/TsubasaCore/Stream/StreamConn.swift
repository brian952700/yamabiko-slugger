import Darwin
import Foundation
import os

// MARK: - Public Errors, Config & Stats

public enum StreamError: Error, LocalizedError, Equatable, Sendable {
    case closed
    case reset(code: UInt8)
    case timeout
    case addressTooLong
    case unavailable

    public var errorDescription: String? {
        switch self {
        case .closed: return "stream: connection closed"
        case .reset(let c): return "stream: reset (code=\(c))"
        case .timeout: return "stream: read deadline exceeded"
        case .addressTooLong: return "stream: address exceeds 255 bytes"
        case .unavailable: return "stream: server does not support streams"
        }
    }
}

public struct StreamStats: Sendable, Equatable {
    public var srttMs: Double = 0
    public var minRttMs: Double = 0
    public var bandwidthBps: Double = 0
    public var cwnd: Int = 0
    public var inflight: Int = 0
    public var streams: Int = 0
    public var tailRepairs: UInt64 = 0
    public var tailRebuilt: UInt64 = 0
    public var lost: UInt64 = 0
    public var ptos: UInt64 = 0
    public var lossRate: Double = -1

    public init() {}
}

public struct StreamConfig: Sendable {
    /// Protocol-assumed initial receive windows (must match Go `internal/stream/conn.go` defaults).
    public static let protocolInitialStreamWindow: UInt64 = 8 << 20
    public static let protocolInitialConnWindow: UInt64 = 32 << 20

    public var send: @Sendable (Data) -> Bool
    public var maxPacket: @Sendable () -> Int
    public var streamWindow: UInt64
    public var connWindow: UInt64
    public var sendBuffer: Int
    public var maxAckDelaySeconds: Double
    public var initialRTTSeconds: Double
    public var initialMSS: Int
    public var tailRepair: Bool
    public var idleTimeoutSeconds: Double
    public var keepaliveSeconds: Double
    public var log: (@Sendable (String) -> Void)?

    public init(
        send: @escaping @Sendable (Data) -> Bool,
        maxPacket: @escaping @Sendable () -> Int,
        initialRTTSeconds: Double = 0.250,
        initialMSS: Int = 1200,
        tailRepair: Bool = true,
        idleTimeoutSeconds: Double = 110.0,
        keepaliveSeconds: Double? = nil,
        log: (@Sendable (String) -> Void)? = nil
    ) {
        self.send = send
        self.maxPacket = maxPacket
        #if os(iOS)
        // Flow-control & OOO ceilings strictly obey `oooCap >= streamWindow` to prevent
        // silent-drop deadlocks while keeping up to 4 concurrent shards safely within
        // iOS's 50 MiB NEPacketTunnelProvider Jetsam limit (4 * 6 MiB = 24 MiB max).
        self.streamWindow = 4 << 20
        self.connWindow = 6 << 20
        self.sendBuffer = 2 << 20
        self.keepaliveSeconds = keepaliveSeconds ?? 25.0
        #else
        self.streamWindow = 8 << 20
        self.connWindow = 32 << 20
        self.sendBuffer = 4 << 20
        self.keepaliveSeconds = keepaliveSeconds ?? 20.0
        #endif
        self.maxAckDelaySeconds = 0.005
        self.initialRTTSeconds = initialRTTSeconds > 0 ? initialRTTSeconds : 0.250
        self.initialMSS = max(1200, initialMSS)
        self.tailRepair = tailRepair
        self.idleTimeoutSeconds = idleTimeoutSeconds
        self.log = log
    }
}

// MARK: - TsubasaStream (Reliable Ordered Bidirectional Stream)

public final class TsubasaStream: @unchecked Sendable {
    public enum NonBlockingReadResult: Sendable {
        case data(Data)
        case wouldBlock
        case eof
        case error(StreamError)
    }

    public struct ReadAndStateResult: Sendable {
        public let result: NonBlockingReadResult
        public let remainingReadBytes: Int
        public let availableWriteCapacity: Int
    }

    private struct OutOfOrderSegment {
        let off: UInt64
        let data: Data
    }

    public let id: UInt64
    public let addr: String
    let local: Bool

    private weak var conn: StreamConn?
    private let cond = NSCondition()
    private let sendBufferLimit: Int
    private let refillWindow: UInt64

    // Sending state (guarded by `cond`)
    private var sendQ = StreamByteQueue()
    var sendBase: UInt64 = 0
    var sendNext: UInt64 = 0
    var writeClosed: Bool = false
    var finSent: Bool = false
    var finAcked: Bool = false
    var retx = StreamRangeSet()
    var retxTries: [UInt64: UInt8] = [:]
    var acked = StreamRangeSet()
    var peerMax: UInt64
    var openSent: Bool = false
    var openAcked: Bool = false

    // Receiving state (guarded by `cond`)
    private var readQ = StreamByteQueue()
    var readClosed: Bool = false
    var consumed: UInt64 = 0
    var recvNext: UInt64 = 0
    var recvHigh: UInt64 = 0
    var recvMax: UInt64
    private var segs: [OutOfOrderSegment] = []
    private var segBytes: Int = 0
    var finRecv: Bool = false
    var recvFinOff: UInt64 = 0

    // Terminal state (guarded by `cond`)
    var resetSent: Bool = false
    var resetRecv: Bool = false
    var resetAcked: Bool = false
    var wantReset: Bool = false
    var resetCode: UInt8 = 0
    var streamErr: StreamError?

    // Optional non-blocking event observer (for LocalTCPBridge)
    private var observer: (@Sendable () -> Void)?
    // Tracks threads actively blocked in `cond.wait()` so event-driven LocalTCPBridge
    // pays zero `pthread_cond_broadcast` kernel syscalls on every inbound packet.
    private var waiterCount: Int = 0
    let oooCapBytes: Int

    init(conn: StreamConn, id: UInt64, addr: String, local: Bool) {
        self.conn = conn
        self.id = id
        self.addr = addr
        self.local = local
        self.sendBufferLimit = conn.cfg.sendBuffer
        self.refillWindow = conn.cfg.streamWindow
        #if os(iOS)
        self.oooCapBytes = max(Int(conn.cfg.streamWindow), 4 << 20)
        #else
        self.oooCapBytes = max(Int(conn.cfg.streamWindow), Int(StreamConfig.protocolInitialStreamWindow))
        #endif
        self.peerMax = StreamConfig.protocolInitialStreamWindow
        self.recvMax = StreamConfig.protocolInitialStreamWindow
    }

    @inline(__always)
    private func signalWaitersLocked() {
        if waiterCount > 0 {
            cond.broadcast()
        }
    }

    /// Registers an observer invoked (outside locks) whenever new inbound bytes, EOF,
    /// reset/error, or outbound send-buffer space becomes available.
    public func setEventObserver(_ handler: (@Sendable () -> Void)?) {
        cond.lock()
        observer = handler
        let shouldFire = handler != nil && (readQ.count > 0 || (finRecv && recvNext >= recvFinOff) || streamErr != nil)
        cond.unlock()
        if shouldFire {
            handler?()
        }
    }

    // MARK: - Blocking API (for ProxyServer / CLI / Tests)

    public func write(_ data: Data) throws {
        guard !data.isEmpty else { return }
        var offset = 0
        let total = data.count
        while offset < total {
            var targetConn: StreamConn?
            cond.lock()
            while streamErr == nil && !writeClosed && sendQ.count >= sendBufferLimit {
                waiterCount += 1
                cond.wait()
                waiterCount -= 1
            }
            if let err = streamErr {
                cond.unlock()
                throw err
            }
            if writeClosed {
                cond.unlock()
                throw StreamError.closed
            }
            let room = max(0, sendBufferLimit - sendQ.count)
            let take = min(room, total - offset)
            if take > 0 {
                let start = data.startIndex.advanced(by: offset)
                sendQ.push(Data(data[start..<start.advanced(by: take)]))
                offset += take
                targetConn = conn
            }
            cond.unlock()
            if take > 0 {
                guard let c = targetConn else {
                    throw StreamError.closed
                }
                c.signal()
            }
        }
    }

    /// Reads up to `maxBytes` in order. Returns empty `Data` on clean EOF.
    /// When `timeoutSeconds` is provided, throws `StreamError.timeout` if no data arrives in time.
    public func read(maxBytes: Int = 65536, timeoutSeconds: Double? = nil) throws -> Data {
        let deadline: Date? = timeoutSeconds.map { Date().addingTimeInterval($0) }
        var needSignal = false
        var outData = Data()
        var targetConn: StreamConn?
        cond.lock()
        while true {
            if readQ.count > 0 {
                outData = readQ.read(maxBytes: maxBytes)
                consumed &+= UInt64(outData.count)
                if recvMax &- consumed < refillWindow / 2 {
                    needSignal = true
                    targetConn = conn
                }
                break
            }
            if finRecv && recvNext >= recvFinOff {
                outData = Data()
                break
            }
            if let err = streamErr {
                cond.unlock()
                throw err
            }
            if readClosed {
                cond.unlock()
                throw StreamError.closed
            }
            if let deadline {
                waiterCount += 1
                let signaled = cond.wait(until: deadline)
                waiterCount -= 1
                if !signaled {
                    if readQ.count == 0 && !(finRecv && recvNext >= recvFinOff) && streamErr == nil && !readClosed {
                        cond.unlock()
                        throw StreamError.timeout
                    }
                }
            } else {
                waiterCount += 1
                cond.wait()
                waiterCount -= 1
            }
        }
        cond.unlock()
        if needSignal {
            targetConn?.signal()
        }
        return outData
    }

    // MARK: - Non-Blocking API (for Event-Driven LocalTCPBridge)

    public var availableWriteCapacity: Int {
        cond.lock()
        defer { cond.unlock() }
        if streamErr != nil || writeClosed { return 0 }
        return max(0, sendBufferLimit - sendQ.count)
    }

    public var bufferedReadBytes: Int {
        cond.lock()
        defer { cond.unlock() }
        return readQ.count
    }

    /// Queues as many bytes as fit into the send buffer without blocking. Returns bytes accepted, or -1 on error/closed.
    public func writeNonBlocking(_ data: Data) -> Int {
        guard !data.isEmpty else { return 0 }
        cond.lock()
        if streamErr != nil || writeClosed || conn == nil {
            cond.unlock()
            return -1
        }
        let room = max(0, sendBufferLimit - sendQ.count)
        let take = min(room, data.count)
        if take > 0 {
            if take == data.count {
                sendQ.push(data)
            } else {
                let s = data.startIndex
                sendQ.push(Data(data[s..<s.advanced(by: take)]))
            }
        }
        cond.unlock()
        if take > 0 {
            conn?.signal()
        }
        return take
    }

    public func readNonBlocking(maxBytes: Int = 32768) -> NonBlockingReadResult {
        readChunkAndState(maxBytes: maxBytes).result
    }

    /// Reads up to `maxBytes` non-blockingly and snapshots remaining read queue bytes &
    /// available write capacity under a single lock acquisition (cuts LocalTCPBridge locks 3x).
    public func readChunkAndState(maxBytes: Int = 32768) -> ReadAndStateResult {
        var needSignal = false
        cond.lock()
        let result: NonBlockingReadResult
        if readQ.count > 0 {
            let prev = consumed
            let out = readQ.read(maxBytes: maxBytes)
            consumed &+= UInt64(out.count)
            // Signal connection when stream window reaches refill point OR every 256 KiB consumed
            // so aggregate multi-stream `connRecvMax` refills never stall waiting on another packet.
            if recvMax &- consumed < refillWindow / 2 || (prev >> 18) != (consumed >> 18) {
                needSignal = true
            }
            result = .data(out)
        } else if finRecv && recvNext >= recvFinOff {
            result = .eof
        } else if let err = streamErr {
            result = .error(err)
        } else if readClosed {
            result = .error(.closed)
        } else {
            result = .wouldBlock
        }
        let remRead = readQ.count
        let writeCap = (streamErr != nil || writeClosed) ? 0 : max(0, sendBufferLimit - sendQ.count)
        cond.unlock()
        if needSignal {
            conn?.signal()
        }
        return ReadAndStateResult(result: result, remainingReadBytes: remRead, availableWriteCapacity: writeCap)
    }

    public func closeWrite() {
        cond.lock()
        writeClosed = true
        signalWaitersLocked()
        cond.unlock()
        conn?.signal()
    }

    public func close() {
        cond.lock()
        writeClosed = true
        readClosed = true
        consumed &+= UInt64(readQ.count)
        readQ.reset()
        segs.removeAll(keepingCapacity: false)
        segBytes = 0
        observer = nil
        signalWaitersLocked()
        cond.unlock()
        conn?.signal()
    }

    public func reset(code: UInt8 = 0) {
        cond.lock()
        if !resetSent && !resetRecv {
            wantReset = true
            resetCode = code
        }
        if streamErr == nil {
            streamErr = .reset(code: code)
        }
        let obs = observer
        signalWaitersLocked()
        cond.unlock()
        conn?.signal()
        obs?()
    }

    // MARK: - Internal Helpers (Called by StreamConn on connQueue)

    func fail(_ err: StreamError) {
        cond.lock()
        if streamErr == nil {
            streamErr = err
        }
        let obs = observer
        signalWaitersLocked()
        cond.unlock()
        obs?()
    }

    func withLock<T>(_ body: () -> T) -> T {
        cond.lock()
        defer { cond.unlock() }
        return body()
    }

    func finOffLocked() -> UInt64 {
        sendBase &+ UInt64(sendQ.count)
    }

    func hasSendableLocked(connCredit: Bool) -> Bool {
        if resetSent || resetRecv { return false }
        if local && !openSent { return true }
        if !retx.isEmpty { return true }
        let fo = finOffLocked()
        if sendNext < fo && sendNext < peerMax && connCredit { return true }
        return writeClosed && !finSent && sendNext == fo
    }

    func hasLocked(off: UInt64, length: UInt64) -> Bool {
        off >= sendBase && off &+ length <= finOffLocked()
    }

    func appendBytesLocked(into out: inout [UInt8], off: UInt64, length: UInt64) {
        sendQ.appendAt(into: &out, offset: Int(off - sendBase), length: Int(length))
    }

    /// Releases acknowledged prefix from `sendQ`. Returns observer if buffer freed space.
    func releaseAckedLocked() -> (@Sendable () -> Void)? {
        let end = min(acked.prefixEnd(sendBase), finOffLocked())
        guard end > sendBase else { return nil }
        let wasFull = sendQ.count >= sendBufferLimit
        sendQ.discard(Int(end - sendBase))
        sendBase = end
        acked.trimBelow(sendBase)
        signalWaitersLocked()
        return (wasFull || sendQ.count < sendBufferLimit / 2) ? observer : nil
    }

    func consumedTotalLocked() -> UInt64 {
        readClosed ? recvHigh : consumed
    }

    func finishedLocked() -> Bool {
        if resetRecv {
            return true
        }
        if resetSent {
            return resetAcked
        }
        let sendDone = writeClosed && finAcked && sendQ.count == 0
        let recvDone = (finRecv && recvNext >= recvFinOff && readQ.count == 0) || (readClosed && finRecv)
        return sendDone && recvDone
    }

    /// Ingests received STREAM frame bytes. Returns (newConnHighDelta, needResetCode, observerToNotify, accepted).
    /// When `accepted == false`, the out-of-order cap rejected the segment and the caller MUST NOT ACK this packet.
    func ingestData(off: UInt64, data: Data, fin: Bool) -> (deltaHigh: UInt64, resetCode: UInt8?, notify: (@Sendable () -> Void)?, accepted: Bool) {
        let end = off &+ UInt64(data.count)
        cond.lock()
        if resetRecv || resetSent {
            cond.unlock()
            return (0, nil, nil, true)
        }
        if end > recvMax {
            cond.unlock()
            return (0, 2, nil, true) // Peer violated flow control
        }
        if readClosed && end > recvNext && !data.isEmpty {
            cond.unlock()
            return (0, 4, nil, true) // resetStopped: local side closed read while peer still sends
        }
        var delivered = false
        if end > recvNext && !data.isEmpty {
            if off > recvNext {
                guard keepSegmentLocked(off: off, data: data) else {
                    cond.unlock()
                    return (0, nil, nil, false)
                }
            } else {
                let skip = Int(recvNext - off)
                let slice: Data = skip == 0 ? data : Data(data[data.startIndex.advanced(by: skip)...])
                deliverLocked(slice)
                delivered = true
                while let first = segs.first, first.off <= recvNext {
                    segs.removeFirst()
                    segBytes -= first.data.count
                    let segEnd = first.off &+ UInt64(first.data.count)
                    if segEnd > recvNext {
                        let sSkip = Int(recvNext - first.off)
                        let tail = sSkip == 0 ? first.data : Data(first.data[first.data.startIndex.advanced(by: sSkip)...])
                        deliverLocked(tail)
                    }
                }
            }
        }
        if fin {
            finRecv = true
            recvFinOff = end
        }
        var deltaHigh: UInt64 = 0
        if end > recvHigh {
            deltaHigh = end - recvHigh
            recvHigh = end
        }
        let notify: (@Sendable () -> Void)? = (delivered || fin) ? observer : nil
        if delivered || fin {
            signalWaitersLocked()
        }
        cond.unlock()
        return (deltaHigh, nil, notify, true)
    }

    private func deliverLocked(_ chunk: Data) {
        guard !chunk.isEmpty else { return }
        if !readClosed {
            readQ.push(chunk)
        } else {
            consumed &+= UInt64(chunk.count)
        }
        recvNext &+= UInt64(chunk.count)
    }

    private func keepSegmentLocked(off: UInt64, data: Data) -> Bool {
        let newEnd = off &+ UInt64(data.count)
        var lo = 0
        var hi = segs.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if segs[mid].off < off {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        // Already completely covered by the preceding out-of-order segment.
        if lo > 0 {
            let prev = segs[lo - 1]
            if prev.off &+ UInt64(prev.data.count) >= newEnd {
                return true
            }
        }
        // Exact offset duplicate (e.g. multi-copy retransmit or Tail-FEC rebuild): keep the longer copy without double-counting segBytes.
        if lo < segs.count && segs[lo].off == off {
            if data.count <= segs[lo].data.count {
                return true
            }
            let delta = data.count - segs[lo].data.count
            // Count any subsequent segments completely swallowed by the longer replacement.
            var swallowEnd = lo + 1
            var swallowedBytes = 0
            while swallowEnd < segs.count && (segs[swallowEnd].off &+ UInt64(segs[swallowEnd].data.count)) <= newEnd {
                swallowedBytes += segs[swallowEnd].data.count
                swallowEnd += 1
            }
            if segBytes + delta - swallowedBytes > oooCapBytes {
                return false
            }
            segs[lo] = OutOfOrderSegment(off: off, data: data)
            if swallowEnd > lo + 1 {
                segs.removeSubrange((lo + 1)..<swallowEnd)
            }
            segBytes += delta - swallowedBytes
            return true
        }
        // New offset: check net byte delta after dropping any smaller segments fully contained inside [off, newEnd).
        var swallowEnd = lo
        var swallowedBytes = 0
        while swallowEnd < segs.count && (segs[swallowEnd].off &+ UInt64(segs[swallowEnd].data.count)) <= newEnd {
            swallowedBytes += segs[swallowEnd].data.count
            swallowEnd += 1
        }
        if segBytes + data.count - swallowedBytes > oooCapBytes {
            return false
        }
        if swallowEnd > lo {
            segs.removeSubrange(lo..<swallowEnd)
        }
        segs.insert(OutOfOrderSegment(off: off, data: data), at: lo)
        segBytes += data.count - swallowedBytes
        return true
    }
}

// MARK: - StreamConn (BBR + RFC 9002 + SACK + Tail-FEC + 0 Hz Idle Timer)

public final class StreamConn: @unchecked Sendable {
    private static let ackEvery = 8
    private static let maxAckRanges = 32
    private static let maxRecvRanges = 64
    private static let packetThresh: UInt64 = 3
    private static let maxPTOProbes = 2
    private static let maxShortBurst = 256 << 10
    private static let pacingQuantumSec = 0.001
    private static let minPacketBytes = 256
    private static let noPacketPollSec = 0.020
    private static let maxCopies: UInt8 = 3
    private static let copyShare = 8
    private static let copyCreditMax = 64 << 10
    private static let lossSpan = 512

    // Tail-FEC constants (matching `internal/stream/tail.go`)
    private static let tailMax = 64
    private static let tailSpan: UInt64 = 64
    private static let tailRingSize = 128
    private static let recvRingSize = 256
    private static let tailMinLoss = 0.003
    private static let tailFail = 0.03
    private static let tailBudgetShare = 0.50
    private static let tailStartPackets = 16.0
    private static let tailTauMinSec = 0.001
    private static let tailTauStartSec = 0.002
    private static let maxTailSets = 16
    private static let smallPacketBytes = 512
    private static let smallPerSec = 50.0
    private static let rebuiltRepeat = 3
    private static let maxRebuiltReps = 8

    private struct CtrlFrame {
        let type: StreamFrameType
        var id: UInt64 = 0
        var max: UInt64 = 0
        var off: UInt64 = 0
        var code: UInt8 = 0
    }

    private struct SentFrame {
        let type: StreamFrameType
        var id: UInt64 = 0
        var off: UInt64 = 0
        var len: UInt64 = 0
        var fin: Bool = false
        var max: UInt64 = 0
        var code: UInt8 = 0
        var tries: UInt8 = 0
    }

    private final class SentPacket {
        let pn: UInt64
        let at: ContinuousClock.Instant
        let size: Int
        let frames: [SentFrame]
        let delivered: UInt64
        let deliveredAt: ContinuousClock.Instant
        let firstSentAt: ContinuousClock.Instant
        let appLimited: Bool
        let phase: UInt8
        var gapSeen: Bool = false
        var rebuilt: Bool = false
        let copied: Bool
        let lastCopyAt: ContinuousClock.Instant?
        var repairedAt: ContinuousClock.Instant? = nil

        init(
            pn: UInt64,
            at: ContinuousClock.Instant,
            size: Int,
            frames: [SentFrame],
            delivered: UInt64,
            deliveredAt: ContinuousClock.Instant,
            firstSentAt: ContinuousClock.Instant,
            appLimited: Bool,
            phase: UInt8,
            copied: Bool,
            lastCopyAt: ContinuousClock.Instant?
        ) {
            self.pn = pn
            self.at = at
            self.size = size
            self.frames = frames
            self.delivered = delivered
            self.deliveredAt = deliveredAt
            self.firstSentAt = firstSentAt
            self.appLimited = appLimited
            self.phase = phase
            self.copied = copied
            self.lastCopyAt = lastCopyAt
        }
    }

    private struct SentRecord {
        var pn: UInt64 = 0
        var bytes: Data? = nil
        var sent: SentPacket? = nil
    }

    private struct TailRepair {
        let seed: UInt32
        let coded: Data
    }

    private final class TailSet {
        let first: UInt64
        let bitmap: UInt64
        let e: Int
        var repairs: [TailRepair] = []

        init(first: UInt64, bitmap: UInt64, e: Int) {
            self.first = first
            self.bitmap = bitmap
            self.e = e
        }

        func covered() -> [UInt64] {
            var out: [UInt64] = []
            for i: UInt64 in 0..<StreamConn.tailSpan {
                if (bitmap & (1 << i)) != 0 {
                    out.append(first &+ i)
                }
            }
            return out
        }
    }

    private struct RebuiltReport {
        var first: UInt64
        var bitmap: UInt64
        var left: Int
    }

    private struct LaterCopy {
        let at: ContinuousClock.Instant
        let bytes: Data
    }

    private struct SharedState {
        var streams: [UInt64: TsubasaStream] = [:]
        var nextID: UInt64 = 1 // client uses odd stream IDs 1, 3, 5...
        var closed: Bool = false
        var stats = StreamStats()
        var wakePending: Bool = false
        var pingPending: Bool = false
    }

    let cfg: StreamConfig
    private let sharedLock = OSAllocatedUnfairLock(initialState: SharedState())
    private let connQueue = DispatchQueue(label: "com.yamabiko.stream.conn", qos: .userInitiated)
    private var deadlineTimer: DispatchSourceTimer?

    // Everything below is owned strictly by `connQueue`.
    private var pn: UInt64 = 0
    private var unacked: [SentPacket?] = []
    private var unackedHead: Int = 0
    private var inflight: Int = 0

    private var largestAcked: UInt64 = 0
    private var haveAcked: Bool = false
    private var srtt: Double = 0
    private var rttvar: Double = 0
    private var latestRTT: Double = 0
    private var minRTT: Double = 0
    private var lossTime: ContinuousClock.Instant?
    private var ptoCount: Int = 0
    private var lastEliciting: ContinuousClock.Instant?
    private var probesDue: Int = 0
    private var delivered: UInt64 = 0
    private var deliveredAt: ContinuousClock.Instant = .now
    private var firstSentAt: ContinuousClock.Instant = .now
    private var appLimitedUntil: UInt64 = 0
    private let cc: StreamBBR
    private var nextSend: ContinuousClock.Instant = .now

    private var recvd = StreamRangeSet()
    private var largestRecv: UInt64 = 0
    private var largestAt: ContinuousClock.Instant?
    private var elicitedNoAck: Int = 0
    private var gapAckAt: UInt64 = 0
    private var ackThresh: Int = ackEvery
    private var ackDelay: Double
    private var peerAfSeq: UInt64 = 0
    private var afSeq: UInt64 = 0
    private var afThresh: Int = 0
    private var afDelay: Double = 0
    private var ackDue: ContinuousClock.Instant?
    private var ackNow: Bool = false
    private var lastGapAckAt: ContinuousClock.Instant?
    private var armedTimerTarget: ContinuousClock.Instant?
    private var armedTimerDisarmed: Bool = true
    private var lastPublishAt: ContinuousClock.Instant?
    private var lastReapAt: ContinuousClock.Instant?
    private var needReap: Bool = false

    private var connPeerMax: UInt64 = StreamConfig.protocolInitialConnWindow
    private var connSent: UInt64 = 0
    private var connRecvMax: UInt64 = StreamConfig.protocolInitialConnWindow
    private var connRecvd: UInt64 = 0
    private var connConsumed: UInt64 = 0
    private var connConsumedBase: UInt64 = 0
    private var ctrl: [CtrlFrame] = []

    private var lastRecv: ContinuousClock.Instant = .now
    private var lastSendAt: ContinuousClock.Instant = .now
    private var pingDue: Bool = false

    // Tail-FEC sender & receiver state
    private var tailRing = [SentRecord](repeating: SentRecord(), count: tailRingSize)
    private var tailPNs: [UInt64] = []
    private var tailDue: ContinuousClock.Instant?
    private var tailTau: Double = tailTauStartSec
    private var tailSentAt: ContinuousClock.Instant?
    private var tailBudget: Double = 0
    private var tailLossEWMA: Double = 0
    private var tailLossSeen: Int = 0
    private var tailRepairsSent: UInt64 = 0
    private var tailSmall: Double = 0
    private var tailSmallAt: ContinuousClock.Instant = .now

    private var tailSets: [TailSet] = []
    private var recvRing = [SentRecord](repeating: SentRecord(), count: recvRingSize)
    private var tailRebuilt: UInt64 = 0
    private var rebuiltReports: [RebuiltReport] = []

    private var reo = StreamReorderTracker()
    private var laterCopies: [LaterCopy] = []
    private var copyCredit: Int = 0
    private var newData: Bool = false
    private var backlog: UInt64 = 0
    private var burstLeft: Int = 0
    private var burstRate: Double = 0
    private var lostCount: UInt64 = 0
    private var ptoTotal: UInt64 = 0

    public init(config: StreamConfig) {
        self.cfg = config
        self.ackDelay = config.maxAckDelaySeconds
        let mss = max(1200, config.initialMSS)
        self.cc = StreamBBR(mss: mss)
        self.tailBudget = Self.tailStartPackets * Double(mss)

        let timer = DispatchSource.makeTimerSource(queue: connQueue)
        timer.schedule(deadline: .distantFuture)
        timer.setEventHandler { [weak self] in
            self?.onDeadlineTimerFired()
        }
        self.deadlineTimer = timer
        timer.resume()
    }

    private func onDeadlineTimerFired() {
        armedTimerDisarmed = true
        armedTimerTarget = nil
        step(inbound: [])
    }

    public var isClosed: Bool {
        sharedLock.withLock { $0.closed }
    }

    public var openStreamCount: Int {
        sharedLock.withLock { $0.streams.count }
    }

    public var stats: StreamStats {
        sharedLock.withLock { $0.stats }
    }

    /// Opens a new client stream to `addr` (`"host:port"`). Returns immediately (1-RTT: `OPEN`
    /// rides in the very first packet alongside initial application data).
    public func open(addr: String) throws -> TsubasaStream {
        guard addr.utf8.count <= 255 else {
            throw StreamError.addressTooLong
        }
        let s: TsubasaStream = try sharedLock.withLock { st in
            guard !st.closed else { throw StreamError.closed }
            let id = st.nextID
            st.nextID &+= 2
            let stream = TsubasaStream(conn: self, id: id, addr: addr, local: true)
            st.streams[id] = stream
            return stream
        }
        signal()
        return s
    }

    /// Hands a batch of inbound stream-layer packets to this connection.
    public func receiveBatch(_ packets: [Data]) {
        guard !packets.isEmpty, !isClosed else { return }
        connQueue.async { [weak self] in
            self?.step(inbound: packets)
        }
    }

    /// Hands a single inbound stream-layer packet to this connection.
    public func receive(_ packet: Data) {
        receiveBatch([packet])
    }

    /// Sends a PING so the server rebinds this `StreamConn` token to a newly-rehandshaked UDP session.
    public func ping() {
        let shouldDispatch = sharedLock.withLock { st -> Bool in
            guard !st.closed else { return false }
            st.pingPending = true
            if st.wakePending { return false }
            st.wakePending = true
            return true
        }
        if shouldDispatch {
            connQueue.async { [weak self] in
                self?.step(inbound: [])
            }
        }
    }

    func signal() {
        let shouldDispatch = sharedLock.withLock { st -> Bool in
            guard !st.closed else { return false }
            if st.wakePending { return false }
            st.wakePending = true
            return true
        }
        if shouldDispatch {
            connQueue.async { [weak self] in
                self?.step(inbound: [])
            }
        }
    }

    public func close() {
        let streams: [TsubasaStream] = sharedLock.withLock { st in
            guard !st.closed else { return [] }
            st.closed = true
            let list = Array(st.streams.values)
            st.streams.removeAll()
            return list
        }
        for s in streams {
            s.fail(.closed)
        }
        connQueue.async { [weak self] in
            self?.deadlineTimer?.cancel()
            self?.deadlineTimer = nil
            self?.armedTimerDisarmed = true
            self?.armedTimerTarget = nil
        }
    }

    // MARK: - Event Loop Turn (Runs exclusively on `connQueue`)

    private func step(inbound: [Data]) {
        let (closed, gotPing) = sharedLock.withLock { st -> (Bool, Bool) in
            st.wakePending = false
            let p = st.pingPending
            st.pingPending = false
            return (st.closed, p)
        }
        if closed {
            deadlineTimer?.cancel()
            deadlineTimer = nil
            armedTimerDisarmed = true
            armedTimerTarget = nil
            return
        }
        if gotPing {
            pingDue = true
        }
        let now: ContinuousClock.Instant = .now
        var notifyByStream: [UInt64: @Sendable () -> Void] = [:]
        let midBatchAckEvery = max(ackThresh * 2, 16)
        for pkt in inbound {
            onPacket(pkt, now: now, notifyByStream: &notifyByStream)
            // For large inbound bursts (e.g. 64-128 pkts), flush an ACK mid-batch every ~16
            // eliciting packets so losing 1 ACK on lossy cellular links never starves server BBR.
            if inbound.count > 24 && ackNow && elicitedNoAck >= midBatchAckEvery {
                let mp = cfg.maxPacket()
                if mp >= Self.minPacketBytes {
                    _ = sendPacket(now: now, maxPacket: mp, withData: false)
                }
            }
        }
        // Fire each touched stream's observer ONCE per inbound batch (not 64× per batch),
        // slashing iOS LocalTCPBridge dispatch & NEPacketTunnelFlow.writePackets XPC overhead.
        for cb in notifyByStream.values {
            cb()
        }
        let turnNow: ContinuousClock.Instant = .now
        onTimers(now: turnNow)
        if isClosed { return }
        sendAll(now: turnNow)
        let reapedAny = reapIfNeeded(now: turnNow)
        publishIfNeeded(now: turnNow, force: reapedAny)
        rescheduleTimer(now: .now)
    }

    // MARK: - Inbound Packet Handling

    private func canEmitGapAck(now: ContinuousClock.Instant) -> Bool {
        guard let last = lastGapAckAt else { return true }
        let minGap = max(0.001, min(srtt > 0 ? srtt / 8.0 : 0.002, 0.004))
        return durationSeconds(now - last) >= minGap
    }

    private func onPacket(_ packet: Data, now: ContinuousClock.Instant, notifyByStream: inout [UInt64: @Sendable () -> Void]) {
        guard let (rxPN, frames) = StreamWireCodec.parsePacket(packet) else { return }
        lastRecv = now
        let dup = recvd.contains(rxPN)

        var eliciting = false
        for f in frames {
            if f.type != .ack && f.type != .repair && f.type != .rebuilt {
                eliciting = true
            }
        }
        if dup {
            if eliciting {
                if canEmitGapAck(now: now) {
                    ackNow = true
                } else if ackDue == nil {
                    ackDue = now + durationFromSeconds(ackDelay)
                }
            }
            return
        }

        // Process stream frames first so an OOO-cap rejection never ACKs dropped bytes
        // (guarantees zero silent-drop deadlock on iOS).
        var allAccepted = true
        for f in frames {
            switch f.type {
            case .ack:
                onAck(f, now: now, notifyByStream: &notifyByStream)

            case .repair:
                if elicitedNoAck > 0 {
                    ackNow = true
                }
                tailOnRepair(f, now: now, notifyByStream: &notifyByStream)

            case .rebuilt:
                onRebuilt(first: f.off, bitmap: f.max)

            case .ackFreq:
                if f.id > peerAfSeq {
                    peerAfSeq = f.id
                    ackThresh = Int(min(max(f.max, 1), UInt64(Self.ackEvery)))
                    ackDelay = min(Double(f.off) / 1_000_000.0, cfg.maxAckDelaySeconds)
                }

            case .stream:
                if let s = stream(for: f.id) {
                    let (deltaHigh, resetCode, notify, accepted) = s.ingestData(off: f.off, data: f.data, fin: f.fin)
                    if !accepted {
                        allAccepted = false
                        continue
                    }
                    connRecvd &+= deltaHigh
                    if f.fin {
                        needReap = true
                    }
                    if let code = resetCode {
                        resetStream(s, code: code)
                    }
                    if let notify {
                        notifyByStream[f.id] = notify
                    }
                }

            case .maxData:
                if f.id == 0 {
                    if f.max > connPeerMax {
                        connPeerMax = f.max
                    }
                } else if let s = stream(for: f.id) {
                    s.withLock {
                        if f.max > s.peerMax {
                            s.peerMax = f.max
                        }
                    }
                }

            case .reset:
                if let s = stream(for: f.id) {
                    s.withLock {
                        s.resetRecv = true
                    }
                    needReap = true
                    s.fail(.reset(code: f.code))
                }

            case .open, .ping, .datagram:
                break
            }
        }

        if !allAccepted {
            // Do NOT record rxPN in `recvd` (never ACK unstored OOO data), but prompt an ACK
            // of what we HAVE received so the peer quickly fills the missing head segment.
            if canEmitGapAck(now: now) {
                ackNow = true
            } else if ackDue == nil {
                ackDue = now + durationFromSeconds(ackDelay)
            }
            return
        }

        recvRing[Int(rxPN % UInt64(Self.recvRingSize))] = SentRecord(pn: rxPN, bytes: packet)
        recvd.add(rxPN, rxPN &+ 1)
        recvd.keepNewest(Self.maxRecvRanges)

        if largestAt == nil || rxPN > largestRecv {
            if largestAt != nil && rxPN != largestRecv &+ 1 {
                if canEmitGapAck(now: now) {
                    ackNow = true
                }
                let missing = largestRecv &+ 1
                if rxPN < missing &+ Self.packetThresh {
                    gapAckAt = missing &+ Self.packetThresh
                }
            } else if gapAckAt != 0 && rxPN >= gapAckAt {
                if canEmitGapAck(now: now) {
                    ackNow = true
                }
                gapAckAt = 0
            }
            largestRecv = rxPN
            largestAt = now
        } else if eliciting {
            if canEmitGapAck(now: now) {
                ackNow = true
            }
        }
        if eliciting {
            elicitedNoAck += 1
            if elicitedNoAck >= ackThresh {
                ackNow = true
            } else if ackDue == nil {
                ackDue = now + durationFromSeconds(ackDelay)
            }
        }

        if !tailSets.isEmpty {
            tailOnData(pn: rxPN, now: now, notifyByStream: &notifyByStream)
        }
    }

    private func stream(for id: UInt64) -> TsubasaStream? {
        sharedLock.withLock { $0.streams[id] }
    }

    private func allStreamsSnapshot() -> [TsubasaStream] {
        sharedLock.withLock { Array($0.streams.values) }
    }

    // MARK: - ACK, RTT & RFC 9002 Loss Detection

    private func onAck(_ f: StreamWireFrame, now: ContinuousClock.Instant, notifyByStream: inout [UInt64: @Sendable () -> Void]) {
        guard !f.ranges.isEmpty else { return }
        let largest = f.ranges[0].hi
        let lowest = f.ranges[f.ranges.count - 1].lo
        _ = reo.acked(ranges: f.ranges, now: now) { phase, bytes, copied in
            self.cc.rollbackSpuriousLoss(phase: phase, bytes: bytes)
            if !copied {
                self.tailOnSpuriousLoss()
            }
            if self.lostCount > 0 {
                self.lostCount &-= 1
            }
        }

        var newestAcked: SentPacket?
        var ackedAny = false

        var idx = unackedHead
        while idx < unacked.count {
            defer { idx += 1 }
            guard let p = unacked[idx] else { continue }
            if p.pn > largest { break }
            if !StreamWireCodec.inRanges(f.ranges, pn: p.pn) {
                if p.pn >= lowest {
                    p.gapSeen = true
                }
                continue
            }
            unacked[idx] = nil
            ackedAny = true
            cc.fateOf(phase: p.phase, bytes: p.size, lost: false)
            if !p.copied {
                tailOnFate(lost: (p.gapSeen && p.repairedAt != nil) || p.rebuilt)
            }
            inflight -= p.size
            delivered &+= UInt64(p.size)
            deliveredAt = now
            if newestAcked == nil || p.pn > newestAcked!.pn {
                newestAcked = p
            }
            onFramesAcked(p, notifyByStream: &notifyByStream)
        }
        guard ackedAny else { return }

        if !haveAcked || largest > largestAcked {
            largestAcked = largest
            haveAcked = true
        }

        var rs = StreamBBR.RateSample()
        if let newest = newestAcked {
            if newest.pn == largest {
                let rawSample = durationSeconds(now - newest.at)
                let sample = rawSample > 0 ? rawSample : 0.000_001
                updateRTT(sample: sample, ackDelay: Double(f.ackDelay) / 1_000_000.0)
                rs.rtt = latestRTT
            }
            firstSentAt = newest.at
            let sendInt = durationSeconds(newest.at - newest.firstSentAt)
            let ackInt = durationSeconds(now - newest.deliveredAt)
            let interval = max(sendInt, ackInt)
            let floor = minRTT > 0 ? minRTT : 0.001
            if interval >= floor / 2.0 && interval > 0 {
                rs.rate = Double(delivered &- newest.delivered) / interval
            }
            rs.priorDelivered = newest.delivered
            rs.appLimited = newest.appLimited
        }

        if appLimitedUntil > 0 && delivered > appLimitedUntil {
            appLimitedUntil = 0
        }
        ptoCount = 0
        detectLost(now: now)
        cc.onAck(now: now, delivered: delivered, rs: rs, inflight: inflight)
        compactUnacked()
    }

    private func updateRTT(sample: Double, ackDelay rawDelay: Double) {
        guard sample > 0 else { return }
        latestRTT = sample
        if minRTT == 0 || sample < minRTT {
            minRTT = sample
        }
        let delay = min(rawDelay, cfg.maxAckDelaySeconds)
        var adj = sample
        if sample - delay >= minRTT {
            adj = sample - delay
        }
        if srtt == 0 {
            srtt = adj
            rttvar = adj / 2.0
            return
        }
        let diff = abs(srtt - adj)
        rttvar = (3.0 * rttvar + diff) / 4.0
        srtt = (7.0 * srtt + adj) / 8.0
    }

    private func onFramesAcked(_ p: SentPacket, notifyByStream: inout [UInt64: @Sendable () -> Void]) {
        for f in p.frames {
            switch f.type {
            case .stream:
                if let s = stream(for: f.id) {
                    let obs = s.withLock { () -> (@Sendable () -> Void)? in
                        s.acked.add(f.off, f.off &+ f.len)
                        s.retx.remove(f.off, f.off &+ f.len)
                        if f.fin {
                            s.finAcked = true
                        }
                        return s.releaseAckedLocked()
                    }
                    if let obs { notifyByStream[f.id] = obs }
                }
            case .open:
                if let s = stream(for: f.id) {
                    s.withLock { s.openAcked = true }
                }
            case .reset:
                if let s = stream(for: f.id) {
                    s.withLock { s.resetAcked = true }
                }
            default:
                break
            }
        }
    }

    private func detectLost(now: ContinuousClock.Instant) {
        lossTime = nil
        guard haveAcked else { return }
        let rtt = max(latestRTT, srtt)
        let delaySec = max(0.001, rtt * 9.0 / 8.0 + reo.extraSeconds(minRTT: minRTT))
        reo.decay(now: now, srtt: srtt)

        var idx = unackedHead
        while idx < unacked.count {
            defer { idx += 1 }
            guard let p = unacked[idx] else { continue }
            if p.pn > largestAcked { break }

            var ref = p.at
            var countOK = reo.countRule
            if let repAt = p.repairedAt {
                ref = repAt + durationFromSeconds(Double(Self.rebuiltRepeat) * copyGapSeconds())
                countOK = false
            }
            if let lca = p.lastCopyAt, lca > ref {
                ref = lca
                countOK = false
            }
            let age = durationSeconds(now - ref)
            if (countOK && largestAcked >= p.pn &+ Self.packetThresh) || age >= delaySec {
                unacked[idx] = nil
                inflight -= p.size
                cc.fateOf(phase: p.phase, bytes: p.size, lost: true)
                if !p.copied {
                    tailOnFate(lost: true)
                }
                lostCount &+= 1
                reo.declared(pn: p.pn, repairable: p.repairedAt != nil, phase: p.phase, bytes: p.size, copied: p.copied)
                onLost(p)
                continue
            }
            let due = ref + durationFromSeconds(delaySec)
            if lossTime == nil || due < lossTime! {
                lossTime = due
            }
            if ref == p.at {
                break
            }
        }
    }

    private func onLost(_ p: SentPacket) {
        for f in p.frames {
            switch f.type {
            case .stream:
                if let s = stream(for: f.id) {
                    s.withLock {
                        guard !s.resetSent && !s.resetRecv else { return }
                        s.retx.add(f.off, f.off &+ f.len)
                        s.retxTries[f.off] = min(f.tries &+ 1, Self.maxCopies)
                        s.retx.trimBelow(s.sendBase)
                        for a in s.acked.overlapping(f.off, f.off &+ f.len) {
                            s.retx.remove(a.start, a.end)
                        }
                        if f.fin && !s.finAcked {
                            s.finSent = false
                        }
                    }
                }
            case .open:
                if let s = stream(for: f.id) {
                    s.withLock {
                        if !s.openAcked {
                            s.openSent = false
                        }
                    }
                }
            case .maxData, .reset:
                ctrl.append(CtrlFrame(type: f.type, id: f.id, max: f.max, code: f.code))
            case .ackFreq:
                if f.id == afSeq {
                    ctrl.append(CtrlFrame(type: .ackFreq, id: f.id, max: f.max, off: f.off))
                }
            default:
                break
            }
        }
    }

    private func compactUnacked() {
        while unackedHead < unacked.count && unacked[unackedHead] == nil {
            unackedHead += 1
        }
        if unackedHead > 0 && unackedHead >= unacked.count - unackedHead {
            unacked.removeFirst(unackedHead)
            unackedHead = 0
        }
    }

    // MARK: - Timers & Zero-Hz Sleep Scheduling

    private func ptoFrom() -> ContinuousClock.Instant? {
        guard let le = lastEliciting else { return nil }
        if let ts = tailSentAt, ts > le { return ts }
        return le
    }

    private func ptoSeconds() -> Double {
        let s = srtt > 0 ? srtt : cfg.initialRTTSeconds
        var v = srtt > 0 ? rttvar : cfg.initialRTTSeconds / 2.0
        if 4.0 * v < 0.001 {
            v = 0.00025
        }
        let scale = Double(1 << min(ptoCount, 10))
        return (s + 4.0 * v + cfg.maxAckDelaySeconds) * scale
    }

    private func keepsAlive() -> Bool {
        cfg.keepaliveSeconds > 0 && inflight == 0 && openStreamCount > 0
    }

    private func onTimers(now: ContinuousClock.Instant) {
        if cfg.idleTimeoutSeconds > 0 && durationSeconds(now - lastRecv) > cfg.idleTimeoutSeconds {
            cfg.log?("stream: idle for \(Int(cfg.idleTimeoutSeconds))s -> closing")
            close()
            return
        }
        if keepsAlive() && !pingDue && durationSeconds(now - lastSendAt) >= cfg.keepaliveSeconds {
            pingDue = true
        }
        if let lt = lossTime, now >= lt {
            detectLost(now: now)
            compactUnacked()
        }
        if inflight > 0, let from = ptoFrom(), durationSeconds(now - from) >= ptoSeconds() {
            ptoCount = min(ptoCount + 1, 10)
            ptoTotal &+= 1
            probesDue = Self.maxPTOProbes
            lastEliciting = now
        }
        if let ad = ackDue, now >= ad {
            ackNow = true
        }
        let mp = cfg.maxPacket()
        if mp >= Self.minPacketBytes {
            tailOnTimer(now: now, maxPacket: mp)
        }
    }

    private func rescheduleTimer(now: ContinuousClock.Instant) {
        guard let timer = deadlineTimer else { return }
        var next: ContinuousClock.Instant?
        func consider(_ t: ContinuousClock.Instant?) {
            guard let t else { return }
            if next == nil || t < next! {
                next = t
            }
        }
        consider(ackDue)
        consider(lossTime)
        if cfg.idleTimeoutSeconds > 0 {
            consider(lastRecv + durationFromSeconds(cfg.idleTimeoutSeconds + 0.005))
        }
        if keepsAlive() {
            consider(lastSendAt + durationFromSeconds(cfg.keepaliveSeconds))
        }
        consider(tailDue)
        if let firstCopy = laterCopies.first {
            consider(firstCopy.at)
        }
        if inflight > 0, let from = ptoFrom() {
            consider(from + durationFromSeconds(ptoSeconds()))
        }
        let mp = cfg.maxPacket()
        if wantSend() && inflight + mp <= cc.cwnd() {
            consider(nextSend - durationFromSeconds(Self.pacingQuantumSec))
        }

        guard let target = next else {
            // Truly 0 Hz when idle with no timeouts armed
            if !armedTimerDisarmed {
                timer.schedule(deadline: .distantFuture)
                armedTimerDisarmed = true
                armedTimerTarget = nil
            }
            return
        }
        var waitSec = max(0.0, durationSeconds(target - now))
        if mp < Self.minPacketBytes && waitSec < Self.noPacketPollSec {
            // Underlying link is momentarily unavailable: poll gently at 20ms instead of busy-spinning.
            waitSec = Self.noPacketPollSec
        }
        let effectiveTarget = now + durationFromSeconds(waitSec)
        if !armedTimerDisarmed, let prev = armedTimerTarget {
            let delta = durationSeconds(effectiveTarget - prev)
            if waitSec > 1.0 {
                if abs(delta) < 0.5 { return }
            } else {
                // Skip redundant kevent timer reschedules when deadline hasn't moved significantly earlier
                // and stays within 1ms of the already-armed wakeup.
                if delta >= -0.0005 && delta <= 0.001 { return }
            }
        }
        let waitNs = Int(min(waitSec, 3600.0) * 1_000_000_000.0)
        // Use tighter leeway for active RTT/pacing (<50ms), relaxed leeway for idle keepalive/timeout
        let leeway: DispatchTimeInterval = waitSec > 1.0 ? .milliseconds(250) : .microseconds(250)
        timer.schedule(deadline: .now() + .nanoseconds(waitNs), leeway: leeway)
        armedTimerDisarmed = false
        armedTimerTarget = effectiveTarget
    }

    // MARK: - Sending, Pacing & Dynamic ACKFREQ / MAXDATA

    private func hasUnsent() -> Bool {
        for s in allStreamsSnapshot() {
            let u = s.withLock {
                !s.resetSent && !s.resetRecv && (s.sendNext < s.finOffLocked() || !s.retx.isEmpty)
            }
            if u { return true }
        }
        return false
    }

    private func wantSend() -> Bool {
        if !ctrl.isEmpty || probesDue > 0 || pingDue { return true }
        let connCredit = connPeerMax > connSent
        for s in allStreamsSnapshot() {
            let w = s.withLock { s.hasSendableLocked(connCredit: connCredit) }
            if w { return true }
        }
        return false
    }

    private func queueAckFrequency() {
        guard srtt > 0 else { return }
        let mp = max(Self.minPacketBytes, cfg.maxPacket())
        let every = min(max(cc.cwnd() / (4 * mp), 1), Self.ackEvery)
        let delay = min(max(srtt / 4.0, 0.001), cfg.maxAckDelaySeconds)
        if every == afThresh && delay > afDelay * 0.75 && delay < afDelay * 1.25 {
            return
        }
        afSeq &+= 1
        afThresh = every
        afDelay = delay
        ctrl.append(CtrlFrame(type: .ackFreq, id: afSeq, max: UInt64(every), off: UInt64(delay * 1_000_000.0)))
    }

    private func queueWindowUpdates() {
        backlog = 0
        let ss = allStreamsSnapshot()
        var consumedSum: UInt64 = 0
        var resets: [(TsubasaStream, UInt8)] = []
        for s in ss {
            s.withLock {
                if s.wantReset && !s.resetSent {
                    resets.append((s, s.resetCode))
                }
                consumedSum &+= s.consumedTotalLocked()
                if !s.resetSent && !s.resetRecv {
                    backlog &+= (s.finOffLocked() &- s.sendNext) &+ s.retx.totalSize
                }
                if !s.finRecv && !s.resetRecv && !s.resetSent {
                    let c = s.consumedTotalLocked()
                    if s.recvMax &- c < cfg.streamWindow / 2 {
                        s.recvMax = c &+ cfg.streamWindow
                        ctrl.append(CtrlFrame(type: .maxData, id: s.id, max: s.recvMax))
                    }
                }
            }
        }
        for (s, code) in resets {
            resetStream(s, code: code)
        }
        connConsumed = connConsumedBase &+ consumedSum
        if connRecvMax &- connConsumed < cfg.connWindow / 2 {
            connRecvMax = connConsumed &+ cfg.connWindow
            ctrl.append(CtrlFrame(type: .maxData, id: 0, max: connRecvMax))
        }
    }

    private func sendAll(now initialNow: ContinuousClock.Instant) {
        var now = initialNow
        sendCopies(now: now)
        queueWindowUpdates()
        queueAckFrequency()

        if backlog == 0 && inflight > 0 {
            tailOnIdle(now: now)
        }
        if inflight == 0 && backlog > 0 && backlog <= UInt64(Self.maxShortBurst) && burstLeft <= 0 {
            let rtt = srtt > 0 ? srtt : cfg.initialRTTSeconds
            burstLeft = Int(backlog)
            burstRate = Double(backlog) / max(0.001, rtt / 4.0)
        }
        let bdp = cc.bdp()
        if (cc.bandwidth > 0 && UInt64(inflight) &+ backlog < UInt64(bdp))
            || (cc.bandwidth == 0 && backlog < UInt64(cfg.maxPacket()) && inflight < cc.cwnd())
        {
            appLimitedUntil = max(appLimitedUntil, delivered &+ UInt64(inflight) &+ backlog &+ 1)
        }

        for _ in 0..<1024 {
            let mp = cfg.maxPacket()
            if mp < Self.minPacketBytes { return }
            let probe = probesDue > 0
            let cwndOK = inflight + mp <= cc.cwnd()
            if !probe && !(cwndOK && durationSeconds(nextSend - now) <= Self.pacingQuantumSec) {
                if ackNow {
                    _ = sendPacket(now: now, maxPacket: mp, withData: false)
                }
                if !wantSend() {
                    tailOnIdle(now: now)
                }
                return
            }
            let (sent, eliciting) = sendPacket(now: now, maxPacket: mp, withData: true)
            if !sent {
                if cwndOK && !hasUnsent() {
                    appLimitedUntil = delivered &+ UInt64(inflight) &+ 1
                    tailOnIdle(now: now)
                }
                return
            }
            if probe && eliciting {
                probesDue -= 1
            }
            if !eliciting {
                return
            }
            now = .now
        }
    }

    private func sendPacket(now: ContinuousClock.Instant, maxPacket: Int, withData: Bool) -> (sent: Bool, eliciting: Bool) {
        pn &+= 1
        let curPN = pn
        newData = false

        var b: [UInt8] = []
        b.reserveCapacity(maxPacket)
        StreamWireCodec.appendUvarint(&b, curPN)

        var hasAck = false
        let ackRides = !ackNow
        if ackNow || (ackDue != nil && withData) {
            let ranges = recvd.ackRanges(maxCount: Self.maxAckRanges)
            if !ranges.isEmpty {
                // Rebuilt reports MUST precede ACK so peer marks packets rebuilt before processing ACK
                for r in rebuiltReports {
                    StreamWireCodec.appendRebuilt(&b, first: r.first, bitmap: r.bitmap)
                }
                let delayUs: UInt64
                if let la = largestAt {
                    delayUs = UInt64(max(0.0, durationSeconds(now - la) * 1_000_000.0))
                } else {
                    delayUs = 0
                }
                StreamWireCodec.appendAck(&b, ranges: ranges, delayUs: delayUs)
                hasAck = true
            }
        }

        var frames: [SentFrame] = []
        if withData {
            fill(into: &b, maxPacket: maxPacket, frames: &frames)
            if frames.isEmpty && pingDue && probesDue == 0 {
                b.append(StreamFrameType.ping.rawValue)
                frames.append(SentFrame(type: .ping))
            }
            if frames.isEmpty && probesDue > 0 {
                if !probeData(into: &b, maxPacket: maxPacket, frames: &frames) {
                    b.append(StreamFrameType.ping.rawValue)
                    frames.append(SentFrame(type: .ping))
                }
            }
        }

        if frames.isEmpty && (!hasAck || ackRides) {
            pn &-= 1
            return (false, false)
        }

        if hasAck {
            ackNow = false
            ackDue = nil
            elicitedNoAck = 0
            lastGapAckAt = now
            rebuiltSent()
            if !rebuiltReports.isEmpty {
                ackDue = now + durationFromSeconds(copyGapSeconds())
            }
        }

        let carriesData = frames.contains { $0.type == .stream || $0.type == .datagram }
        let pktData = Data(b)
        _ = cfg.send(pktData)

        let copies = copiesFor(frames, size: b.count)
        if copies > 0 {
            let gap = copyGapSeconds()
            for i in 1...copies {
                let lc = LaterCopy(at: now + durationFromSeconds(Double(i) * gap), bytes: pktData)
                let idx = laterCopies.firstIndex { $0.at > lc.at } ?? laterCopies.count
                laterCopies.insert(lc, at: idx)
            }
        }

        if frames.isEmpty {
            return (true, false)
        }

        pingDue = false
        lastSendAt = now
        if inflight == 0 {
            firstSentAt = now
            deliveredAt = now
        }
        let limited = appLimitedUntil > 0 || !carriesData || cc.mode == .probeRTT
        let phase = copies > 0 ? StreamBBR.phaseUncounted : cc.phase(appLimited: limited)
        let lastCopyAt: ContinuousClock.Instant? = copies > 0
            ? (now + durationFromSeconds(Double(copies) * copyGapSeconds()))
            : nil
        let sp = SentPacket(
            pn: curPN,
            at: now,
            size: b.count,
            frames: frames,
            delivered: delivered,
            deliveredAt: deliveredAt,
            firstSentAt: firstSentAt,
            appLimited: limited,
            phase: phase,
            copied: copies > 0,
            lastCopyAt: lastCopyAt
        )
        unacked.append(sp)
        inflight += b.count
        lastEliciting = now
        if carriesData {
            tailOnSent(packet: sp, bytes: pktData, fresh: newData, now: now)
        }

        let rtt = srtt > 0 ? srtt : cfg.initialRTTSeconds
        var rate = cc.pacingRate(srtt: rtt)
        if burstLeft > 0 {
            rate = max(rate, burstRate)
            burstLeft -= b.count
        }
        if rate > 0 {
            let gap = Double(b.count) / rate
            let floor = now - .milliseconds(2)
            if nextSend < floor {
                nextSend = floor
            }
            nextSend = nextSend + durationFromSeconds(gap)
        }
        return (true, true)
    }

    private func fill(into b: inout [UInt8], maxPacket: Int, frames: inout [SentFrame]) {
        while let f = ctrl.first {
            let startCount = b.count
            switch f.type {
            case .maxData:
                StreamWireCodec.appendMaxData(&b, id: f.id, max: f.max)
            case .reset:
                StreamWireCodec.appendReset(&b, id: f.id, code: f.code)
            case .ackFreq:
                StreamWireCodec.appendAckFreq(&b, seq: f.id, every: f.max, delayUs: f.off)
            default:
                break
            }
            if b.count > maxPacket {
                b.removeSubrange(startCount..<b.count)
                break
            }
            frames.append(SentFrame(type: f.type, id: f.id, off: f.off, max: f.max, code: f.code))
            ctrl.removeFirst()
        }

        let ss = allStreamsSnapshot()
        guard !ss.isEmpty else { return }
        let n = ss.count
        for pass in 0..<2 {
            let retxPass = (pass == 0)
            for k in 0..<n {
                let s = ss[(Int(pn) + k) % n]
                if maxPacket - b.count - StreamWireConstants.streamFrameOverhead <= 0 {
                    return
                }
                fillStream(s, into: &b, maxPacket: maxPacket, frames: &frames, retx: retxPass)
            }
        }
    }

    private func fillStream(_ s: TsubasaStream, into b: inout [UInt8], maxPacket: Int, frames: inout [SentFrame], retx: Bool) {
        s.withLock {
            guard !s.resetSent && !s.resetRecv else { return }
            if s.local && !s.openSent {
                let startLen = b.count
                StreamWireCodec.appendOpen(&b, id: s.id, addr: s.addr)
                if b.count + StreamWireConstants.streamFrameOverhead < maxPacket {
                    frames.append(SentFrame(type: .open, id: s.id))
                    s.openSent = true
                } else {
                    b.removeSubrange(startLen..<b.count)
                    return
                }
            }
            while true {
                let room = maxPacket - b.count - StreamWireConstants.streamFrameOverhead
                if room <= 0 { return }

                var off: UInt64 = 0
                var n: UInt64 = 0
                var tries: UInt8 = 0
                var fin = false
                let fo = s.finOffLocked()

                if retx {
                    if let r = s.retx.first {
                        off = r.start
                        n = r.end - r.start
                        tries = s.retxTries.removeValue(forKey: off) ?? 0
                        if n > UInt64(room) {
                            n = UInt64(room)
                            if tries > 0 {
                                s.retxTries[off &+ n] = tries
                            }
                        }
                        s.retx.remove(off, off &+ n)
                    } else if s.writeClosed && !s.finSent && s.sendNext == fo && s.acked.covers(s.sendBase, fo) {
                        off = fo
                        n = 0
                        fin = true
                    } else {
                        return
                    }
                } else {
                    var end = fo
                    var limit = s.peerMax
                    if connPeerMax > connSent {
                        let cl = s.sendNext &+ (connPeerMax - connSent)
                        if cl < limit { limit = cl }
                    } else {
                        limit = s.sendNext
                    }
                    if end > limit { end = limit }
                    if s.sendNext >= end {
                        if s.writeClosed && !s.finSent && s.sendNext == fo {
                            off = s.sendNext
                            n = 0
                            fin = true
                        } else {
                            return
                        }
                    } else {
                        off = s.sendNext
                        n = min(end - s.sendNext, UInt64(room))
                        s.sendNext &+= n
                        connSent &+= n
                        newData = true
                    }
                }

                if s.writeClosed && off &+ n == fo && !s.finAcked {
                    fin = true
                }
                if !s.hasLocked(off: off, length: n) {
                    continue
                }
                StreamWireCodec.appendStreamHeader(&b, id: s.id, off: off, length: n, fin: fin)
                if n > 0 {
                    s.appendBytesLocked(into: &b, off: off, length: n)
                }
                frames.append(SentFrame(type: .stream, id: s.id, off: off, len: n, fin: fin, tries: tries))
                if fin {
                    s.finSent = true
                }
                if n == 0 { return }
            }
        }
    }

    private func probeData(into b: inout [UInt8], maxPacket: Int, frames: inout [SentFrame]) -> Bool {
        var idx = unackedHead
        while idx < unacked.count {
            defer { idx += 1 }
            guard let p = unacked[idx] else { continue }
            var added = false
            for var f in p.frames where f.type == .stream {
                guard let s = stream(for: f.id) else { continue }
                s.withLock {
                    var ok = s.hasLocked(off: f.off, length: f.len) && !s.acked.covers(f.off, f.off &+ f.len)
                    if !ok && f.fin && !s.finAcked {
                        // Pure FIN or acked-data FIN: re-probe the FIN itself instead of falling back to PING.
                        f.off = f.off &+ f.len
                        f.len = 0
                        ok = true
                    }
                    if ok
                        && !s.resetSent && !s.resetRecv
                        && b.count + StreamWireConstants.streamFrameOverhead + Int(f.len) <= maxPacket
                    {
                        StreamWireCodec.appendStreamHeader(&b, id: f.id, off: f.off, length: f.len, fin: f.fin)
                        if f.len > 0 {
                            s.appendBytesLocked(into: &b, off: f.off, length: f.len)
                        }
                        f.tries = min(f.tries &+ 1, Self.maxCopies)
                        frames.append(f)
                        added = true
                    }
                }
            }
            if added { return true }
        }
        return false
    }

    private func resetStream(_ s: TsubasaStream, code: UInt8) {
        let already = s.withLock { () -> Bool in
            let prev = s.resetSent
            s.resetSent = true
            return prev
        }
        needReap = true
        if !already {
            ctrl.append(CtrlFrame(type: .reset, id: s.id, code: code))
        }
        s.fail(.reset(code: code))
    }

    private func reapIfNeeded(now: ContinuousClock.Instant) -> Bool {
        if !needReap, let last = lastReapAt, durationSeconds(now - last) < 0.050 {
            return false
        }
        needReap = false
        lastReapAt = now
        let snapshot = allStreamsSnapshot()
        guard !snapshot.isEmpty else { return false }
        var delta: UInt64 = 0
        var toRemove: [UInt64] = []
        for s in snapshot {
            let (done, c) = s.withLock { (s.finishedLocked(), s.consumedTotalLocked()) }
            if done {
                delta &+= c
                toRemove.append(s.id)
            }
        }
        if !toRemove.isEmpty {
            let ids = toRemove
            sharedLock.withLock { st in
                for id in ids {
                    st.streams.removeValue(forKey: id)
                }
            }
            connConsumedBase &+= delta
            return true
        }
        return false
    }

    private func publishIfNeeded(now: ContinuousClock.Instant, force: Bool) {
        if !force, let last = lastPublishAt, durationSeconds(now - last) < 0.050 {
            return
        }
        lastPublishAt = now
        publish()
    }

    private func publish() {
        var base = StreamStats()
        base.srttMs = srtt * 1000.0
        base.minRttMs = minRTT * 1000.0
        base.bandwidthBps = cc.bandwidth
        base.cwnd = cc.cwnd()
        base.inflight = inflight
        base.tailRepairs = tailRepairsSent
        base.tailRebuilt = tailRebuilt
        base.lost = lostCount
        base.ptos = ptoTotal
        base.lossRate = cc.fateRuns > 0 ? cc.lossDown : -1
        let snapshot = base
        sharedLock.withLock { s in
            var updated = snapshot
            updated.streams = s.streams.count
            s.stats = updated
        }
    }

    // MARK: - Multi-Copy Retransmit Helpers

    private func copyGapSeconds() -> Double {
        let rtt = srtt > 0 ? srtt : cfg.initialRTTSeconds
        return min(max(rtt / 16.0, 0.002), 0.020)
    }

    private func sendCopies(now: ContinuousClock.Instant) {
        var n = 0
        for lc in laterCopies {
            if lc.at > now { break }
            _ = cfg.send(lc.bytes)
            n += 1
        }
        if n > 0 {
            laterCopies.removeFirst(n)
        }
    }

    private func copiesFor(_ frames: [SentFrame], size: Int) -> Int {
        copyCredit = min(copyCredit + size / Self.copyShare, Self.copyCreditMax)
        let want = packetCopies(frames)
        var got = 0
        while got < want && copyCredit >= size {
            copyCredit -= size
            got += 1
        }
        return got
    }

    private func packetCopies(_ frames: [SentFrame]) -> Int {
        var most: UInt8 = 0
        for f in frames where f.type == .stream {
            if f.tries > most { most = f.tries }
        }
        return max(Int(most) - 1, 0)
    }

    // MARK: - Tail-FEC (bit-exact with `internal/stream/tail.go` rc.2.5)

    private func tailOnSent(packet: SentPacket, bytes: Data, fresh: Bool, now: ContinuousClock.Instant) {
        let pn = packet.pn
        tailRing[Int(pn % UInt64(Self.tailRingSize))] = SentRecord(pn: pn, bytes: bytes, sent: packet)
        tailPNs.append(pn)
        while tailPNs.count > Self.tailMax || (pn &- tailPNs[0]) >= Self.tailSpan {
            tailPNs.removeFirst()
        }
        tailBudget = min(tailBudget + Self.tailBudgetShare * Double(bytes.count), 64.0 * Double(bytes.count))
        guard fresh else { return }
        tailDue = nil
        if let sentAt = tailSentAt {
            let quarter = max(srtt / 4.0, 0.002)
            if durationSeconds(now - sentAt) < quarter {
                tailTau = min(2.0 * tailTau, quarter)
            }
            tailSentAt = nil
        }
    }

    private func tailOnFate(lost: Bool) {
        let x = lost ? 1.0 : 0.0
        if tailLossSeen < Self.lossSpan {
            tailLossSeen += 1
        }
        tailLossEWMA += (x - tailLossEWMA) / Double(tailLossSeen)
    }

    private func tailOnSpuriousLoss() {
        guard tailLossSeen > 0 else { return }
        tailLossEWMA = max(0.0, tailLossEWMA - 1.0 / Double(tailLossSeen))
    }

    private func tailOnIdle(now: ContinuousClock.Instant) {
        if cfg.tailRepair && !tailPNs.isEmpty && tailDue == nil {
            tailDue = now + durationFromSeconds(tailTau)
        }
    }

    private func tailOnTimer(now: ContinuousClock.Instant, maxPacket: Int) {
        guard let due = tailDue, now >= due else { return }
        tailDue = nil
        if tailSentAt != nil {
            tailTau = max(tailTau / 2.0, Self.tailTauMinSec)
        }
        var pns = tailPNs
        tailPNs.removeAll(keepingCapacity: true)
        guard tailLossEWMA >= Self.tailMinLoss, !pns.isEmpty else { return }

        let p = tailLossEWMA
        var e = 0
        for num in pns {
            let r = tailRing[Int(num % UInt64(Self.tailRingSize))]
            guard r.pn == num, let b = r.bytes else { return }
            e = max(e, (b.count + 1) / 2 + FECConstants.symOverhead)
        }

        tailSmall = min(tailSmall + durationSeconds(now - tailSmallAt) * Self.smallPerSec, Self.smallPerSec)
        tailSmallAt = now

        var k = pns.count
        var n = Self.tailRepairsFor(p: p, k: k)
        if k == 1 && 2 * e <= Self.smallPacketBytes && tailSmall >= 1.0 {
            tailSmall -= 1.0
        } else {
            let afford = Int(tailBudget / Double(2 * (e + StreamWireConstants.repairHeader)))
            if n > afford {
                var lo = 0
                var hi = k - 1
                while lo < hi {
                    let mid = (lo + hi + 1) / 2
                    if Self.tailRepairsFor(p: p, k: mid) <= afford {
                        lo = mid
                    } else {
                        hi = mid - 1
                    }
                }
                k = lo
            }
            guard k > 0 else { return }
            if k < pns.count {
                pns = Array(pns.suffix(k))
            }
            n = Self.tailRepairsFor(p: p, k: k)
        }

        let first = pns[0]
        var bitmap: UInt64 = 0
        let enc = FECEncoder()
        enc.mixed = true
        for num in pns {
            let idx = Int(num % UInt64(Self.tailRingSize))
            tailRing[idx].sent?.repairedAt = now
            reo.covered(pn: num)
            guard let b = tailRing[idx].bytes else { return }
            bitmap |= 1 << (num &- first)
            let h = (b.count + 1) / 2
            let s = b.startIndex
            _ = enc.addSource(Data(b[s..<s.advanced(by: h)]))
            _ = enc.addSource(Data(b[s.advanced(by: h)...]))
        }
        let (metas, coded) = enc.seal(repairs: 2 * n)
        for i in 0..<metas.count {
            pn &+= 1
            var buf: [UInt8] = []
            buf.reserveCapacity(maxPacket)
            StreamWireCodec.appendUvarint(&buf, pn)
            StreamWireCodec.appendRepair(&buf, first: first, covered: bitmap, seed: metas[i].seed, coded: Array(coded[i]))
            if buf.count > maxPacket { continue }
            tailBudget -= Double(buf.count)
            tailRepairsSent &+= 1
            _ = cfg.send(Data(buf))
        }
        tailSentAt = now
    }

    private func tailOnRepair(_ f: StreamWireFrame, now: ContinuousClock.Instant, notifyByStream: inout [UInt64: @Sendable () -> Void]) {
        let k = f.max.nonzeroBitCount
        guard k > 0, k <= Self.tailMax, !f.data.isEmpty, (f.max & 1) != 0 else { return }
        var set = tailSets.first { $0.first == f.off && $0.bitmap == f.max }
        if set == nil {
            if tailSets.count >= Self.maxTailSets {
                tailSets.removeFirst()
            }
            let created = TailSet(first: f.off, bitmap: f.max, e: f.data.count)
            tailSets.append(created)
            set = created
        }
        guard let activeSet = set, f.data.count == activeSet.e, activeSet.repairs.count < 2 * k else { return }
        activeSet.repairs.append(TailRepair(seed: f.seed, coded: f.data))
        tailDecode(activeSet, now: now, notifyByStream: &notifyByStream)
    }

    private func tailOnData(pn: UInt64, now: ContinuousClock.Instant, notifyByStream: inout [UInt64: @Sendable () -> Void]) {
        let snapshot = tailSets
        for s in snapshot {
            if !s.repairs.isEmpty && pn >= s.first && pn < s.first &+ Self.tailSpan && (s.bitmap & (1 << (pn &- s.first))) != 0 {
                tailDecode(s, now: now, notifyByStream: &notifyByStream)
            }
        }
    }

    private func tailDecode(_ set: TailSet, now: ContinuousClock.Instant, notifyByStream: inout [UInt64: @Sendable () -> Void]) {
        let pns = set.covered()
        var missing = 0
        for num in pns {
            if !recvd.contains(num) {
                missing += 1
            } else {
                let r = recvRing[Int(num % UInt64(Self.recvRingSize))]
                if r.pn != num || r.bytes == nil {
                    dropTailSet(set)
                    return
                }
            }
        }
        if missing == 0 {
            dropTailSet(set)
            return
        }
        if set.repairs.count < 2 * missing {
            return
        }

        let dec = FECDecoder(maxGens: 1, maxBytes: 0)
        for (i, num) in pns.enumerated() {
            guard recvd.contains(num), let b = recvRing[Int(num % UInt64(Self.recvRingSize))].bytes else { continue }
            let h = (b.count + 1) / 2
            let s = b.startIndex
            _ = dec.addSource(gen: 0, idx: 2 * i, payload: Data(b[s..<s.advanced(by: h)]))
            _ = dec.addSource(gen: 0, idx: 2 * i + 1, payload: Data(b[s.advanced(by: h)...]))
        }

        var halves: [Int: (Data?, Data?)] = [:]
        for r in set.repairs {
            let meta = RepairMeta(gen: 0, k: UInt16(2 * pns.count), e: UInt16(set.e), seed: r.seed, mixed: true)
            for got in dec.addRepair(meta, coded: r.coded) where got.reconstructed {
                var pair = halves[got.idx / 2] ?? (nil, nil)
                if got.idx % 2 == 0 { pair.0 = got.payload } else { pair.1 = got.payload }
                halves[got.idx / 2] = pair
            }
        }

        var rebuiltCount = 0
        for (_, h) in halves where h.0 != nil && h.1 != nil {
            rebuiltCount += 1
        }
        if rebuiltCount == missing {
            dropTailSet(set)
        }
        for (i, h) in halves {
            guard let h0 = h.0, let h1 = h.1 else { continue }
            tailRebuilt &+= 1
            addRebuiltReport(pn: pns[i])
            var full = Data(capacity: h0.count + h1.count)
            full.append(h0)
            full.append(h1)
            onPacket(full, now: now, notifyByStream: &notifyByStream)
        }
    }

    private func dropTailSet(_ set: TailSet) {
        if let idx = tailSets.firstIndex(where: { $0 === set }) {
            tailSets.remove(at: idx)
        }
    }

    private func addRebuiltReport(pn: UInt64) {
        for i in 0..<rebuiltReports.count {
            if pn >= rebuiltReports[i].first && pn < rebuiltReports[i].first &+ 64 {
                rebuiltReports[i].bitmap |= 1 << (pn &- rebuiltReports[i].first)
                rebuiltReports[i].left = Self.rebuiltRepeat
                return
            }
        }
        if rebuiltReports.count >= Self.maxRebuiltReps {
            rebuiltReports.removeFirst()
        }
        rebuiltReports.append(RebuiltReport(first: pn, bitmap: 1, left: Self.rebuiltRepeat))
    }

    private func rebuiltSent() {
        var keep: [RebuiltReport] = []
        keep.reserveCapacity(rebuiltReports.count)
        for var r in rebuiltReports {
            r.left -= 1
            if r.left > 0 { keep.append(r) }
        }
        rebuiltReports = keep
    }

    private func onRebuilt(first: UInt64, bitmap: UInt64) {
        var idx = unackedHead
        while idx < unacked.count {
            defer { idx += 1 }
            guard let p = unacked[idx] else { continue }
            if p.pn < first { continue }
            if p.pn >= first &+ 64 { break }
            if (bitmap & (1 << (p.pn &- first))) != 0 {
                p.rebuilt = true
            }
        }
    }

    private static func tailRepairsFor(p: Double, k: Int) -> Int {
        if k <= 1 || p >= 1.0 { return max(1, k) }
        if p <= 0.0 { return 1 }
        let lostOfK = binomRow(n: k, p: p)
        var lo = 1
        var hi = k
        while lo < hi {
            let r = (lo + hi) / 2
            if roundFailsOf(lostOfK: lostOfK, p: p, r: r) <= tailFail {
                hi = r
            } else {
                lo = r + 1
            }
        }
        return lo
    }

    private static func roundFailsOf(lostOfK: [Double], p: Double, r: Int) -> Double {
        let row = binomRow(n: 2 * r, p: p)
        var more = [Double](repeating: 0, count: 2 * r + 1)
        var sum = 0.0
        for m in stride(from: 2 * r, through: 0, by: -1) {
            more[m] = sum
            sum += row[m]
        }
        var fail = 0.0
        for d in 1..<lostOfK.count {
            let pd = lostOfK[d]
            if pd < 1e-12 { continue }
            let m = 2 * r - 2 * d
            if m < 0 {
                fail += pd
            } else {
                fail += pd * more[m]
            }
        }
        return fail
    }

    private static func binomRow(n: Int, p: Double) -> [Double] {
        var row = [Double](repeating: 0, count: n + 1)
        let step = log(p) - log1p(-p)
        var lg = Double(n) * log1p(-p)
        row[0] = exp(lg)
        for i in 0..<n {
            lg += log(Double(n - i) / Double(i + 1)) + step
            row[i + 1] = exp(lg)
        }
        return row
    }

    private func durationFromSeconds(_ s: Double) -> Duration {
        let ns = Int64(max(0.0, s) * 1_000_000_000.0)
        return .nanoseconds(ns)
    }
}
