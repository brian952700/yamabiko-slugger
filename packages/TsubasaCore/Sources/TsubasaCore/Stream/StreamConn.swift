// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os

// MARK: - Public Errors, Config & Stats

public enum StreamError: Error, LocalizedError, Equatable, Sendable {
    case closed
    case reset(code: UInt8)
    case timeout
    case addressTooLong
    case datagramTooLarge
    case unavailable

    public var errorDescription: String? {
        switch self {
        case .closed: return "stream: connection closed"
        case .reset(let c): return "stream: reset (code=\(c))"
        case .timeout: return "stream: read deadline exceeded"
        case .addressTooLong: return "stream: address exceeds 255 bytes"
        case .datagramTooLarge: return "stream: datagram too large for a packet"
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
    public var repairs: UInt64 = 0
    public var repairedStripes: UInt64 = 0
    public var rebuilt: UInt64 = 0
    public var stripes: UInt64 = 0
    public var stripePackets: UInt64 = 0
    public var repairsIn: UInt64 = 0
    public var repairsLate: UInt64 = 0
    public var repairsOver: UInt64 = 0
    public var lost: UInt64 = 0
    public var ptos: UInt64 = 0
    public var sentBytes: UInt64 = 0
    public var sentPackets: UInt64 = 0
    public var deliveredBytes: UInt64 = 0
    public var packetTurns: UInt64 = 0
    public var timerTurns: UInt64 = 0
    public var signalTurns: UInt64 = 0
    public var flushes: UInt64 = 0
    public var mode: String = "startup"
    public var pacingRateBps: Double = 0
    public var lossFactor: Double = 1.0
    public var kneeBps: Double = 0
    public var packetLoss: Double = 0
    public var lossRate: Double = -1
    public var keepMs: Double = 0

    public init() {}
}

public struct StreamConfig: Sendable {
    /// Protocol-assumed initial receive windows (`tsubasa/internal/stream/conn.go`).
    public static let protocolInitialStreamWindow: UInt64 = 8 << 20
    public static let protocolInitialConnWindow: UInt64 = 32 << 20

    public var client: Bool
    /// Transmits one stream packet; `filler` is true for reports/pings/window-updates carrying no user payload.
    public var send: @Sendable (Data, Bool) -> Bool
    /// Optional batch transmitter `(packets, fillers)` matching `Config.SendBatch`.
    public var sendBatch: (@Sendable ([Data], [Bool]) -> Bool)?
    /// Optional path-directed transmitter `(path, packet, filler)` for `Cap312` multi-path stream striping.
    public var sendOnPath: (@Sendable (UInt8, Data, Bool) -> Bool)?
    /// Optional path-directed batch transmitter `(path, packets, fillers)`.
    public var sendBatchOnPath: (@Sendable (UInt8, [Data], [Bool]) -> Bool)?
    /// Wire overhead around each stream packet (`link.streamOverhead()`).
    public var overhead: Int
    /// Unified per-path congestion-control account (`link.steadyEstimator()`).
    public var path: @Sendable () -> PathEstimator
    /// Optional multi-path list returning active `(pathID, PathEstimator)` pairs for `Cap312` lane striping.
    public var paths: (@Sendable () -> [(id: UInt8, account: PathEstimator)])?
    /// Reports whether the peer supports `Cap310` wide tallies.
    public var reads310: (@Sendable () -> Bool)?
    /// Reports whether the peer supports `Cap312` stream frames (`0x10`–`0x1F`), brief stripes, and multi-path lanes.
    public var reads312: (@Sendable () -> Bool)?
    /// Called immediately before `maxPacket()` when a stream report is due (`again` = repeating with no new arrivals).
    public var reporting: (@Sendable (Bool) -> Void)?
    public var maxPacket: @Sendable () -> Int
    public var resume: CCResume?
    public var streamWindow: UInt64
    public var connWindow: UInt64
    public var sendBuffer: Int
    public var maxRecvSpan: Int
    public var maxRecvSets: Int
    public var maxStreams: Int
    public var maxAckDelaySeconds: Double
    public var initialRTTSeconds: Double
    public var initialMSS: Int
    public var tailRepair: Bool
    public var idleTimeoutSeconds: Double
    public var keepaliveSeconds: Double
    public var log: (@Sendable (String) -> Void)?

    public init(
        client: Bool = true,
        send: @escaping @Sendable (Data, Bool) -> Bool,
        sendBatch: (@Sendable ([Data], [Bool]) -> Bool)? = nil,
        sendOnPath: (@Sendable (UInt8, Data, Bool) -> Bool)? = nil,
        sendBatchOnPath: (@Sendable (UInt8, [Data], [Bool]) -> Bool)? = nil,
        overhead: Int = 0,
        path: (@Sendable () -> PathEstimator)? = nil,
        paths: (@Sendable () -> [(id: UInt8, account: PathEstimator)])? = nil,
        reads310: (@Sendable () -> Bool)? = nil,
        reads312: (@Sendable () -> Bool)? = nil,
        reporting: (@Sendable (Bool) -> Void)? = nil,
        maxPacket: @escaping @Sendable () -> Int,
        resume: CCResume? = nil,
        streamWindow: UInt64? = nil,
        connWindow: UInt64? = nil,
        sendBuffer: Int? = nil,
        maxRecvSpan: Int? = nil,
        maxRecvSets: Int? = nil,
        maxStreams: Int? = nil,
        initialRTTSeconds: Double = 0.250,
        initialMSS: Int = 1200,
        tailRepair: Bool = true,
        idleTimeoutSeconds: Double = 0.0,
        keepaliveSeconds: Double? = nil,
        log: (@Sendable (String) -> Void)? = nil
    ) {
        self.client = client
        self.send = send
        self.sendBatch = sendBatch
        self.sendOnPath = sendOnPath
        self.sendBatchOnPath = sendBatchOnPath
        self.overhead = max(0, overhead)
        let rttSeed = initialRTTSeconds > 0 ? initialRTTSeconds : 0.300
        if let path {
            self.path = path
        } else {
            let fallback = PathEstimator()
            fallback.sizes(mss: max(1200, initialMSS))
            self.path = { fallback }
        }
        self.paths = paths
        self.reads310 = reads310
        self.reads312 = reads312
        self.reporting = reporting
        self.maxPacket = maxPacket
        self.resume = resume
        // Keep iOS Jetsam redline: 8 MiB streamWindow / 32 MiB connWindow / 1 MiB sendBuffer on iOS.
        // On macOS v312.25: allow single stream up to ConnWindow / 2 (16 MiB) and 4096 streams.
        let effConnWin = connWindow ?? Self.protocolInitialConnWindow
        self.connWindow = effConnWin
        self.maxRecvSpan = maxRecvSpan ?? (1 << 18)
        self.maxRecvSets = maxRecvSets ?? (1 << 12)
        #if os(iOS)
        self.streamWindow = streamWindow ?? Self.protocolInitialStreamWindow
        self.sendBuffer = sendBuffer ?? (1 << 20)
        self.keepaliveSeconds = keepaliveSeconds ?? 25.0
        self.maxStreams = max(1, maxStreams ?? 1024)
        #else
        self.streamWindow = streamWindow ?? max(Self.protocolInitialStreamWindow, effConnWin / 2)
        self.sendBuffer = sendBuffer ?? (8 << 20)
        self.keepaliveSeconds = keepaliveSeconds ?? 20.0
        self.maxStreams = max(1, maxStreams ?? 4096)
        #endif
        self.maxAckDelaySeconds = 0.005
        self.initialRTTSeconds = rttSeed
        self.initialMSS = max(1200, initialMSS)
        self.tailRepair = tailRepair
        self.idleTimeoutSeconds = idleTimeoutSeconds
        self.log = log
    }
}

// MARK: - TsubasaStream (Reliable Ordered Bidirectional Stream + Unreliable Datagrams)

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
    let local: Bool

    private weak var conn: StreamConn?
    private let cond = NSCondition()
    private let sendBufferLimit: Int
    private let streamWindowLimit: UInt64
    private let initialMSS: Int

    var remoteAddr: String
    var accepted: Bool = false

    // Sending state (guarded by `cond`)
    private var sendQ = StreamByteQueue()
    var sendNext: UInt64 = 0
    var unackedBytes: UInt64 = 0
    var writeClosed: Bool = false
    var finSent: Bool = false
    var finAcked: Bool = false
    var fed: Bool = false
    var writeBackpressured: Bool = false
    var peerMax: UInt64
    var peerTold: Bool = false
    /// `sendNext` when the peer last spoke of this stream via `fMaxData` (paused-stream fix).
    var heardAt: UInt64 = 0
    var openSent: Bool = false
    var openAcked: Bool = false

    // Receiving state (guarded by `cond`)
    private var readQ = StreamByteQueue()
    var readClosed: Bool = false
    var consumed: UInt64 = 0
    var recvNext: UInt64 = 0
    var recvHigh: UInt64 = 0
    var recvMax: UInt64
    /// What the reader had read when we last emitted `fMaxData` for this stream, and step until next (paused-stream fix).
    var said: UInt64 = 0
    var step: UInt64
    private var pace: UInt64 = 0
    private var took: UInt64 = 0
    private var tookAt: ContinuousClock.Instant? = nil
    private var segs: [OutOfOrderSegment] = []
    private var segBytes: Int = 0
    var finRecv: Bool = false
    var recvFinOff: UInt64 = 0
    private var datagramsIn: [Data] = []

    // Terminal state (guarded by `cond`)
    var resetSent: Bool = false
    var resetRecv: Bool = false
    var resetAcked: Bool = false
    var wantReset: Bool = false
    var cutRequested: Bool = false
    var resetCode: UInt8 = 0
    var streamErr: StreamError?

    private var observer: (@Sendable () -> Void)?
    private var waiterCount: Int = 0

    public var addr: String {
        cond.lock()
        defer { cond.unlock() }
        return remoteAddr
    }

    public var debugStateSummary: String {
        cond.lock()
        defer { cond.unlock() }
        return "id=\(id) recvNext=\(recvNext) recvHigh=\(recvHigh) finRecv=\(finRecv) finOff=\(recvFinOff) readQ=\(readQ.count) segs=\(segs.count) resetRecv=\(resetRecv) resetSent=\(resetSent) err=\(String(describing: streamErr)) finAcked=\(finAcked) unacked=\(unackedBytes) connClosed=\(conn?.isClosed ?? true)"
    }

    init(conn: StreamConn, id: UInt64, addr: String, local: Bool, initialPeerWindow: UInt64) {
        self.conn = conn
        self.id = id
        self.remoteAddr = addr
        self.local = local
        self.sendBufferLimit = conn.cfg.sendBuffer
        self.streamWindowLimit = conn.cfg.streamWindow
        self.initialMSS = conn.cfg.initialMSS
        self.peerMax = initialPeerWindow
        self.recvMax = conn.cfg.streamWindow
        self.step = max(conn.cfg.connWindow / StreamConn.creditStep, 1)
    }

    @inline(__always)
    private func signalWaitersLocked() {
        if waiterCount > 0 {
            cond.broadcast()
        }
    }

    public func setEventObserver(_ handler: (@Sendable () -> Void)?) {
        cond.lock()
        observer = handler
        let shouldFire = handler != nil && (readQ.count > 0 || (finRecv && recvNext >= recvFinOff) || streamErr != nil)
        cond.unlock()
        if shouldFire {
            handler?()
        }
    }

    // MARK: - Blocking API

    public func write(_ data: Data) throws {
        guard !data.isEmpty else { return }
        var offset = 0
        let total = data.count
        while offset < total {
            var targetConn: StreamConn?
            var shouldSignal = false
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
            targetConn = conn
            guard targetConn != nil else {
                cond.unlock()
                throw StreamError.closed
            }
            let room = max(0, sendBufferLimit - sendQ.count)
            let take = min(room, total - offset)
            if take > 0 {
                let had = sendQ.count
                let start = data.startIndex.advanced(by: offset)
                sendQ.push(Data(data[start..<start.advanced(by: take)]))
                offset += take
                shouldSignal = (had == 0)
            }
            cond.unlock()
            if shouldSignal {
                targetConn?.signal()
            }
        }
    }

    public func read(maxBytes: Int = 65536, timeoutSeconds: Double? = nil) throws -> Data {
        let deadline: Date? = timeoutSeconds.map { Date().addingTimeInterval($0) }
        var needSignal = false
        var mayFinish = false
        var outData = Data()
        var targetConn: StreamConn?
        cond.lock()
        while true {
            if readQ.count > 0 {
                outData = readQ.read(maxBytes: maxBytes)
                if !resetRecv && !resetSent {
                    consumed &+= UInt64(outData.count)
                }
                if tellDueLocked(maxPacket: initialMSS) {
                    needSignal = true
                    targetConn = conn
                }
                if readQ.count == 0 && finRecv && recvNext >= recvFinOff {
                    mayFinish = true
                    targetConn = conn
                }
                break
            }
            if finRecv && recvNext >= recvFinOff {
                outData = Data()
                mayFinish = true
                targetConn = conn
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
        if mayFinish {
            targetConn?.noteStreamMayFinish()
        } else if needSignal {
            targetConn?.signal()
        }
        return outData
    }

    // MARK: - Datagram API

    public func sendDatagram(_ data: Data) throws {
        guard let c = conn else { throw StreamError.closed }
        if data.count > c.maxDatagram {
            throw StreamError.datagramTooLarge
        }
        cond.lock()
        let err = streamErr
        let gone = resetSent || resetRecv || writeClosed
        cond.unlock()
        if let err { throw err }
        if gone { throw StreamError.closed }
        try c.enqueueDatagram(stream: self, payload: data)
    }

    public func readDatagram(timeoutSeconds: Double? = nil) throws -> Data {
        let deadline: Date? = timeoutSeconds.map { Date().addingTimeInterval($0) }
        cond.lock()
        while true {
            if !datagramsIn.isEmpty {
                let d = datagramsIn.removeFirst()
                cond.unlock()
                return d
            }
            if finRecv {
                cond.unlock()
                return Data()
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
                if !signaled && datagramsIn.isEmpty && !finRecv && streamErr == nil && !readClosed {
                    cond.unlock()
                    throw StreamError.timeout
                }
            } else {
                waiterCount += 1
                cond.wait()
                waiterCount -= 1
            }
        }
    }

    // MARK: - Non-Blocking API (LocalTCPBridge)

    public var availableWriteCapacity: Int {
        cond.lock()
        defer { cond.unlock() }
        if streamErr != nil || writeClosed { return 0 }
        let cap = max(0, sendBufferLimit - sendQ.count)
        if cap == 0 {
            writeBackpressured = true
        }
        return cap
    }

    public var bufferedReadBytes: Int {
        cond.lock()
        defer { cond.unlock() }
        return readQ.count
    }

    public func writeNonBlocking(_ data: Data) -> Int {
        guard !data.isEmpty else { return 0 }
        var shouldSignal = false
        var targetConn: StreamConn?
        cond.lock()
        if streamErr != nil || writeClosed || conn == nil {
            cond.unlock()
            return -1
        }
        let room = max(0, sendBufferLimit - sendQ.count)
        let take = min(room, data.count)
        if take < data.count || sendQ.count + take >= sendBufferLimit {
            writeBackpressured = true
        }
        if take > 0 {
            let had = sendQ.count
            if take == data.count {
                sendQ.push(data)
            } else {
                let s = data.startIndex
                sendQ.push(Data(data[s..<s.advanced(by: take)]))
            }
            if had == 0 {
                shouldSignal = true
                targetConn = conn
            }
        }
        cond.unlock()
        if shouldSignal {
            targetConn?.signal()
        }
        return take
    }

    public func readNonBlocking(maxBytes: Int = 32768) -> NonBlockingReadResult {
        readChunkAndState(maxBytes: maxBytes).result
    }

    public func readChunkAndState(maxBytes: Int = 32768) -> ReadAndStateResult {
        var needSignal = false
        var mayFinish = false
        var targetConn: StreamConn?
        cond.lock()
        let result: NonBlockingReadResult
        if readQ.count > 0 {
            let prev = consumed
            let out = readQ.read(maxBytes: maxBytes)
            if !resetRecv && !resetSent {
                consumed &+= UInt64(out.count)
            }
            if tellDueLocked(maxPacket: initialMSS)
                || (prev >> 18) != (consumed >> 18)
            {
                needSignal = true
                targetConn = conn
            }
            if readQ.count == 0 && finRecv && recvNext >= recvFinOff {
                mayFinish = true
                targetConn = conn
            }
            result = .data(out)
        } else if finRecv && recvNext >= recvFinOff {
            mayFinish = true
            targetConn = conn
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
        if writeCap == 0 && streamErr == nil && !writeClosed {
            writeBackpressured = true
        }
        cond.unlock()
        if mayFinish {
            targetConn?.noteStreamMayFinish()
        } else if needSignal {
            targetConn?.signal()
        }
        return ReadAndStateResult(result: result, remainingReadBytes: remRead, availableWriteCapacity: writeCap)
    }

    public func closeWrite() {
        cond.lock()
        writeClosed = true
        signalWaitersLocked()
        let targetConn = conn
        cond.unlock()
        targetConn?.noteStreamMayFinish()
    }

    public func close() {
        cond.lock()
        writeClosed = true
        readClosed = true
        if !resetRecv && !resetSent {
            consumed &+= UInt64(readQ.count)
        }
        readQ.reset()
        segs.removeAll(keepingCapacity: false)
        segBytes = 0
        datagramsIn.removeAll(keepingCapacity: false)
        observer = nil
        signalWaitersLocked()
        let targetConn = conn
        cond.unlock()
        targetConn?.noteStreamMayFinish()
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
        let targetConn = conn
        signalWaitersLocked()
        cond.unlock()
        targetConn?.signal()
        obs?()
    }

    /// Ordered reset (`Stream.Cut()` in `third_party/tsubasa/internal/stream/stream.go`, v312.25):
    /// delivers whatever bytes are already queued and fit in the peer's window before sending `RESET`.
    public func cut(code: UInt8 = 3) {
        cond.lock()
        if !resetSent && !resetRecv && !wantReset {
            cutRequested = true
            resetCode = code
        }
        if streamErr == nil {
            streamErr = .reset(code: code)
        }
        let obs = observer
        let targetConn = conn
        signalWaitersLocked()
        cond.unlock()
        targetConn?.signal()
        obs?()
    }

    // MARK: - Internal Helpers (Called by StreamConn on `connQueue`)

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

    func announceOpenIfNeeded(addr newAddr: String) -> Bool {
        cond.lock()
        defer { cond.unlock() }
        let announce = remoteAddr.isEmpty && !accepted
        remoteAddr = newAddr
        accepted = accepted || announce
        return announce
    }

    func pushDatagram(_ payload: Data) -> (overrun: Bool, notify: (@Sendable () -> Void)?) {
        cond.lock()
        var overrun = false
        var notify: (@Sendable () -> Void)?
        if !resetRecv && !resetSent && !readClosed {
            if datagramsIn.count >= StreamWireConstants.maxDatagramsIn {
                datagramsIn.removeFirst()
                overrun = true
            }
            datagramsIn.append(payload)
            signalWaitersLocked()
            notify = observer
        }
        cond.unlock()
        return (overrun, notify)
    }

    func finOffLocked() -> UInt64 {
        sendNext &+ UInt64(sendQ.count)
    }

    /// Sender-side paused-stream bound (`stream.go:271`): limits each stream since the peer
    /// last sent `fMaxData` for it to at most 1/4 of remaining connection credit so paused
    /// downloads can never exhaust `connWindow` and starve new streams.
    func sendLimitLocked(left: UInt64) -> UInt64 {
        let sentSinceHeard = sendNext >= heardAt ? (sendNext - heardAt) : 0
        let fairShare = heardAt &+ (left &+ sentSinceHeard) / 4
        return min(peerMax, sendNext &+ left, fairShare)
    }

    func finQueuedLocked() -> Bool {
        writeClosed && !cutRequested
    }

    func hasSendableLocked(left: UInt64) -> Bool {
        if resetSent || resetRecv || wantReset { return false }
        if local && !openSent { return true }
        let fo = finOffLocked()
        if sendNext < fo && sendNext < sendLimitLocked(left: left) { return true }
        return finQueuedLocked() && !finSent && sendNext == fo
    }

    func takeBytesLocked(into out: inout [UInt8], length: UInt64) -> Bool {
        let n = Int(length)
        if n > 0 {
            sendQ.appendAt(into: &out, offset: 0, length: n)
            sendQ.discard(n)
            sendNext &+= length
            unackedBytes &+= length
        }
        if !fed {
            fed = true
            return true
        }
        return false
    }

    func wakeWriterAfterTurn() -> (@Sendable () -> Void)? {
        cond.lock()
        fed = false
        signalWaitersLocked()
        var obs: (@Sendable () -> Void)? = nil
        if writeBackpressured && sendQ.count < sendBufferLimit {
            writeBackpressured = false
            obs = observer
        }
        cond.unlock()
        return obs
    }

    func consumedTotalLocked() -> UInt64 {
        consumed
    }

    func writeOffLocked() {
        consumed = max(consumed, recvHigh)
        segs.removeAll(keepingCapacity: false)
        segBytes = 0
    }

    func windowLocked(maxPacket: Int) -> UInt64 {
        guard tookAt != nil else {
            return streamWindowLimit
        }
        var w = 4 &* pace
        w &+= w / (StreamConn.windowStep - 1)
        let floor = UInt64(CCRate.initCwndPackets * max(1200, maxPacket))
        return min(max(w, floor), streamWindowLimit)
    }

    /// Hole-aware reader progress (`stream.go:kept()`, v312.25): bytes arrived ahead of a loss hole
    /// are credited when the application has fewer than `step` unread bytes waiting ahead of the hole.
    func keptLocked() -> UInt64 {
        let unread = recvNext >= consumed ? (recvNext - consumed) : 0
        if unread >= max(step, 1) {
            return consumed
        }
        let aheadOfHole = recvHigh > recvNext ? (recvHigh - recvNext) : 0
        return consumed &+ aheadOfHole
    }

    func recvLimitLocked(maxPacket: Int) -> UInt64 {
        keptLocked() &+ windowLocked(maxPacket: maxPacket)
    }

    func tellDueLocked(maxPacket: Int) -> Bool {
        let win = windowLocked(maxPacket: maxPacket)
        return recvLimitLocked(maxPacket: maxPacket) >= recvMax &+ win / StreamConn.windowStep
            || keptLocked() >= said &+ step
    }

    func readerPaceLocked(now: ContinuousClock.Instant, rttSeconds: Double) {
        guard rttSeconds > 0 else { return }
        let curKept = keptLocked()
        guard let prevAt = tookAt else {
            pace = streamWindowLimit * (StreamConn.windowStep - 1) / (4 * StreamConn.windowStep)
            took = curKept
            tookAt = now
            return
        }
        let elapsed = durationSeconds(now - prevAt)
        guard elapsed >= rttSeconds else { return }
        let trips = UInt64(elapsed / rttSeconds)
        guard trips > 0 else { return }
        let progressed = max(curKept, took)
        let readPerTrip = (progressed - took) / trips
        let decayed = trips >= 63 ? 0 : (pace >> trips)
        pace = max(readPerTrip, decayed)
        took = progressed
        tookAt = now
    }

    func finishedLocked() -> Bool {
        if resetRecv || (resetSent && resetAcked) {
            return true
        }
        let sendDone = writeClosed && finAcked && sendQ.count == 0 && unackedBytes == 0
        let recvDone = finRecv && recvNext >= recvFinOff && (readClosed || readQ.count == 0)
        return sendDone && recvDone
    }

    func ingestData(off: UInt64, data: Data, fin: Bool) -> (deltaHigh: UInt64, resetCode: UInt8?, notify: (@Sendable () -> Void)?, accepted: Bool) {
        let end = off &+ UInt64(data.count)
        cond.lock()
        if resetRecv || resetSent {
            var deltaHigh: UInt64 = 0
            if end > recvHigh {
                deltaHigh = end - recvHigh
                recvHigh = end
            }
            writeOffLocked()
            cond.unlock()
            return (deltaHigh, nil, nil, true)
        }
        let grace = max(StreamConfig.protocolInitialStreamWindow, streamWindowLimit) - streamWindowLimit
        if end > recvMax &+ grace {
            cond.unlock()
            return (0, 2, nil, true)
        }
        // PR #26: always credit recvHigh/connRecvd BEFORE the readClosed reset branch so
        // trailing data after local Close() never permanently leaks connection window.
        var deltaHigh: UInt64 = 0
        if end > recvHigh {
            deltaHigh = end - recvHigh
            recvHigh = end
        }
        if readClosed && end > recvNext && !data.isEmpty {
            writeOffLocked()
            cond.unlock()
            return (deltaHigh, 4, nil, true) // resetStopped
        }
        var delivered = false
        if end > recvNext && !data.isEmpty {
            if off > recvNext {
                keepSegmentLocked(off: off, data: data)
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

    private func keepSegmentLocked(off: UInt64, data: Data) {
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
        if lo > 0 {
            let prev = segs[lo - 1]
            if prev.off &+ UInt64(prev.data.count) >= newEnd {
                return
            }
        }
        if lo < segs.count && segs[lo].off == off {
            if data.count <= segs[lo].data.count {
                return
            }
            let delta = data.count - segs[lo].data.count
            var swallowEnd = lo + 1
            var swallowedBytes = 0
            while swallowEnd < segs.count && (segs[swallowEnd].off &+ UInt64(segs[swallowEnd].data.count)) <= newEnd {
                swallowedBytes += segs[swallowEnd].data.count
                swallowEnd += 1
            }
            segs[lo] = OutOfOrderSegment(off: off, data: data)
            if swallowEnd > lo + 1 {
                segs.removeSubrange((lo + 1)..<swallowEnd)
            }
            segBytes += delta - swallowedBytes
            return
        }
        var swallowEnd = lo
        var swallowedBytes = 0
        while swallowEnd < segs.count && (segs[swallowEnd].off &+ UInt64(segs[swallowEnd].data.count)) <= newEnd {
            swallowedBytes += segs[swallowEnd].data.count
            swallowEnd += 1
        }
        if swallowEnd > lo {
            segs.removeSubrange(lo..<swallowEnd)
        }
        segs.insert(OutOfOrderSegment(off: off, data: data), at: lo)
        segBytes += data.count - swallowedBytes
    }
}

// MARK: - StreamConn (v310.29 Stripe-Streams + Unified PathEstimator CC + Paused-Stream Fix + 0 Hz Idle)

public final class StreamConn: @unchecked Sendable {
    static let windowStep: UInt64 = 8
    static let creditStep: UInt64 = 32
    private static let ackEvery = 8
    private static let maxPTOProbes = 2
    private static let maxShortBurst = 256 << 10
    private static let maxBatch = 64
    private static let pacingQuantumSec: Double = 0.001
    private static let minPacketBytes = 256
    private static let noPacketPollSec: Double = 0.020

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
    }

    private final class SentPacket {
        let pn: UInt64
        let at: ContinuousClock.Instant
        let size: Int
        let frames: [SentFrame]
        let mark: UInt64

        weak var stripe: SenderStripe? = nil
        var isRepair: Bool = false
        var ownBytes: Data? = nil
        var must: Bool = false
        var isIn: Bool = false

        init(pn: UInt64, at: ContinuousClock.Instant, size: Int, frames: [SentFrame], mark: UInt64) {
            self.pn = pn
            self.at = at
            self.size = size
            self.frames = frames
            self.mark = mark
        }
    }

    private final class SenderStripe {
        let first: UInt64
        var span: UInt64 = 0
        var k: Int = 0
        var members: [SentPacket] = []
        var size: Int = 0
        var longest: Int = 0
        var reps: [SentPacket] = []
        var heard: Int = 0
        var closed: Bool = false
        var done: Bool = false
        var touched: Bool = false
        var brief: Bool = false
        var uncut: Bool = false
        var began: ContinuousClock.Instant = .now

        var block: FECBlock? = nil
        var nextR: Int = 0

        var fly: Int = 0
        var must: Int = 0
        var repFly: Int = 0
        var got: Int = 0
        var repGot: Int = 0

        var aim: Double = 0
        var ahead: Bool = false
        var poke: Int = 0
        var queued: Bool = false
        var tail: Bool = false
        var burstRate: Double = 0

        init(first: UInt64, brief: Bool = false, now: ContinuousClock.Instant = .now) {
            self.first = first
            self.brief = brief
            self.began = now
        }

        @inline(__always)
        var cut: Int { uncut ? 1 : 2 }

        @inline(__always)
        func missing() -> Int { max(k - fly - got, 0) }

        @inline(__always)
        func need() -> Int { cut * missing() - repGot }

        @inline(__always)
        func settled() -> Bool {
            if !closed || fly > 0 { return false }
            if missing() == 0 { return true }
            return must == 0 && repFly == 0 && aim == 0 && poke == 0
        }

        @inline(__always)
        func sureConfidence() -> Double {
            size <= StreamStripeConstants.smallBytes ? StreamStripeConstants.certain : StreamStripeConstants.sure
        }
    }

    private struct OutDatagram {
        let stream: TsubasaStream
        let payload: Data
        let at: ContinuousClock.Instant
    }

    private struct SharedState {
        var streams: [UInt64: TsubasaStream] = [:]
        var nextID: UInt64
        var peerWindow: UInt64 = StreamConfig.protocolInitialStreamWindow
        var closed: Bool = false
        var stats = StreamStats()
        var wakePending: Bool = false
        var pingPending: Bool = false
        var reapPending: Bool = false
        var dgOut: [OutDatagram] = []
        var dgSent: UInt64 = 0
        var dgDropped: UInt64 = 0
        var lossPermille: UInt32 = 0
        var timerDisarmed: Bool = true
        var lastActivityAt: ContinuousClock.Instant = .now
    }

    private enum TurnKind {
        case packet
        case timer
        case signal
    }

    let cfg: StreamConfig
    private let sharedLock: OSAllocatedUnfairLock<SharedState>
    private let connQueue = DispatchQueue(label: "com.yamabiko.stream.conn", qos: .userInitiated)
    private var deadlineTimer: DispatchSourceTimer?

    private let acceptCond = NSCondition()
    private var acceptQueue: [TsubasaStream] = []
    private var acceptClosed: Bool = false

    // Owned strictly by `connQueue`:
    private var pn: UInt64 = 0
    private var unacked: [SentPacket] = []
    private var unackedHead: Int = 0
    private var listed: Int = 0
    private var settledBytes: UInt64 = 0

    // Unified tunnel path account (refreshed in `look()` at each turn start)
    private var path: PathEstimator
    private var pv = CCView()
    private var fated: UInt64 = 0
    private var lostSeen: UInt64 = 0
    private var limited: Bool = false
    private var heldAt: ContinuousClock.Instant? = nil

    private var ptoCount: Int = 0
    private var lastEliciting: ContinuousClock.Instant?
    private var probesDue: Int = 0
    private var nextSend: ContinuousClock.Instant = .now

    private var elicitedNoAck: Int = 0
    private var ackThresh: Int = ackEvery
    private var ackDelay: Double
    private var peerAfSeq: UInt64 = 0
    private var afSeq: UInt64 = 0
    private var afThresh: Int = 0
    private var afDelay: Double = 0
    private var ackDue: ContinuousClock.Instant?
    private var ackNow: Bool = false

    private var connPeerMax: UInt64 = StreamConfig.protocolInitialConnWindow
    private var connTold: Bool = false
    private var windowsDue: Bool
    private var connSent: UInt64 = 0
    private var connRecvMax: UInt64
    private var connRecvd: UInt64 = 0
    private var connConsumed: UInt64 = 0
    private var connConsumedBase: UInt64 = 0
    private var ctrl: [CtrlFrame] = []

    private var lastRecv: ContinuousClock.Instant = .now
    private var lastSendAt: ContinuousClock.Instant = .now
    private var pingDue: Bool = false
    private var armedTimerTarget: ContinuousClock.Instant?
    private var armedTimerDisarmed: Bool = true
    private var lastPublishAt: ContinuousClock.Instant?
    private var lastReapAt: ContinuousClock.Instant?
    private var needReap: Bool = false

    private var sentBytes: UInt64 = 0
    private var sentPackets: UInt64 = 0
    private var packetTurns: UInt64 = 0
    private var timerTurns: UInt64 = 0
    private var signalTurns: UInt64 = 0
    private var flushes: UInt64 = 0
    private var fedStreams: [TsubasaStream] = []
    private var outq: [Data] = []
    private var outFiller: [Bool] = []
    private var outPath: UInt8 = 0
    private var headLen: Int = 0
    private var rxFrames: [StreamWireFrame] = []
    private var rebuiltFrames: [StreamWireFrame] = []

    // Path, reverse-way loss sizing, haste burst pacer, spells, and Cap312 multi-path lanes
    private var loss = StreamLossShare()
    private var back = StreamLossShare()
    private var spells = StreamSpells()
    private var haste = StreamHaste()
    private var peerLostAgain: Double = 0
    private var wideTallyAt: ContinuousClock.Instant? = nil
    private var lanes: [UInt8: StreamLane] = [:]
    private var mainLane: StreamLane? = nil
    private var activeLanePath: UInt8 = 0
    private var dgRecv: UInt64 = 0
    private var dgOverrun: UInt64 = 0
    private var newData: Bool = false
    private var backlog: UInt64 = 0
    private var burstLeft: Int = 0
    private var burstRate: Double = 0
    private var lostCount: UInt64 = 0
    private var ptoTotal: UInt64 = 0

    // Sender stripes (main + Cap312 brief datagram stripes)
    private var stripes: [SenderStripe] = []
    private var briefs: [SenderStripe] = []
    private var live: Int = 0
    private var openStripe: SenderStripe? = nil
    private var openBrief: SenderStripe? = nil
    private var briefDue: ContinuousClock.Instant? = nil
    private var briefAt: ContinuousClock.Instant? = nil
    private var briefGapSec: Double = StreamStripeConstants.briefSpanSec
    private var touchedStripes: [SenderStripe] = []
    private var supply: [SenderStripe] = []
    private var quietDue: ContinuousClock.Instant? = nil
    private var quietHeld: Bool = false
    private var quietDone: Bool = false
    private var lastMember: UInt64 = 0
    private var peerMark: UInt64 = 0
    private var markPingedMember: UInt64 = 0
    private var markDue: ContinuousClock.Instant? = nil
    private var repairsSent: UInt64 = 0
    private var repairedStripes: UInt64 = 0
    private var stripesClosed: UInt64 = 0
    private var stripePackets: UInt64 = 0

    // Receiver stripes & report repetition state (`retell` / `news` / `repeating`)
    private var store: StreamRecvStore
    private var sets: [StreamRecvSet] = []
    private var arr = StreamArrivals()
    private var far = StreamFarState()
    private var tellWhole: Int = 0
    private var news: Bool = false
    private var retell: Int = 0
    private var repeating: Bool = false
    private var rebuiltCount: UInt64 = 0
    private var repairsIn: UInt64 = 0
    private var repairsLate: UInt64 = 0
    private var repairsOver: UInt64 = 0

    private struct GoneStream {
        let at: ContinuousClock.Instant
        var high: UInt64
    }
    private var forgotten: [UInt64: GoneStream] = [:]

    public init(config: StreamConfig) {
        self.cfg = config
        self.ackDelay = config.maxAckDelaySeconds
        self.windowsDue = (config.streamWindow != StreamConfig.protocolInitialStreamWindow)
            || (config.connWindow != StreamConfig.protocolInitialConnWindow)
        self.connRecvMax = config.connWindow
        self.store = StreamRecvStore(maxSpan: config.maxRecvSpan)
        let initialPath = config.path()
        self.path = initialPath
        self.sharedLock = OSAllocatedUnfairLock(
            initialState: SharedState(nextID: config.client ? 1 : 2)
        )

        self.pv = initialPath.view()
        self.fated = self.pv.fated
        self.lostSeen = self.pv.lost
        self.limited = self.pv.limitedUntil > 0
        if let r = config.resume {
            initialPath.resume(r)
            self.loss.remember(max(r.seen, r.loss))
        }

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
        sharedLock.withLock { $0.timerDisarmed = true }
        step(inbound: [], kind: .timer)
    }

    public var isClosed: Bool { sharedLock.withLock { $0.closed } }
    public var openStreamCount: Int { sharedLock.withLock { $0.streams.count } }
    public var stats: StreamStats { sharedLock.withLock { $0.stats } }

    public var packetLoss: Double {
        let permille = sharedLock.withLock { $0.lossPermille }
        return Double(permille) / 1000.0
    }

    public var isTimerDisarmed: Bool { sharedLock.withLock { $0.timerDisarmed } }

    public func dumpState() -> String {
        connQueue.sync {
            let streamsDesc = allStreamsSnapshot().map(\.debugStateSummary).joined(separator: "; ")
            return "pn=\(pn) inflight=\(pv.inFlight) window=\(pv.window) listed=\(listed) live=\(live) stripes=\(stripes.count) supply=\(supply.count) ackDue=\(ackDue != nil) settleDue=\(arr.settleDue() != nil) quietDue=\(quietDue != nil) markDue=\(markDue != nil) keepsAlive=\(keepsAlive()) disarmed=\(armedTimerDisarmed) streams=[\(streamsDesc)]"
        }
    }

    public var idleDurationSeconds: Double {
        let last = sharedLock.withLock { $0.lastActivityAt }
        return max(0.0, durationSeconds(.now - last))
    }

    public var maxDatagram: Int {
        cfg.maxPacket() - StreamWireConstants.datagramOverhead
    }

    /// Wakes the connection loop when the tunnel path receives a `FieldReport` (Contract #3).
    public func wake() {
        signal()
    }

    public func open(addr: String) throws -> TsubasaStream {
        guard addr.utf8.count <= 255 else {
            throw StreamError.addressTooLong
        }
        let s: TsubasaStream = try sharedLock.withLock { st in
            guard !st.closed else { throw StreamError.closed }
            let id = st.nextID
            st.nextID &+= 2
            st.lastActivityAt = .now
            let stream = TsubasaStream(conn: self, id: id, addr: addr, local: true, initialPeerWindow: st.peerWindow)
            st.streams[id] = stream
            return stream
        }
        signal()
        return s
    }

    public func accept(timeoutSeconds: Double? = nil) throws -> TsubasaStream {
        let deadline: Date? = timeoutSeconds.map { Date().addingTimeInterval($0) }
        acceptCond.lock()
        while true {
            if !acceptQueue.isEmpty {
                let s = acceptQueue.removeFirst()
                acceptCond.unlock()
                return s
            }
            if acceptClosed {
                acceptCond.unlock()
                throw StreamError.closed
            }
            if let deadline {
                let signaled = acceptCond.wait(until: deadline)
                if !signaled && acceptQueue.isEmpty && !acceptClosed {
                    acceptCond.unlock()
                    throw StreamError.timeout
                }
            } else {
                acceptCond.wait()
            }
        }
    }

    func enqueueDatagram(stream: TsubasaStream, payload: Data) throws {
        let now: ContinuousClock.Instant = .now
        try sharedLock.withLock { st in
            guard !st.closed else { throw StreamError.closed }
            if st.dgOut.count >= StreamWireConstants.maxDatagramsOut {
                st.dgOut.removeFirst()
                st.dgDropped &+= 1
            }
            st.dgOut.append(OutDatagram(stream: stream, payload: payload, at: now))
            st.lastActivityAt = now
        }
        signal()
    }

    public func receiveBatch(_ packets: [Data], path: UInt8 = 0) {
        guard !packets.isEmpty, !isClosed else { return }
        connQueue.async { [weak self] in
            self?.step(inbound: packets, inboundPath: path, kind: .packet)
        }
    }

    public func receive(_ packet: Data, path: UInt8 = 0) {
        receiveBatch([packet], path: path)
    }

    public func ping() {
        let shouldDispatch = sharedLock.withLock { st -> Bool in
            guard !st.closed else { return false }
            st.pingPending = true
            st.lastActivityAt = .now
            if st.wakePending { return false }
            st.wakePending = true
            return true
        }
        if shouldDispatch {
            connQueue.async { [weak self] in
                self?.step(inbound: [], kind: .signal)
            }
        }
    }

    func signal() {
        let shouldDispatch = sharedLock.withLock { st -> Bool in
            guard !st.closed else { return false }
            st.lastActivityAt = .now
            if st.wakePending { return false }
            st.wakePending = true
            return true
        }
        if shouldDispatch {
            connQueue.async { [weak self] in
                self?.step(inbound: [], kind: .signal)
            }
        }
    }

    func noteStreamMayFinish() {
        let shouldDispatch = sharedLock.withLock { st -> Bool in
            guard !st.closed else { return false }
            st.reapPending = true
            st.lastActivityAt = .now
            if st.wakePending { return false }
            st.wakePending = true
            return true
        }
        if shouldDispatch {
            connQueue.async { [weak self] in
                self?.step(inbound: [], kind: .signal)
            }
        }
    }

    public func close() {
        let streams: [TsubasaStream] = sharedLock.withLock { st in
            guard !st.closed else { return [] }
            st.closed = true
            st.timerDisarmed = true
            st.dgOut.removeAll()
            let list = Array(st.streams.values)
            st.streams.removeAll()
            return list
        }
        acceptCond.lock()
        let wasAcceptOpen = !acceptClosed
        acceptClosed = true
        let pendingAccepted = acceptQueue
        acceptQueue.removeAll()
        if wasAcceptOpen {
            acceptCond.broadcast()
        }
        acceptCond.unlock()

        for s in streams { s.fail(.closed) }
        for s in pendingAccepted { s.fail(.closed) }
        connQueue.async { [weak self] in
            self?.deadlineTimer?.cancel()
            self?.deadlineTimer = nil
            self?.armedTimerDisarmed = true
            self?.armedTimerTarget = nil
        }
    }

    private func gone() {
        cfg.log?("stream: peer reported packets this connection never sent; sending GONE and closing")
        let pkt = StreamWireCodec.reportPart([StreamFrameType.gone.rawValue])
        if let sb = cfg.sendBatch {
            _ = sb([pkt], [true])
        } else {
            _ = cfg.send(pkt, true)
        }
        close()
    }

    // MARK: - Event Loop Turn (Runs exclusively on `connQueue`)

    private func reads312() -> Bool {
        cfg.reads312?() ?? false
    }

    private func reads310() -> Bool {
        reads312() || (cfg.reads310?() ?? false)
    }

    private func look() {
        let now: ContinuousClock.Instant = .now
        let p = cfg.path()
        let v = p.view()
        if p !== path {
            path = p
            fated = v.fated
            lostSeen = v.lost
            let (l, ok) = p.loss()
            if ok && loss.seen == 0 {
                loss.remember(l)
            }
        }
        if v.fated > fated {
            let dn = v.fated - fated
            let dl = v.lost >= lostSeen ? (v.lost - lostSeen) : 0
            haste.fates(n: Int(dn), lost: Int(dl), view: v)
            loss.fates(n: Int(dn), lost: Int(dl))
            spells.add(n: Double(dn), lost: Double(dl), now: now)
            lostCount &+= dl
            fated = v.fated
            lostSeen = v.lost
        }
        if v.delivered > pv.delivered {
            ptoCount = 0
        }
        pv = v
        limited = v.limitedUntil > 0

        // Cap312 multi-path lane refresh + shared-bottleneck covariance listener (`lane.go`).
        if reads312(), let pathList = cfg.paths?(), !pathList.isEmpty {
            for lane in lanes.values { lane.here = false }
            for entry in pathList {
                let lane: StreamLane
                if let existing = lanes[entry.id] {
                    lane = existing
                } else {
                    lane = StreamLane(id: entry.id)
                    lanes[entry.id] = lane
                }
                let ch = entry.account.changeCount
                if lane.path !== entry.account || ch != lane.changes {
                    lane.changes = ch
                    let lv = entry.account.view()
                    if lane.path !== entry.account {
                        lane.path = entry.account
                        lane.fated = lv.fated
                        lane.lostSeen = lv.lost
                        lane.outN = 0
                    } else if lv.fated > lane.fated {
                        let dn = lv.fated - lane.fated
                        let dl = lv.lost >= lane.lostSeen ? (lv.lost - lane.lostSeen) : 0
                        lane.loss.fates(n: Int(dn), lost: Int(dl))
                        lane.spells.add(n: Double(dn), lost: Double(dl), now: now)
                        lane.haste.fates(n: Int(dn), lost: Int(dl), view: lv)
                        lane.fated = lv.fated
                        lane.lostSeen = lv.lost
                    }
                    lane.pv = lv
                }
                lane.here = (pathList.count == 1) || lane.pv.outKnown
            }
            if !lanes.values.contains(where: \.here), let first = pathList.first {
                lanes[first.id]?.here = true
            }
            if mainLane == nil || !(mainLane?.here ?? false), let first = pathList.first {
                mainLane = lanes[first.id]
            }
            if let main = mainLane, lanes.count > 1 {
                let everyNs = max(main.pv.srttNs / 4, StreamLane.outsEveryNs)
                var anyRecorded = false
                for lane in lanes.values where lane.here {
                    if lane.recordOut(everyNs: everyNs) {
                        anyRecorded = true
                    }
                }
                if anyRecorded {
                    for lane in lanes.values where lane !== main && lane.here {
                        let (seen, alike) = lane.beside(main: main)
                        lane.seenShared = seen
                        lane.alikeShared = alike
                    }
                }
            }
            activeLanePath = mainLane?.id ?? pathList[0].id
        } else {
            activeLanePath = 0
        }
    }

    /// Selects the best active lane for the next packet, avoiding lanes detected as sharing
    /// the main path's bottleneck queue (`lane.go:listen`/`beside`).
    private func pickSendPath(now: ContinuousClock.Instant, packetBytes: Int) -> UInt8 {
        guard reads312(), cfg.sendOnPath != nil || cfg.sendBatchOnPath != nil, lanes.count > 1, let main = mainLane else {
            return activeLanePath
        }
        var best = main
        var bestETA = main.etaSeconds(now: now, packetBytes: packetBytes)
        for lane in lanes.values where lane.here && lane !== main {
            if lane.seenShared && lane.alikeShared { continue }
            if lane.pv.inFlight + packetBytes + cfg.overhead > lane.pv.window { continue }
            let eta = lane.etaSeconds(now: now, packetBytes: packetBytes)
            if eta + 0.002 < bestETA {
                best = lane
                bestETA = eta
            }
        }
        return best.id
    }

    private func rttSeconds() -> Double {
        pv.srttNs > 0 ? pv.srttSeconds : cfg.initialRTTSeconds
    }

    private func step(inbound: [Data], inboundPath: UInt8 = 0, kind: TurnKind) {
        let now: ContinuousClock.Instant = .now
        let (closed, gotPing, gotReap) = sharedLock.withLock { st -> (Bool, Bool, Bool) in
            if kind != .packet {
                st.wakePending = false
            }
            if !inbound.isEmpty {
                st.lastActivityAt = now
            }
            let p = st.pingPending
            st.pingPending = false
            let rp = st.reapPending
            st.reapPending = false
            return (st.closed, p, rp)
        }
        if closed {
            deadlineTimer?.cancel()
            deadlineTimer = nil
            armedTimerDisarmed = true
            armedTimerTarget = nil
            return
        }
        switch kind {
        case .packet: packetTurns &+= 1
        case .timer: timerTurns &+= 1
        case .signal: signalTurns &+= 1
        }
        if gotPing { pingDue = true }
        if gotReap { needReap = true }

        var notifyByStream: [UInt64: @Sendable () -> Void] = [:]
        let midBatchAckEvery = max(ackThresh * 2, 16)
        for pkt in inbound {
            onPacket(pkt, inboundPath: inboundPath, now: now, notifyByStream: &notifyByStream)
            if isClosed { return }
            if inbound.count > 24 && ackNow && elicitedNoAck >= midBatchAckEvery {
                reporting()
                let mp = cfg.maxPacket()
                if mp >= Self.minPacketBytes {
                    _ = sendPacket(now: now, maxPacket: mp, withData: false)
                }
            }
        }
        for cb in notifyByStream.values {
            cb()
        }

        let turnNow: ContinuousClock.Instant = .now
        look()
        onTimers(now: turnNow)
        if isClosed { return }
        sendAll(now: turnNow)
        let reapedAny = reapIfNeeded(now: turnNow)
        publishIfNeeded(now: turnNow, force: reapedAny || kind == .timer)
        rescheduleTimer(now: .now)
    }

    // MARK: - Inbound Packet, Report & Stripe Rebuild Handling

    private func recvCap() -> Int {
        Int(2 * cfg.connWindow) + (4 << 20)
    }

    private func recvNext() -> UInt64 {
        if arr.next < store.base { arr.next = store.base }
        if arr.next == 0 { arr.next = 1 }
        while arr.next <= arr.top && store.got(arr.next) {
            arr.next &+= 1
        }
        return arr.next
    }

    private func recvAdvance(_ w: UInt64) {
        guard w > store.base else { return }
        store.advance(w)
        var drop = 0
        while drop < sets.count && sets[drop].first < w {
            drop += 1
        }
        if drop > 0 { sets.removeFirst(drop) }
    }

    private func setsBelow(_ next: UInt64) {
        var drop = 0
        while drop + 1 < sets.count && sets[drop + 1].first <= next {
            drop += 1
        }
        if drop > 0 { sets.removeFirst(drop) }
    }

    private func findSet(_ first: UInt64) -> (index: Int, found: Bool) {
        var lo = 0
        var hi = sets.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if sets[mid].first < first {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        return (lo, lo < sets.count && sets[lo].first == first)
    }

    private func setFits(_ first: UInt64) -> Bool {
        if findSet(first).found { return true }
        return sets.count < cfg.maxRecvSets
    }

    private func setOf(_ first: UInt64) -> StreamRecvSet {
        let (idx, found) = findSet(first)
        if found { return sets[idx] }
        let created = StreamRecvSet(first: first)
        sets.insert(created, at: idx)
        return created
    }

    private static func memberOf(pn: UInt64, frames: ArraySlice<StreamWireFrame>) -> (first: UInt64, index: Int, brief: Bool) {
        for f in frames where f.type == .member && f.off < pn && f.id < UInt64(StreamStripeConstants.stripeMax) {
            return (pn - f.off, Int(f.id), f.brief)
        }
        return (0, 0, false)
    }

    private func onPacket(
        _ packet: Data,
        inboundPath: UInt8 = 0,
        now: ContinuousClock.Instant,
        notifyByStream: inout [UInt64: @Sendable () -> Void]
    ) {
        guard let (rxPN, below) = StreamWireCodec.parsePacketInto(packet, into: &rxFrames), below <= rxPN else {
            rxFrames.removeAll(keepingCapacity: true)
            return
        }
        defer { rxFrames.removeAll(keepingCapacity: true) }
        lastRecv = now

        var nr = 0
        var isCopy = false
        while nr < rxFrames.count && rxFrames[nr].type.isReport {
            if rxFrames[nr].type == .copy {
                isCopy = true
            }
            nr += 1
        }
        if nr > 0 {
            onFrames(rxFrames[0..<nr], now: now, notifyByStream: &notifyByStream)
            if isClosed { return }
        }
        if rxPN == 0 {
            return
        }

        let body = rxFrames[nr..<rxFrames.count]
        recvAdvance(rxPN - below)

        var eliciting = false
        var repairFrame: StreamWireFrame? = nil
        let (of, memberIndex, isBriefMember) = Self.memberOf(pn: rxPN, frames: body)
        for f in body {
            switch f.type {
            case .tally, .member, .briefMember, .again, .ways, .copy:
                break
            case .repair, .briefRepair, .wholeRepair, .lastRepair:
                eliciting = true
                repairFrame = f
            default:
                eliciting = true
            }
        }
        let isMember = (of != 0)
        let dup = store.got(rxPN)

        if !dup {
            if (isMember && (store.held > recvCap() || !setFits(of)))
                || (repairFrame != nil && !setFits(repairFrame!.off))
            {
                return
            }
            var keep: Data? = nil
            if isMember {
                guard let own = StreamWireCodec.ownPart(packet), !own.isEmpty else {
                    return
                }
                keep = own
            }
            if !store.put(pn: rxPN, bytes: keep, first: of, index: memberIndex) {
                return
            }
            if isMember {
                let st = setOf(of)
                st.got += 1
                if isBriefMember { st.brief = true }
            }
        }

        let prevTop = arr.top
        let prevSettled = arr.settled
        arr.add(pn: rxPN, now: now, fresh: !dup)
        if !isCopy {
            arr.addBy(path: inboundPath, pn: rxPN, now: now)
        }
        if rxPN > prevTop {
            if arr.settle(now: now, tripSeconds: rttSeconds()) {
                ackNow = true
            }
        } else if eliciting && rxPN < prevSettled {
            ackNow = true
        }
        if eliciting {
            news = true
            if repeating && tellWhole == 0 {
                ackDue = nil
                repeating = false
            }
            elicitedNoAck += 1
            if elicitedNoAck >= ackThresh {
                ackNow = true
            } else if ackDue == nil {
                ackDue = now + streamDurationFromSeconds(ackDelay)
            }
        }
        if dup {
            return
        }
        onFrames(body, now: now, notifyByStream: &notifyByStream)
        if isMember && !sets.isEmpty {
            setsOnData(first: of, now: now, notifyByStream: &notifyByStream)
        }
    }

    private func onRebuilt(
        _ ownBytes: Data,
        now: ContinuousClock.Instant,
        notifyByStream: inout [UInt64: @Sendable () -> Void]
    ) {
        guard let (rPN, _) = StreamWireCodec.parsePacketInto(ownBytes, into: &rebuiltFrames), rPN > 0 else {
            rebuiltFrames.removeAll(keepingCapacity: true)
            return
        }
        defer { rebuiltFrames.removeAll(keepingCapacity: true) }
        if store.got(rPN) || !store.put(pn: rPN, bytes: nil, first: 0, index: 0) {
            return
        }
        rebuiltCount &+= 1
        onFrames(rebuiltFrames[0..<rebuiltFrames.count], now: now, notifyByStream: &notifyByStream)
    }

    private func onFrames(
        _ frames: ArraySlice<StreamWireFrame>,
        now: ContinuousClock.Instant,
        notifyByStream: inout [UInt64: @Sendable () -> Void]
    ) {
        for f in frames {
            switch f.type {
            case .tally:
                if let t = f.tally {
                    onTally(t, now: now)
                }

            case .gone:
                cfg.log?("stream: peer has no matching connection (GONE); closing")
                close()
                return

            case .repair:
                onRepair(f, now: now, notifyByStream: &notifyByStream)

            case .datagram:
                if let s = peerStream(for: f.id, now: now) {
                    let (overrun, notify) = s.pushDatagram(f.data)
                    if overrun { dgOverrun &+= 1 }
                    dgRecv &+= 1
                    if let notify { notifyByStream[f.id] = notify }
                }

            case .ackFreq:
                if f.id > peerAfSeq {
                    peerAfSeq = f.id
                    ackThresh = Int(min(max(f.max, 1), UInt64(Self.ackEvery)))
                    ackDelay = min(Double(f.off) / 1_000_000.0, cfg.maxAckDelaySeconds)
                }

            case .stream:
                if let s = peerStream(for: f.id, now: now) {
                    let (deltaHigh, resetCode, notify, _) = s.ingestData(off: f.off, data: f.data, fin: f.fin)
                    connRecvd &+= deltaHigh
                    if f.fin { needReap = true }
                    if let code = resetCode { resetStream(s, code: code) }
                    if let notify { notifyByStream[f.id] = notify }
                } else {
                    lateData(id: f.id, end: f.off &+ UInt64(f.data.count))
                }

            case .open:
                if let s = peerStream(for: f.id, now: now) {
                    if s.announceOpenIfNeeded(addr: f.addr) {
                        acceptCond.lock()
                        let canAccept = !acceptClosed && acceptQueue.count < 64
                        if canAccept {
                            acceptQueue.append(s)
                            acceptCond.signal()
                        }
                        acceptCond.unlock()
                        if !canAccept { resetStream(s, code: 1) }
                    }
                }

            case .windows:
                if !connTold {
                    connPeerMax = f.max
                }
                let newPeerWin = f.id
                let snapshot: [TsubasaStream] = sharedLock.withLock { st in
                    st.peerWindow = newPeerWin
                    return Array(st.streams.values)
                }
                for s in snapshot {
                    s.withLock {
                        if !s.peerTold {
                            s.peerMax = newPeerWin
                        }
                    }
                }

            case .maxData:
                if f.id == 0 {
                    connTold = true
                    if f.max > connPeerMax {
                        connPeerMax = f.max
                    }
                } else if let s = existingStream(for: f.id) {
                    s.withLock {
                        if f.max >= s.peerMax || !s.peerTold {
                            s.peerMax = f.max
                            s.heardAt = s.sendNext
                        }
                        s.peerTold = true
                    }
                }

            case .reset:
                if let s = existingStream(for: f.id) {
                    s.withLock {
                        s.resetRecv = true
                        s.writeOffLocked()
                    }
                    needReap = true
                    s.fail(.reset(code: f.code))
                }

            case .ping, .member, .briefMember, .copy, .last:
                break

            case .again:
                peerLostAgain = min(Double(f.id) / Double(StreamTallyConstants.againUnit), StreamStripeConstants.maxLoss)

            case .ways:
                _ = StreamTallyCodec.readWays(f.data)

            case .briefRepair, .wholeRepair, .lastRepair:
                onRepair(f, now: now, notifyByStream: &notifyByStream)
            }
        }
    }

    private func existingStream(for id: UInt64) -> TsubasaStream? {
        sharedLock.withLock { $0.streams[id] }
    }

    private func peerStream(for id: UInt64, now: ContinuousClock.Instant) -> TsubasaStream? {
        if forgotten[id] != nil {
            let peerOdd = !cfg.client
            if id != 0 && ((id & 1) == 1) == peerOdd {
                return nil
            }
        }
        let maxStreams = cfg.maxStreams
        let peerOdd = !cfg.client
        return sharedLock.withLock { st -> TsubasaStream? in
            if let existing = st.streams[id] { return existing }
            if id == 0 || ((id & 1) == 1) != peerOdd || st.closed { return nil }
            var peerOpenCount = 0
            for sid in st.streams.keys where ((sid & 1) == 1) == peerOdd {
                peerOpenCount += 1
            }
            if peerOpenCount >= maxStreams { return nil }
            let created = TsubasaStream(conn: self, id: id, addr: "", local: false, initialPeerWindow: st.peerWindow)
            st.streams[id] = created
            return created
        }
    }

    private func allStreamsSnapshot() -> [TsubasaStream] {
        sharedLock.withLock { Array($0.streams.values) }
    }

    // MARK: - Receiver Stripe Repair & Rebuild

    private func onRepair(
        _ f: StreamWireFrame,
        now: ContinuousClock.Instant,
        notifyByStream: inout [UInt64: @Sendable () -> Void]
    ) {
        let first = f.off
        let span = f.max
        let k = Int(f.id)
        repairsIn &+= 1
        if first != 0 && first < store.base {
            repairsLate &+= 1
        }
        if k < 1
            || k > StreamStripeConstants.stripeMax
            || span >= StreamStripeConstants.maxStripeSpan
            || UInt64(k) > span &+ 1
            || f.data.isEmpty
            || first < store.base
            || first == 0
        {
            return
        }
        let (idx, found) = findSet(first)
        if (!found && first < recvNext()) || (found && sets[idx].whole) {
            repairsLate &+= 1
            reportWhole()
            return
        }
        if !found && sets.count >= cfg.maxRecvSets {
            return
        }
        let set = setOf(first)
        if set.k == 0 {
            set.span = span
            set.k = k
            set.e = f.data.count
            set.brief = f.brief
            set.uncut = f.uncut
        }
        let maxReps = (set.uncut ? k : 2 * k) + 8
        if set.span != span || set.k != k || set.uncut != f.uncut || f.data.count != set.e || set.repairs.count >= maxReps {
            return
        }
        set.repairs.append(StreamRecvRepair(seed: f.seed, coded: f.data))
        setTry(set, now: now, notifyByStream: &notifyByStream)
    }

    private func gather(_ set: StreamRecvSet) -> (have: [Data?]?, missing: Int) {
        var have = [Data?](repeating: nil, count: set.k)
        var missing = set.k
        let endPN = set.first &+ set.span
        var pn = set.first
        while pn <= endPN {
            if let sl = store.slot(pn), sl.got, sl.first == set.first, sl.index >= 0, sl.index < set.k, have[sl.index] == nil {
                guard let b = sl.bytes else { return (nil, -1) }
                have[sl.index] = b
                missing -= 1
            }
            pn &+= 1
        }
        return (have, missing)
    }

    private func setsOnData(
        first: UInt64,
        now: ContinuousClock.Instant,
        notifyByStream: inout [UInt64: @Sendable () -> Void]
    ) {
        let (idx, found) = findSet(first)
        if found {
            setTry(sets[idx], now: now, notifyByStream: &notifyByStream)
        }
    }

    private func setTry(
        _ set: StreamRecvSet,
        now: ContinuousClock.Instant,
        notifyByStream: inout [UInt64: @Sendable () -> Void]
    ) {
        guard set.k > 0, !set.whole else { return }
        let (maybeHave, missing) = gather(set)
        guard let have = maybeHave, missing >= 0 else { return }
        if missing == 0 {
            repairsOver &+= UInt64(set.repairs.count)
            setWhole(set)
            return
        }
        let cut = set.uncut ? 1 : 2
        if set.repairs.count < cut * missing { return }
        var reps: [FECRepair] = []
        reps.reserveCapacity(set.repairs.count)
        for r in set.repairs {
            reps.append(FECRepair(seed: r.seed, coded: r.coded))
        }
        var rebuiltPackets: [Data] = []
        rebuiltPackets.reserveCapacity(missing)
        if set.uncut {
            guard let got = FECBlock.rebuild(have: have, repairs: reps, e: set.e) else { return }
            for i in 0..<set.k where have[i] == nil {
                guard let full = got[i] else { return }
                rebuiltPackets.append(full)
            }
        } else {
            var halves = [Data?](repeating: nil, count: 2 * set.k)
            for (i, maybeBytes) in have.enumerated() {
                if let b = maybeBytes {
                    let h = (b.count + 1) / 2
                    let s = b.startIndex
                    halves[2 * i] = Data(b[s..<s.advanced(by: h)])
                    halves[2 * i + 1] = Data(b[s.advanced(by: h)...])
                }
            }
            guard let got = FECBlock.rebuild(have: halves, repairs: reps, e: set.e) else { return }
            for i in 0..<set.k where have[i] == nil {
                guard let h0 = got[2 * i], let h1 = got[2 * i + 1] else { return }
                var full = Data(capacity: h0.count + h1.count)
                full.append(h0)
                full.append(h1)
                rebuiltPackets.append(full)
            }
        }
        repairsOver &+= UInt64(set.repairs.count - cut * missing)
        setWhole(set)
        for pkt in rebuiltPackets {
            onRebuilt(pkt, now: now, notifyByStream: &notifyByStream)
        }
    }

    private func setWhole(_ set: StreamRecvSet) {
        store.releaseStripeBytes(first: set.first, span: set.span)
        set.whole = true
        set.repairs.removeAll(keepingCapacity: false)
        reportWhole()
    }

    private func reportWhole() {
        tellWhole = StreamStripeConstants.reportRepeat
        ackNow = true
        news = true
    }

    private func reportTimes() -> Int {
        let p = sizing().sized(margin: true)
        var n = 1
        var miss = p
        while miss > 1.0 - StreamStripeConstants.sure && n < StreamStripeConstants.reportMost {
            n += 1
            miss *= p
        }
        return n
    }

    private func reportsSent(now: ContinuousClock.Instant) {
        if news {
            news = false
            retell = max(retell, reportTimes())
        }
        repeating = false
        tellWhole = max(tellWhole - 1, 0)
        retell = max(retell - 1, 0)
        if (tellWhole > 0 || retell > 0) && ackDue == nil {
            ackDue = now + streamDurationFromSeconds(reportGapSeconds())
            repeating = true
        }
    }

    private func reportGapSeconds() -> Double {
        min(max(rttSeconds() / 16.0, 0.002), 0.020)
    }

    private func appendReport(into out: inout [UInt8], now: ContinuousClock.Instant, wideBudget: Int = 0) {
        guard arr.topAt != nil, arr.top > 0 else { return }
        _ = arr.settle(now: now, tripSeconds: rttSeconds())
        let next = recvNext()
        setsBelow(next)

        // v310/v312: allow wide tallies (up to `stripesAll = 400`) every `rtt/8` when peer supports `Cap310`/`Cap312`.
        var maxNamed = StreamTallyConstants.maxStripesNamed
        if reads310() && sets.count > maxNamed {
            let wideEvery = max(rttSeconds() / 8.0, 0.005)
            if wideTallyAt == nil || durationSeconds(now - wideTallyAt!) >= wideEvery {
                let budgetStripes = wideBudget > 84 ? (wideBudget - 84) / 6 : StreamTallyConstants.stripesAll
                maxNamed = min(StreamTallyConstants.stripesAll, max(StreamTallyConstants.maxStripesNamed, budgetStripes))
                wideTallyAt = now
            }
        }

        var named: [StreamHeldStripe] = []
        var more = false
        for set in sets where set.first <= arr.top {
            if named.count >= maxNamed {
                more = true
                break
            }
            named.append(StreamHeldStripe(
                first: set.first,
                whole: set.whole,
                packets: set.got,
                repairs: set.repairs.count
            ))
        }
        let t = StreamTally(
            largest: arr.top,
            settled: arr.settled,
            next: min(next, arr.top &+ 1),
            stripes: named,
            more: more
        )
        StreamTallyCodec.appendTally(&out, t)

        if reads312() {
            let again = arr.lostAgain()
            if again > 0 {
                let thousandths = UInt64(min(max((again * Double(StreamTallyConstants.againUnit)).rounded(), 1.0), Double(StreamTallyConstants.againUnit)))
                StreamWireCodec.appendAgain(&out, thousandths: thousandths)
            }
            let ways = arr.waysEntries()
            if !ways.isEmpty {
                StreamWireCodec.appendWays(&out, entries: ways)
            }
        }
    }

    // MARK: - Sender Tally Settlement & Stripe Supply

    private func sent(_ targetPN: UInt64) -> SentPacket? {
        guard unackedHead < unacked.count else { return nil }
        let firstPN = unacked[unackedHead].pn
        guard targetPN >= firstPN else { return nil }
        let off = targetPN - firstPN
        let avail = UInt64(unacked.count - unackedHead)
        guard off < avail else { return nil }
        return unacked[unackedHead + Int(off)]
    }

    private func onTally(_ t: StreamTally, now: ContinuousClock.Instant) {
        if t.largest > pn {
            gone()
            return
        }
        let was = far
        if t.settled < was.settled || t.next < was.next || t.largest < was.largest {
            return
        }
        far = StreamFarState(largest: t.largest, settled: t.settled, next: t.next)
        if let p = sent(t.largest), t.largest > was.largest {
            markHeard(p.mark)
        }
        settle(t)
        stripesHeld(t, now: now)
    }

    private func settle(_ t: StreamTally) {
        var n = 0
        var sentSum = 0
        while unackedHead + n < unacked.count && unacked[unackedHead + n].pn < t.settled {
            sentSum += unacked[unackedHead + n].size
            n += 1
        }
        guard n > 0 else { return }
        unackedHead += n
        listed -= sentSum
        settledBytes &+= UInt64(sentSum)
        compactUnacked()
    }

    private func compactUnacked() {
        if unackedHead == unacked.count {
            unacked.removeAll(keepingCapacity: true)
            unackedHead = 0
        } else if unackedHead >= 512 && unackedHead >= unacked.count - unackedHead {
            unacked.removeFirst(unackedHead)
            unackedHead = 0
        }
    }

    private func stripesHeld(_ t: StreamTally, now: ContinuousClock.Instant) {
        let named = t.stripes
        var namedIdx = 0
        let lastNamed = named.last?.first ?? 0
        let limit = max(t.settled, t.next)

        for s in stripes {
            if s.first >= limit && s.first > lastNamed { break }
            if s.done { continue }
            while namedIdx < named.count && named[namedIdx].first < s.first {
                namedIdx += 1
            }
            while s.heard < s.members.count && s.members[s.heard].pn < t.next {
                memberIn(s.members[s.heard])
                s.heard += 1
            }
            if s.closed && s.first &+ s.span < t.next {
                stripeWhole(s)
            } else if namedIdx < named.count && named[namedIdx].first == s.first {
                let entry = named[namedIdx]
                if entry.whole {
                    if s.closed { stripeWhole(s) }
                } else {
                    stripeCount(s, packets: entry.packets, repairs: entry.repairs, settled: t.settled)
                }
            } else if s.first < t.settled && (!t.more || s.first < lastNamed) {
                var lo = 0
                var hi = s.members.count
                while lo < hi {
                    let mid = (lo + hi) >> 1
                    if s.members[mid].pn >= t.next {
                        hi = mid
                    } else {
                        lo = mid + 1
                    }
                }
                stripeCount(s, packets: lo, repairs: 0, settled: t.settled)
            }
        }

        if t.more, let oldestNamed = t.stripes.first {
            stripesReview(now: now)
            if oldestNamed.first < watermark(pn: pn &+ 1) {
                pingDue = true
            }
        }
    }

    private func stripeCount(_ s: SenderStripe, packets: Int, repairs: Int, settled: UInt64) {
        s.got = min(packets, s.k)
        s.repGot = repairs
        if s.got == s.k {
            for p in s.members { memberIn(p) }
        }
        var loM = 0
        var hiM = s.members.count
        while loM < hiM {
            let mid = (loM + hiM) >> 1
            if s.members[mid].pn >= settled { hiM = mid } else { loM = mid + 1 }
        }
        s.fly = s.members.count - loM

        var loR = 0
        var hiR = s.reps.count
        while loR < hiR {
            let mid = (loR + hiR) >> 1
            if s.reps[mid].pn >= settled { hiR = mid } else { loR = mid + 1 }
        }
        s.repFly = s.reps.count - loR
        touch(s)
    }

    private func stripeWhole(_ s: SenderStripe) {
        for p in s.members { memberIn(p) }
        s.got = s.k
        s.fly = 0
        touch(s)
    }

    private func memberIn(_ p: SentPacket) {
        guard !p.isIn else { return }
        p.isIn = true
        onFramesAcked(p)
    }

    private func onFramesAcked(_ p: SentPacket) {
        for f in p.frames {
            switch f.type {
            case .stream:
                if let s = existingStream(for: f.id) {
                    let doneNow = s.withLock { () -> Bool in
                        s.unackedBytes = s.unackedBytes >= f.len ? (s.unackedBytes - f.len) : 0
                        if f.fin { s.finAcked = true }
                        return s.finAcked && s.unackedBytes == 0 && s.writeClosed
                    }
                    if doneNow { needReap = true }
                }
            case .open:
                if let s = existingStream(for: f.id) {
                    s.withLock { s.openAcked = true }
                }
            case .reset:
                if let s = existingStream(for: f.id) {
                    s.withLock { s.resetAcked = true }
                    needReap = true
                }
            default:
                break
            }
        }
    }

    private func sizing() -> StreamLossShare {
        if loss.seen == 0 && arr.passed > 0 {
            back = StreamLossShare(
                share: Double(arr.gone) / Double(arr.passed),
                seen: Int(min(arr.passed, UInt64(StreamStripeConstants.lossSpan)))
            )
            return back
        }
        return loss
    }

    private func watermark(pn nextPN: UInt64) -> UInt64 {
        var drop = 0
        while drop < stripes.count && stripes[drop].done { drop += 1 }
        if drop > 0 { stripes.removeFirst(drop) }
        return stripes.first?.first ?? nextPN
    }

    private func markHeard(_ w: UInt64) {
        if w > peerMark { peerMark = w }
    }

    private func markTimer(now: ContinuousClock.Instant) {
        guard let due = markDue, now >= due else { return }
        markDue = nil
        if live == 0 && peerMark <= lastMember && markPingedMember < lastMember {
            markPingedMember = lastMember
            pingDue = true
        }
    }

    private func stripeFor(pn curPN: UInt64, brief: Bool, now: ContinuousClock.Instant) -> (stripe: SenderStripe?, index: Int) {
        if brief {
            var s = openBrief
            if let active = s, (curPN - active.first >= StreamStripeConstants.maxStripeSpan || active.members.count >= StreamStripeConstants.stripeMax) {
                briefClose(now: now)
                s = nil
            }
            guard let active = s else { return (nil, 0) }
            return (active, active.members.count)
        }
        var s = openStripe
        if let active = s, (curPN - active.first >= StreamStripeConstants.maxStripeSpan || active.members.count >= StreamStripeConstants.stripeMax) {
            stripeClose(active, now: now, conf: aheadConf())
            s = nil
        }
        guard let active = s else { return (nil, 0) }
        return (active, active.members.count)
    }

    private func briefEnd(for s: SenderStripe, now: ContinuousClock.Instant) -> ContinuousClock.Instant {
        let gap: Double
        if let prev = briefAt {
            gap = min(durationSeconds(now - prev), StreamStripeConstants.briefSpanSec)
        } else {
            gap = StreamStripeConstants.briefSpanSec
        }
        briefAt = now
        briefGapSec = max(gap, briefGapSec - briefGapSec / 16.0)
        let end = s.began + streamDurationFromSeconds(StreamStripeConstants.briefSpanSec)
        if briefGapSec >= StreamStripeConstants.briefSpanSec || now + streamDurationFromSeconds(briefGapSec) > end {
            return now
        }
        let quiet = now + streamDurationFromSeconds(2.0 * briefGapSec)
        return quiet < end ? quiet : end
    }

    private func briefClose(now: ContinuousClock.Instant) {
        guard let s = openBrief else { return }
        openBrief = nil
        briefDue = nil
        let mp = max(Self.minPacketBytes, cfg.maxPacket())
        if reads312() && s.longest + StreamWireConstants.repairHeader <= (mp * 7) / 8 {
            s.uncut = true
        }
        s.tail = true
        stripeClose(s, now: now, conf: StreamStripeConstants.certain)
    }

    private func briefTimer(now: ContinuousClock.Instant) {
        if openBrief != nil, let due = briefDue, now >= due {
            briefClose(now: now)
        }
        while let oldest = briefs.first, oldest !== openBrief,
              oldest.done || durationSeconds(now - oldest.began) > StreamStripeConstants.datagramLifeSec {
            oldest.must = 0
            oldest.aim = 0
            oldest.poke = 0
            touch(oldest)
            briefs.removeFirst()
        }
    }

    private static func memberInfo(_ frames: [SentFrame]) -> (isMember: Bool, must: Bool, isDatagramOnly: Bool) {
        var isM = false
        var mustArrive = false
        var hasDg = false
        for f in frames where f.type != .ping {
            isM = true
            if f.type == .datagram {
                hasDg = true
            } else {
                mustArrive = true
            }
        }
        return (isM, mustArrive, isM && hasDg && !mustArrive)
    }

    private func stripeAdd(_ existing: SenderStripe?, packet p: SentPacket, ownBytes: Data, must: Bool, brief: Bool, now: ContinuousClock.Instant) {
        let s: SenderStripe
        if let existing {
            s = existing
        } else {
            let created = SenderStripe(first: p.pn, brief: brief, now: now)
            stripes.append(created)
            if brief {
                openBrief = created
                briefs.append(created)
            } else {
                openStripe = created
            }
            live += 1
            s = created
        }
        lastMember = p.pn
        p.stripe = s
        p.ownBytes = ownBytes
        p.must = must
        s.members.append(p)
        s.k = s.members.count
        s.span = p.pn - s.first
        s.size += ownBytes.count
        if ownBytes.count > s.longest { s.longest = ownBytes.count }
        s.fly += 1
        if must { s.must += 1 }
        if burstLeft > 0 { s.burstRate = burstRate }
        if brief {
            let due = briefEnd(for: s, now: now)
            if due <= now {
                briefClose(now: now)
            } else {
                briefDue = due
            }
        } else {
            quietDue = nil
            quietDone = false
        }
    }

    private func stripeSize() -> Int {
        let mss = max(1, pv.mss)
        return min(max(pv.bdp / mss, StreamStripeConstants.stripeMin), StreamStripeConstants.stripeMax)
    }

    private func stripeFull(now: ContinuousClock.Instant) {
        if let s = openStripe, (s.members.count >= stripeSize() || (pn &+ 1) - s.first >= StreamStripeConstants.maxStripeSpan) {
            stripeClose(s, now: now, conf: aheadConf())
        }
    }

    private func aheadConf() -> Double {
        limited ? StreamStripeConstants.sure : StreamStripeConstants.bulk
    }

    private func stripeClose(_ s: SenderStripe, now: ContinuousClock.Instant, conf: Double) {
        guard !s.closed else { return }
        s.closed = true
        stripesClosed &+= 1
        stripePackets &+= UInt64(s.members.count)
        if openStripe === s { openStripe = nil }
        if conf > 0 { stripeAhead(s, conf: conf) }
        touch(s)
    }

    private func stripeAhead(_ s: SenderStripe, conf: Double) {
        guard cfg.tailRepair, !s.done, s.got < s.k else { return }
        stripeAim(s, conf: conf, ahead: true)
    }

    private func stripeAim(_ s: SenderStripe, conf: Double, ahead: Bool) {
        if conf > s.aim {
            s.aim = conf
            s.ahead = s.ahead || ahead
        } else if !ahead || s.ahead {
            return
        } else {
            s.ahead = true
        }
        stripeQueue(s)
    }

    private func stripeQueue(_ s: SenderStripe) {
        guard !s.queued, !s.done else { return }
        s.queued = true
        var lo = 0
        var hi = supply.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if supply[mid].first > s.first { hi = mid } else { lo = mid + 1 }
        }
        supply.insert(s, at: lo)
    }

    private func stripeWants(_ s: SenderStripe) -> Bool {
        if s.done { return false }
        if s.poke > 0 { return true }
        if s.aim > 0 && s.repFly < 4 * s.members.count + 8 {
            let srcs = s.ahead ? s.fly : 0
            var p = sizing().sized(margin: s.tail || s.size <= StreamStripeConstants.smallBytes)
            if s.aim < StreamStripeConstants.sure && pv.lossKnown {
                p = min(p, pv.lossBelow)
            }
            let cov: Double
            if s.brief {
                let pSpell = max(p, spells.share())
                let q = max(pSpell, peerLostAgain)
                cov = StreamStripeMath.coveredSpells(p: pSpell, q: q, cut: s.cut, need: s.need(), srcs: srcs, reps: s.repFly)
            } else {
                cov = StreamStripeMath.covered(p: p, need: s.need(), srcs: srcs, reps: s.repFly, cut: s.cut)
            }
            if cov < s.aim {
                return true
            }
        }
        s.aim = 0
        s.ahead = false
        return false
    }

    private func touch(_ s: SenderStripe) {
        if !s.touched && !s.done {
            s.touched = true
            touchedStripes.append(s)
        }
    }

    private func stripesReview(now: ContinuousClock.Instant) {
        var i = 0
        while i < touchedStripes.count {
            let s = touchedStripes[i]
            s.touched = false
            stripeReview(s, now: now)
            i += 1
        }
        touchedStripes.removeAll(keepingCapacity: true)
    }

    private func stripeReview(_ s: SenderStripe, now: ContinuousClock.Instant) {
        if s.done { return }
        if s.settled() {
            if s.missing() == 0 {
                for p in s.members { memberIn(p) }
            }
            stripeDone(s)
            if live == 0 && peerMark <= lastMember && markPingedMember < lastMember {
                markDue = now + streamDurationFromSeconds(StreamStripeConstants.markDelaySec)
            }
            return
        }
        if s.must == 0 || s.missing() == 0 { return }
        if !s.closed { stripeClose(s, now: now, conf: 0) }
        let need = s.need()
        if need <= 0 {
            if s.repFly == 0 && s.fly == 0 && s.aim == 0 && s.poke == 0 {
                s.poke = 1
                stripeQueue(s)
            }
            return
        }
        let conf = s.sureConfidence()
        if s.aim < conf
            && StreamStripeMath.covered(p: sizing().sized(margin: false), need: need, srcs: 0, reps: s.repFly) < (1.0 - conf)
        {
            stripeAim(s, conf: conf, ahead: false)
        }
    }

    private func stripeDone(_ s: SenderStripe) {
        s.done = true
        live -= 1
        s.aim = 0
        s.poke = 0
        for p in s.members { p.ownBytes = nil }
        s.members.removeAll(keepingCapacity: false)
        s.reps.removeAll(keepingCapacity: false)
        s.block = nil
    }

    private func stripeOwing() -> SenderStripe? {
        while let s = supply.first {
            if stripeWants(s) { return s }
            s.queued = false
            supply.removeFirst()
            touch(s)
        }
        return nil
    }

    private func stripeProbe(now: ContinuousClock.Instant) -> SenderStripe? {
        for s in stripes {
            if s.done || s.must == 0 || s.got == s.k { continue }
            if !s.closed { stripeClose(s, now: now, conf: 0) }
            if s.poke == 0 {
                s.poke = 4
                let p = sizing().sized(margin: true)
                let target = s.sureConfidence()
                while s.poke < 16 && StreamStripeMath.covered(p: p, need: 2, srcs: 0, reps: s.poke) < target {
                    s.poke += 1
                }
            }
            stripeQueue(s)
            return s
        }
        return nil
    }

    private func stripeRepair(_ s: SenderStripe) -> (rIndex: Int, seed: UInt32, coded: Data) {
        if s.block == nil {
            var sources: [Data] = []
            if s.uncut {
                sources.reserveCapacity(s.members.count)
                for p in s.members {
                    sources.append(p.ownBytes ?? Data())
                }
            } else {
                sources.reserveCapacity(2 * s.members.count)
                for p in s.members {
                    let b = p.ownBytes ?? Data()
                    let h = (b.count + 1) / 2
                    let start = b.startIndex
                    sources.append(Data(b[start..<start.advanced(by: h)]))
                    sources.append(Data(b[start.advanced(by: h)...]))
                }
            }
            s.block = FECBlock(sources: sources)
            for p in s.members { p.ownBytes = nil }
            repairedStripes &+= 1
        }
        let rIdx = s.nextR
        let result = s.block!.repair(rIdx)
        s.nextR += 1
        return (rIdx, result.seed, result.coded)
    }

    private func quiet(now: ContinuousClock.Instant, held: Bool) {
        if quietDone || stripes.isEmpty { return }
        if quietDue == nil {
            quietDue = now + streamDurationFromSeconds(StreamStripeConstants.stripeQuietSec)
            quietHeld = held
        } else if !held {
            quietHeld = false
        }
    }

    private func quietTimer(now: ContinuousClock.Instant) {
        guard let due = quietDue, now >= due else { return }
        quietDue = nil
        quietDone = true
        let wasOpen = openStripe
        if let open = wasOpen { stripeClose(open, now: now, conf: 0) }
        if quietHeld {
            if let open = wasOpen {
                stripeAhead(open, conf: aheadConf())
                open.tail = true
            }
            return
        }
        for s in stripes where !s.done && s.closed {
            stripeAhead(s, conf: s.sureConfidence())
            s.tail = true
            touch(s)
        }
    }

    // MARK: - PTO & Zero-Hz Sleep Scheduling

    private func ptoSeconds() -> Double {
        let s = pv.srttNs > 0 ? pv.srttSeconds : cfg.initialRTTSeconds
        var v = pv.srttNs > 0 ? pv.rttVarSeconds : (cfg.initialRTTSeconds / 2.0)
        if 4.0 * v < 0.001 { v = 0.00025 }
        let scale = Double(1 << min(ptoCount, 10))
        return (s + 4.0 * v + cfg.maxAckDelaySeconds) * scale
    }

    private func keepsAlive() -> Bool {
        cfg.keepaliveSeconds > 0 && listed == 0 && openStreamCount > 0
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
        if listed > 0, let le = lastEliciting, durationSeconds(now - le) >= ptoSeconds() {
            ptoCount = min(ptoCount + 1, 10)
            ptoTotal &+= 1
            probesDue = Self.maxPTOProbes
            lastEliciting = now
        }
        if let ad = ackDue, now >= ad {
            ackNow = true
        }
        if let sd = arr.settleDue(), now >= sd, arr.settle(now: now, tripSeconds: rttSeconds()) {
            ackNow = true
            news = true
        }
        briefTimer(now: now)
        quietTimer(now: now)
        markTimer(now: now)
    }

    private func rescheduleTimer(now: ContinuousClock.Instant) {
        guard let timer = deadlineTimer else { return }
        var next: ContinuousClock.Instant?
        func consider(_ t: ContinuousClock.Instant?) {
            guard let t else { return }
            if next == nil || t < next! { next = t }
        }
        consider(ackDue)
        consider(arr.settleDue())
        consider(briefDue)
        if cfg.idleTimeoutSeconds > 0 {
            consider(lastRecv + streamDurationFromSeconds(cfg.idleTimeoutSeconds + 0.005))
        }
        if keepsAlive() {
            consider(lastSendAt + streamDurationFromSeconds(cfg.keepaliveSeconds))
        }
        consider(quietDue)
        consider(markDue)
        if listed > 0, let le = lastEliciting {
            consider(le + streamDurationFromSeconds(ptoSeconds()))
        }
        let mp = cfg.maxPacket()
        if wantSend() && windowOpen(size: mp) {
            consider(paceWake())
        }

        guard let target = next else {
            if !armedTimerDisarmed {
                timer.schedule(deadline: .distantFuture)
                armedTimerDisarmed = true
                armedTimerTarget = nil
                sharedLock.withLock { $0.timerDisarmed = true }
            }
            return
        }
        var waitSec = max(0.0, durationSeconds(target - now))
        if mp < Self.minPacketBytes && waitSec < Self.noPacketPollSec {
            waitSec = Self.noPacketPollSec
        }
        let effectiveTarget = now + streamDurationFromSeconds(waitSec)
        if !armedTimerDisarmed, let prev = armedTimerTarget {
            let delta = durationSeconds(effectiveTarget - prev)
            if waitSec > 1.0 {
                if abs(delta) < 0.5 { return }
            } else {
                if delta >= -0.0005 && delta <= 0.001 { return }
            }
        }
        let waitNs = Int(min(waitSec, 3600.0) * 1_000_000_000.0)
        let leeway: DispatchTimeInterval = waitSec > 1.0 ? .milliseconds(250) : .microseconds(250)
        timer.schedule(deadline: .now() + .nanoseconds(waitNs), leeway: leeway)
        if armedTimerDisarmed {
            sharedLock.withLock { $0.timerDisarmed = false }
        }
        armedTimerDisarmed = false
        armedTimerTarget = effectiveTarget
    }

    // MARK: - Sending, Pacing & Paused-Stream Flow Control

    @inline(__always)
    private func paceMaySend(now: ContinuousClock.Instant) -> Bool {
        durationSeconds(nextSend - now) <= 2.0 * Self.pacingQuantumSec
    }

    @inline(__always)
    private func paceWake() -> ContinuousClock.Instant {
        nextSend - streamDurationFromSeconds(Self.pacingQuantumSec)
    }

    private func windowOpen(size: Int) -> Bool {
        var w = pv.window
        if let first = supply.first, first.tail, !pv.probeRTT {
            w *= 2
        }
        return pv.inFlight + size + cfg.overhead <= w
    }

    private func hasUnsent() -> Bool {
        if !supply.isEmpty { return true }
        if sharedLock.withLock({ !$0.dgOut.isEmpty }) { return true }
        for s in allStreamsSnapshot() {
            let u = s.withLock { !s.resetSent && !s.resetRecv && s.sendNext < s.finOffLocked() }
            if u { return true }
        }
        return false
    }

    private func reporting() {
        if let repFn = cfg.reporting, (ackNow || ackDue != nil) {
            repFn(repeating && !news)
        }
    }

    private func free() -> UInt64 {
        let held = connRecvd - min(connConsumed, connRecvd)
        return cfg.connWindow - min(held, cfg.connWindow)
    }

    private func creditLeft() -> UInt64 {
        connPeerMax - min(connSent, connPeerMax)
    }

    private func wantSend() -> Bool {
        if !ctrl.isEmpty || probesDue > 0 || pingDue || !supply.isEmpty { return true }
        if sharedLock.withLock({ !$0.dgOut.isEmpty }) { return true }
        let left = creditLeft()
        for s in allStreamsSnapshot() {
            if s.withLock({ s.hasSendableLocked(left: left) }) { return true }
        }
        return false
    }

    private func queueAckFrequency() {
        let rawMP = cfg.maxPacket()
        guard pv.srttNs > 0, rawMP >= Self.minPacketBytes, (pn > 0 || openStreamCount > 0) else { return }
        let mp = max(Self.minPacketBytes, rawMP)
        let every = min(max(pv.window / (4 * mp), 1), Self.ackEvery)
        let delay = min(max(pv.srttSeconds / 4.0, 0.001), cfg.maxAckDelaySeconds)
        if every == afThresh && delay > afDelay * 0.75 && delay < afDelay * 1.25 {
            return
        }
        afSeq &+= 1
        afThresh = every
        afDelay = delay
        ctrl.append(CtrlFrame(type: .ackFreq, id: afSeq, max: UInt64(every), off: UInt64(delay * 1_000_000.0)))
    }

    private func queueWindowUpdates(now: ContinuousClock.Instant) {
        backlog = 0
        let rtt = rttSeconds()
        let renew = max(free() / Self.creditStep, 1)
        let left = creditLeft()
        let mp = max(1200, cfg.maxPacket())
        let ss = allStreamsSnapshot()
        var consumedSum: UInt64 = 0
        var resets: [(TsubasaStream, UInt8)] = []

        for s in ss {
            s.withLock {
                if s.wantReset && !s.resetSent {
                    resets.append((s, s.resetCode))
                } else if s.cutRequested && !s.resetSent && !s.resetRecv {
                    let fo = s.finOffLocked()
                    if s.sendNext >= fo || s.sendNext >= s.sendLimitLocked(left: left) {
                        resets.append((s, s.resetCode))
                    }
                }
                consumedSum &+= s.consumedTotalLocked()
                if !s.resetSent && !s.resetRecv {
                    backlog &+= (s.finOffLocked() &- s.sendNext)
                }
                s.readerPaceLocked(now: now, rttSeconds: rtt)
                s.step = renew
                if !s.finRecv && !s.resetRecv && !s.resetSent && s.tellDueLocked(maxPacket: mp) {
                    let limit = s.recvLimitLocked(maxPacket: mp)
                    s.recvMax = max(s.recvMax, limit)
                    s.said = s.keptLocked()
                    ctrl.append(CtrlFrame(type: .maxData, id: s.id, max: s.recvMax))
                }
            }
        }
        for (s, code) in resets {
            resetStream(s, code: code)
        }
        let dgBytes: UInt64 = sharedLock.withLock { st in
            var sum: UInt64 = 0
            for d in st.dgOut { sum &+= UInt64(d.payload.count) }
            return sum
        }
        backlog &+= dgBytes

        connConsumed = connConsumedBase &+ consumedSum
        let nextConnMax = connConsumed &+ cfg.connWindow
        if nextConnMax >= connRecvMax &+ max(free() / Self.creditStep, 1) {
            connRecvMax = nextConnMax
            ctrl.append(CtrlFrame(type: .maxData, id: 0, max: connRecvMax))
        }
    }

    private func sendAll(now initialNow: ContinuousClock.Instant) {
        var now = initialNow
        queueWindowUpdates(now: now)
        queueAckFrequency()
        defer {
            flushOutq()
            wakeWriters()
        }
        stripesReview(now: now)

        if backlog == 0 && listed > 0 {
            quiet(now: now, held: false)
            haste.end(view: pv)
        }
        if listed == 0 && backlog > 0 && backlog <= UInt64(Self.maxShortBurst) && burstLeft <= 0 {
            burstLeft = Int(backlog)
            let firstRate = Double(backlog) / max(0.001, rttSeconds() / 4.0)
            if reads312() {
                haste.begin(rate: pv.pacing, first: firstRate, now: now)
                burstRate = haste.pace
            } else {
                burstRate = firstRate
            }
        }
        let maxPkt = max(Self.minPacketBytes, cfg.maxPacket())
        let waiting = backlog &+ UInt64(supply.count) &* UInt64(maxPkt)
        limited = path.offer(waiting: Int(min(waiting, 1 << 30)), now: now)

        for _ in 0..<1024 {
            reporting()
            let mp = cfg.maxPacket()
            if mp < Self.minPacketBytes { return }
            let probe = probesDue > 0
            let cwndOK = windowOpen(size: mp)
            if !probe && !(cwndOK && paceMaySend(now: now)) {
                if ackNow {
                    _ = sendPacket(now: now, maxPacket: mp, withData: false)
                }
                if !wantSend() {
                    quiet(now: now, held: false)
                } else if !cwndOK {
                    quiet(now: now, held: true)
                } else if heldAt == nil {
                    heldAt = now
                }
                return
            }
            let (sent, eliciting) = sendPacket(now: now, maxPacket: mp, withData: true)
            if !sent {
                if cwndOK && !hasUnsent() {
                    path.dry()
                    limited = true
                    quiet(now: now, held: false)
                }
                return
            }
            if probe && eliciting { probesDue -= 1 }
            if !eliciting { return }
            if let h = heldAt {
                path.gap(nanos: durationNanos(now - h))
                heldAt = nil
            }
            now = .now
        }
    }

    private func datagramHead() -> Int {
        sharedLock.withLock { st -> Int in
            guard let first = st.dgOut.first else { return 0 }
            return 1 + StreamWireCodec.uvLen(first.stream.id) + StreamWireCodec.uvLen(UInt64(first.payload.count)) + first.payload.count
        }
    }

    private func sendPacket(
        now: ContinuousClock.Instant,
        maxPacket: Int,
        withData initialWithData: Bool
    ) -> (sent: Bool, eliciting: Bool) {
        var withData = initialWithData
        stripeFull(now: now)
        pn &+= 1
        let curPN = pn
        newData = false
        let mark = watermark(pn: curPN)
        headLen = StreamWireCodec.uvLen(curPN) + StreamWireCodec.uvLen(curPN - mark)

        var rep: SenderStripe? = nil
        var repRIndex: Int = 0
        var seed: UInt32 = 0
        var sym = Data()
        if withData {
            rep = stripeOwing()
            if rep == nil && probesDue > 0 {
                rep = stripeProbe(now: now)
            }
            if let r = rep {
                (repRIndex, seed, sym) = stripeRepair(r)
            }
        }

        let needDgRoom = (withData && rep == nil) ? datagramHead() : 0
        func beforeLen(_ reportBytes: Int) -> Int {
            1 + StreamWireCodec.uvLen(UInt64(reportBytes)) + reportBytes + headLen
        }

        let use312 = reads312()
        let repHdrSize: Int = {
            if let r = rep, use312,
               curPN >= r.first, (curPN - r.first) < (1 << 24),
               r.span <= 0xFFFF, r.k >= 1, r.k <= 256, repRIndex <= 0xFFFF
            {
                return StreamWireConstants.lastRepairHeader
            }
            return StreamWireConstants.repairHeader
        }()

        var reports: [UInt8] = []
        var hasAck = false
        let ackRides = !ackNow
        if (ackNow || (ackDue != nil && withData)) && arr.topAt != nil {
            var ackBuf: [UInt8] = []
            ackBuf.reserveCapacity(64)
            appendReport(into: &ackBuf, now: now, wideBudget: withData ? 0 : maxPacket)
            let bLen = beforeLen(ackBuf.count)
            let overflowsRepair = (rep != nil && bLen + repHdrSize + sym.count > maxPacket)
            let overflowsDatagram = (needDgRoom > 0 && bLen + needDgRoom > maxPacket - StreamWireConstants.memberRoom)
            if overflowsRepair || overflowsDatagram {
                if ackNow {
                    rep = nil
                    withData = false
                    reports = ackBuf
                    hasAck = true
                }
            } else {
                reports = ackBuf
                hasAck = true
            }
        }

        var b: [UInt8] = []
        b.reserveCapacity(maxPacket)
        StreamWireCodec.appendReportPart(&b, reports: reports)
        let ownOffset = b.count
        StreamWireCodec.appendUvarint(&b, curPN)
        StreamWireCodec.appendUvarint(&b, curPN - mark)

        var frames: [SentFrame] = []
        var ofStripe: SenderStripe? = nil
        var isMember = false
        var must = false
        var isBrief = false

        if let r = rep {
            let canLastRepair = use312
                && curPN >= r.first && (curPN - r.first) < (1 << 24)
                && r.span <= 0xFFFF && r.k >= 1 && r.k <= 256 && repRIndex <= 0xFFFF
            if canLastRepair {
                StreamWireCodec.appendLastRepair(
                    &b,
                    back: curPN - r.first,
                    span: r.span,
                    k: r.k,
                    brief: r.brief,
                    uncut: r.uncut,
                    r: repRIndex,
                    coded: sym
                )
            } else {
                StreamWireCodec.appendRepair(
                    &b,
                    first: r.first,
                    span: r.span,
                    k: r.k,
                    seed: seed,
                    coded: sym,
                    brief: r.brief,
                    uncut: r.uncut
                )
            }
            frames.append(SentFrame(type: .repair))
        } else if withData {
            fill(into: &b, maxPacket: maxPacket - StreamWireConstants.memberRoom, frames: &frames)
            if frames.isEmpty && (pingDue || probesDue > 0) {
                b.append(StreamFrameType.ping.rawValue)
                frames.append(SentFrame(type: .ping))
            }
            let mi = Self.memberInfo(frames)
            isMember = mi.isMember
            must = mi.must
            isBrief = use312 && mi.isDatagramOnly
            if isMember {
                let (st, idx) = stripeFor(pn: curPN, brief: isBrief, now: now)
                ofStripe = st
                let firstPN = st?.first ?? curPN
                StreamWireCodec.appendMember(&b, index: idx, off: curPN - firstPN, brief: isBrief)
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
            reportsSent(now: now)
        }
        let targetPath = pickSendPath(now: now, packetBytes: b.count + cfg.overhead)
        if frames.isEmpty {
            pn &-= 1
            emit(Data(b[0..<ownOffset]), filler: true, path: targetPath)
            return (true, false)
        }

        let carries = (rep != nil) || frames.contains { $0.type == .stream || $0.type == .datagram }
        let fullPkt = Data(b)
        emit(fullPkt, filler: !carries, path: targetPath)
        pingDue = false
        lastSendAt = now

        let p = SentPacket(pn: curPN, at: now, size: b.count, frames: frames, mark: mark)
        if let r = rep {
            p.stripe = r
            p.isRepair = true
            r.reps.append(p)
            r.poke = max(r.poke - 1, 0)
            r.repFly += 1
            repairsSent &+= 1
        } else if isMember {
            let ownData = ownOffset == 0 ? fullPkt : Data(b[ownOffset..<b.count])
            stripeAdd(ofStripe, packet: p, ownBytes: ownData, must: must, brief: isBrief, now: now)
        }
        unacked.append(p)
        listed += b.count
        let wire = b.count + cfg.overhead
        pv.inFlight += wire
        if haste.on {
            haste.sent(size: wire, data: carries && rep == nil, now: now)
        }
        if let lane = lanes[targetPath] {
            lane.pv.inFlight += wire
            let laneRate = lane.pv.pacing > 0 ? lane.pv.pacing : pv.pacing
            if laneRate > 0 {
                let floor = now - .milliseconds(2)
                if lane.nextSend < floor { lane.nextSend = floor }
                lane.nextSend = lane.nextSend + streamDurationFromSeconds(Double(wire) / laneRate)
            }
        }
        lastEliciting = now

        var rate = pv.pacing
        if burstLeft > 0 {
            rate = max(rate, burstRate)
            burstLeft -= b.count
        } else if let r = rep {
            rate = max(rate, r.burstRate)
        }
        if rate > 0 {
            let gap = Double(wire) / rate
            let floor = now - .milliseconds(2)
            if nextSend < floor { nextSend = floor }
            nextSend = nextSend + streamDurationFromSeconds(gap)
        }
        return (true, true)
    }

    private func emit(_ pkt: Data, filler: Bool, path: UInt8) {
        sentBytes &+= UInt64(pkt.count)
        sentPackets &+= 1
        if cfg.sendBatchOnPath != nil || cfg.sendBatch != nil {
            if !outq.isEmpty && outPath != path {
                flushOutq()
            }
            outPath = path
            outq.append(pkt)
            outFiller.append(filler)
            if outq.count >= Self.maxBatch {
                flushOutq()
            }
        } else if let sop = cfg.sendOnPath {
            _ = sop(path, pkt, filler)
        } else {
            _ = cfg.send(pkt, filler)
        }
    }

    private func flushOutq() {
        guard !outq.isEmpty else { return }
        flushes &+= 1
        if let sbPath = cfg.sendBatchOnPath {
            _ = sbPath(outPath, outq, outFiller)
        } else if let sb = cfg.sendBatch {
            _ = sb(outq, outFiller)
        } else if let sop = cfg.sendOnPath {
            for (i, p) in outq.enumerated() {
                _ = sop(outPath, p, outFiller[i])
            }
        } else {
            for (i, p) in outq.enumerated() {
                _ = cfg.send(p, outFiller[i])
            }
        }
        outq.removeAll(keepingCapacity: true)
        outFiller.removeAll(keepingCapacity: true)
    }

    private func wakeWriters() {
        guard !fedStreams.isEmpty else { return }
        var observers: [@Sendable () -> Void] = []
        for s in fedStreams {
            if let obs = s.wakeWriterAfterTurn() {
                observers.append(obs)
            }
        }
        fedStreams.removeAll(keepingCapacity: true)
        for obs in observers { obs() }
    }

    private func fill(into b: inout [UInt8], maxPacket: Int, frames: inout [SentFrame]) {
        if windowsDue {
            let start = b.count
            StreamWireCodec.appendWindows(&b, stream: cfg.streamWindow, conn: cfg.connWindow)
            if b.count <= maxPacket {
                frames.append(SentFrame(type: .windows))
                windowsDue = false
            } else {
                b.removeSubrange(start..<b.count)
            }
        }

        while let f = ctrl.first {
            let start = b.count
            switch f.type {
            case .maxData:
                StreamWireCodec.appendMaxData(&b, id: f.id, max: f.max)
            case .reset:
                StreamWireCodec.appendReset(&b, id: f.id, code: f.code)
            case .ackFreq:
                StreamWireCodec.appendAckFreq(&b, seq: f.id, every: f.max, delayUs: f.off)
            default:
                ctrl.removeFirst()
                continue
            }
            if b.count > maxPacket {
                b.removeSubrange(start..<b.count)
                break
            }
            frames.append(SentFrame(type: f.type, id: f.id, off: f.off, max: f.max, code: f.code))
            ctrl.removeFirst()
        }

        fillDatagrams(into: &b, maxPacket: maxPacket, frames: &frames)

        let ss = allStreamsSnapshot()
        let n = ss.count
        guard n > 0 else { return }
        let startIdx = Int(pn % UInt64(n))
        for k in 0..<n {
            let s = ss[(startIdx + k) % n]
            let room = maxPacket - b.count - StreamWireConstants.streamFrameOverhead
            if room <= 0 { return }
            fillStream(s, into: &b, maxPacket: maxPacket, frames: &frames)
        }
    }

    private func fillDatagrams(into b: inout [UInt8], maxPacket: Int, frames: inout [SentFrame]) {
        let curHeadLen = headLen
        let initialCount = b.count
        let taken: [(id: UInt64, payload: Data)] = sharedLock.withLock { st in
            guard !st.dgOut.isEmpty else { return [] }
            let now: ContinuousClock.Instant = .now
            var curLen = initialCount
            var selected: [(id: UInt64, payload: Data)] = []
            while let d = st.dgOut.first {
                if durationSeconds(now - d.at) > StreamWireConstants.datagramMaxAgeSec {
                    st.dgOut.removeFirst()
                    st.dgDropped &+= 1
                    continue
                }
                let frameLen = 1
                    + StreamWireCodec.uvLen(d.stream.id)
                    + StreamWireCodec.uvLen(UInt64(d.payload.count))
                    + d.payload.count
                if curLen + frameLen > maxPacket {
                    if curHeadLen + frameLen > maxPacket {
                        st.dgOut.removeFirst()
                        st.dgDropped &+= 1
                        continue
                    }
                    break
                }
                curLen += frameLen
                selected.append((d.stream.id, d.payload))
                st.dgOut.removeFirst()
                st.dgSent &+= 1
            }
            return selected
        }
        guard !taken.isEmpty else { return }
        for item in taken {
            StreamWireCodec.appendDatagram(&b, id: item.id, payload: item.payload)
            frames.append(SentFrame(type: .datagram, id: item.id))
        }
        newData = true
    }

    private func fillStream(_ s: TsubasaStream, into b: inout [UInt8], maxPacket: Int, frames: inout [SentFrame]) {
        var newlyFed = false
        s.withLock {
            if s.resetSent || s.resetRecv { return }
            if s.local && !s.openSent {
                let start = b.count
                StreamWireCodec.appendOpen(&b, id: s.id, addr: s.remoteAddr)
                if b.count + StreamWireConstants.streamFrameOverhead < maxPacket {
                    frames.append(SentFrame(type: .open, id: s.id))
                    s.openSent = true
                } else {
                    b.removeSubrange(start..<b.count)
                    return
                }
            }
            while true {
                let room = maxPacket - b.count - StreamWireConstants.streamFrameOverhead
                if room <= 0 { return }
                var off: UInt64 = 0
                var takeLen: UInt64 = 0
                var fin = false
                let fo = s.finOffLocked()
                let end = min(fo, s.sendLimitLocked(left: creditLeft()))
                if s.sendNext >= end {
                    if s.finQueuedLocked() && !s.finSent && s.sendNext == fo {
                        off = s.sendNext
                        takeLen = 0
                        fin = true
                    } else {
                        return
                    }
                } else {
                    off = s.sendNext
                    takeLen = min(end - s.sendNext, UInt64(room))
                    connSent &+= takeLen
                    newData = true
                }
                if s.finQueuedLocked() && off &+ takeLen == fo {
                    fin = true
                }
                StreamWireCodec.appendStreamHeader(&b, id: s.id, off: off, length: takeLen, fin: fin)
                if s.takeBytesLocked(into: &b, length: takeLen) {
                    newlyFed = true
                }
                frames.append(SentFrame(type: .stream, id: s.id, off: off, len: takeLen, fin: fin))
                if fin { s.finSent = true }
                if takeLen == 0 { return }
            }
        }
        if newlyFed { fedStreams.append(s) }
    }

    private func resetStream(_ s: TsubasaStream, code: UInt8) {
        let already = s.withLock { () -> Bool in
            let prev = s.resetSent
            s.resetSent = true
            s.writeOffLocked()
            return prev
        }
        needReap = true
        if !already {
            ctrl.append(CtrlFrame(type: .reset, id: s.id, code: code))
        }
        s.fail(.reset(code: code))
    }

    private func reapIfNeeded(now: ContinuousClock.Instant) -> Bool {
        if !needReap && listed > 0, let last = lastReapAt, durationSeconds(now - last) < 0.050 {
            return false
        }
        needReap = false
        lastReapAt = now
        let snapshot = allStreamsSnapshot()
        guard !snapshot.isEmpty else { return false }
        var delta: UInt64 = 0
        var toRemove: [(id: UInt64, high: UInt64)] = []
        for s in snapshot {
            let (done, c, h) = s.withLock { (s.finishedLocked(), s.consumedTotalLocked(), s.recvHigh) }
            if done {
                delta &+= c
                toRemove.append((s.id, h))
            }
        }
        guard !toRemove.isEmpty else { return false }
        let removed = toRemove
        sharedLock.withLock { st in
            for item in removed { st.streams.removeValue(forKey: item.id) }
        }
        for item in removed {
            forgotten[item.id] = GoneStream(at: now, high: item.high)
        }
        if forgotten.count > 1024 {
            let cutoff = now - .seconds(60)
            forgotten = forgotten.filter { $0.value.at >= cutoff }
        }
        connConsumedBase &+= delta
        return true
    }

    private func lateData(id: UInt64, end: UInt64) {
        guard var g = forgotten[id], end > g.high else { return }
        let delta = end - g.high
        connConsumedBase &+= delta
        connRecvd &+= delta
        g.high = end
        forgotten[id] = g
    }

    private func publishIfNeeded(now: ContinuousClock.Instant, force: Bool) {
        if !force, let last = lastPublishAt, durationSeconds(now - last) < 0.050 { return }
        lastPublishAt = now
        publish()
    }

    private func publish() {
        var base = StreamStats()
        base.srttMs = pv.srttSeconds * 1000.0
        base.minRttMs = pv.minRTTSeconds * 1000.0
        base.bandwidthBps = pv.bandwidth
        base.cwnd = pv.window
        base.inflight = pv.inFlight
        base.tailRepairs = repairsSent
        base.tailRebuilt = rebuiltCount
        base.repairs = repairsSent
        base.repairedStripes = repairedStripes
        base.rebuilt = rebuiltCount
        base.stripes = stripesClosed
        base.stripePackets = stripePackets
        base.repairsIn = repairsIn
        base.repairsLate = repairsLate
        base.repairsOver = repairsOver
        base.lost = lostCount
        base.ptos = ptoTotal
        base.sentBytes = sentBytes
        base.sentPackets = sentPackets
        base.deliveredBytes = pv.delivered
        base.packetTurns = packetTurns
        base.timerTurns = timerTurns
        base.signalTurns = signalTurns
        base.flushes = flushes
        base.mode = pv.mode
        base.pacingRateBps = pv.pacing
        base.lossFactor = pv.lossFactor
        base.kneeBps = pv.knee
        base.packetLoss = loss.share
        base.lossRate = pv.lossKnown ? pv.lossBelow : -1
        base.keepMs = pv.keepSeconds * 1000.0

        let permille = UInt32(min(max(loss.share * 1000.0, 0.0), 1000.0))
        let snapshot = base
        sharedLock.withLock { s in
            var updated = snapshot
            updated.streams = s.streams.count
            s.lossPermille = permille
            s.stats = updated
        }
    }
}
