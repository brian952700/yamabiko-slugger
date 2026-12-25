// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import Network
import os

/// Length-delimited TCP / TLS stream transport matching `tsubasa/streamconn` and
/// `tsubasa/relay/stream.go` (`StreamClient`).
///
/// Supports:
/// - Raw TCP Chrome 158 TLS 1.3 mimicry (`-look quic` / `-look tls`) + AES-256-CTR record framing (`MimicTLSClient`)
/// - Standard TLS 1.2/1.3 (or plaintext TCP) + lossless two-step `CapPQ` ML-KEM-768 upgrade (`14+13` + confirm)
final class TCPTLSStream: @unchecked Sendable {
    private static let streamBeatSeconds: Double = 5.0
    private static let streamJitterSpread: Double = 0.30
    private static let pathTickSeconds: Double = 0.025
    private static let pathAckIntervalSeconds: Double = 0.250
    private static let handshakeTimeoutSeconds: Double = 10.0
    private static let recvMaxChunkBytes = 131_072
    private static let recvCompactThreshold = 65_536
    private static let recvMaxRetainedCapacity = 262_144
    private static let sendBatchChunkLimit = 65_536
    #if os(iOS)
    private static let maxInFlightBytes = 1 * 1024 * 1024
    #else
    private static let maxInFlightBytes = 4 * 1024 * 1024
    #endif

    let connectedAt: ContinuousClock.Instant = .now

    private let conn: NWConnection
    private let queue: DispatchQueue
    private let onMessages: @Sendable ([Data]) -> Void
    private let onDisconnect: @Sendable (String) -> Void
    private let mimicC2S: AESCTRStream?
    private let mimicDecoder: MimicTLSClient.RecordDecoder?
    private let mimicWriteLock = OSAllocatedUnfairLock(initialState: ())

    private struct State {
        var closed: Bool = false
        var recvBuf: [UInt8] = []
        var recvOffset: Int = 0
        var inFlightBytes: Int = 0
        var lastRX: ContinuousClock.Instant = .now
        var pulseQueue: DispatchQueue?
        var pulseLink: TsubasaLink?
        var pulseTimer: DispatchSourceTimer?
        var pulseBegan: ContinuousClock.Instant = .now
        var pulseBeatSeconds: Double = 5.0
        var pulseKeepSeconds: Double = 5.0
        var pulsePending: Bool = false
    }
    private let stateLock = OSAllocatedUnfairLock(initialState: State())

    var sessionAgeSeconds: Double {
        durationSeconds(.now - connectedAt)
    }

    static func dialAndHandshake(
        endpoint: ServerEndpoint,
        psk: Data,
        sni: String,
        insecure: Bool,
        look: String = "",
        lookName: String = "",
        pqEnabled: Bool = true,
        queue: DispatchQueue,
        makeLink: (TsubasaSession, Int) throws -> TsubasaLink,
        onMessages: @escaping @Sendable ([Data]) -> Void,
        onDisconnect: @escaping @Sendable (String) -> Void
    ) throws -> (link: TsubasaLink, stream: TCPTLSStream, rttMs: Int) {
        let lookLower = look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !lookLower.isEmpty {
            let trimmedLookName = lookName.trimmingCharacters(in: .whitespacesAndNewlines)
            let trimmedSNI = sni.trimmingCharacters(in: .whitespacesAndNewlines)
            let effectiveName = !trimmedLookName.isEmpty
                ? trimmedLookName
                : (!trimmedSNI.isEmpty ? trimmedSNI : endpoint.host)
            return try dialMimicTLS(
                endpoint: endpoint,
                psk: psk,
                serverName: effectiveName,
                queue: queue,
                makeLink: makeLink,
                onMessages: onMessages,
                onDisconnect: onDisconnect
            )
        }

        let trimmedSNI = sni.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedSNI.isEmpty {
            return try dialOnce(
                endpoint: endpoint,
                psk: psk,
                useTLS: true,
                sni: trimmedSNI,
                insecure: insecure,
                pqEnabled: pqEnabled,
                queue: queue,
                makeLink: makeLink,
                onMessages: onMessages,
                onDisconnect: onDisconnect
            )
        }

        do {
            return try dialOnce(
                endpoint: endpoint,
                psk: psk,
                useTLS: true,
                sni: "",
                insecure: true,
                pqEnabled: pqEnabled,
                queue: queue,
                makeLink: makeLink,
                onMessages: onMessages,
                onDisconnect: onDisconnect
            )
        } catch TsubasaEngineError.cancelled {
            throw TsubasaEngineError.cancelled
        } catch TsubasaEngineError.handshakeTimeout {
            throw TsubasaEngineError.handshakeTimeout
        } catch let cryptoErr as TsubasaCryptoError {
            if case .unsupportedVersion = cryptoErr {
                throw cryptoErr
            }
            return try dialOnce(
                endpoint: endpoint,
                psk: psk,
                useTLS: false,
                sni: "",
                insecure: false,
                pqEnabled: pqEnabled,
                queue: queue,
                makeLink: makeLink,
                onMessages: onMessages,
                onDisconnect: onDisconnect
            )
        } catch {
            return try dialOnce(
                endpoint: endpoint,
                psk: psk,
                useTLS: false,
                sni: "",
                insecure: false,
                pqEnabled: pqEnabled,
                queue: queue,
                makeLink: makeLink,
                onMessages: onMessages,
                onDisconnect: onDisconnect
            )
        }
    }

    private static func dialRawNWConnection(
        endpoint: ServerEndpoint,
        useTLS: Bool,
        sni: String,
        insecure: Bool,
        queue: DispatchQueue
    ) throws -> NWConnection {
        let tcpOpts = NWProtocolTCP.Options()
        tcpOpts.noDelay = true
        tcpOpts.enableKeepalive = true
        tcpOpts.keepaliveIdle = 15
        tcpOpts.keepaliveInterval = 5
        tcpOpts.keepaliveCount = 3

        let params: NWParameters
        if useTLS {
            let tlsOpts = NWProtocolTLS.Options()
            let secOpts = tlsOpts.securityProtocolOptions
            sec_protocol_options_set_min_tls_protocol_version(secOpts, .TLSv12)
            if !sni.isEmpty {
                sni.withCString { cStr in
                    sec_protocol_options_set_tls_server_name(secOpts, cStr)
                }
            }
            "http/1.1".withCString { cStr in
                sec_protocol_options_add_tls_application_protocol(secOpts, cStr)
            }
            if insecure || sni.isEmpty {
                sec_protocol_options_set_verify_block(secOpts, { _, _, completion in
                    completion(true)
                }, queue)
            }
            params = NWParameters(tls: tlsOpts, tcp: tcpOpts)
        } else {
            params = NWParameters(tls: nil, tcp: tcpOpts)
        }

        let nwEndpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host(endpoint.host),
            port: NWEndpoint.Port(rawValue: endpoint.port)!
        )
        let conn = NWConnection(to: nwEndpoint, using: params)

        let readySem = DispatchSemaphore(value: 0)
        let readyResult = OSAllocatedUnfairLock<Error?>(initialState: nil)
        let signaled = OSAllocatedUnfairLock<Bool>(initialState: false)

        conn.stateUpdateHandler = { state in
            switch state {
            case .ready:
                let first = signaled.withLock { s -> Bool in
                    if s { return false }
                    s = true
                    return true
                }
                if first { readySem.signal() }
            case .waiting(let err):
                if case .tls = err {
                    let first = signaled.withLock { s -> Bool in
                        if s { return false }
                        s = true
                        return true
                    }
                    if first {
                        readyResult.withLock { $0 = err }
                        readySem.signal()
                    }
                }
            case .failed(let err):
                let first = signaled.withLock { s -> Bool in
                    if s { return false }
                    s = true
                    return true
                }
                if first {
                    readyResult.withLock { $0 = err }
                    readySem.signal()
                }
            case .cancelled:
                let first = signaled.withLock { s -> Bool in
                    if s { return false }
                    s = true
                    return true
                }
                if first {
                    readyResult.withLock { $0 = TsubasaEngineError.cancelled }
                    readySem.signal()
                }
            default:
                break
            }
        }
        conn.start(queue: queue)

        if readySem.wait(timeout: .now() + handshakeTimeoutSeconds) == .timedOut {
            conn.cancel()
            throw TsubasaEngineError.handshakeTimeout
        }
        if let err = readyResult.withLock({ $0 }) {
            conn.cancel()
            if let engineErr = err as? TsubasaEngineError {
                throw engineErr
            }
            throw TsubasaEngineError.handshakeFailed("TCP/TLS connect: \(err.localizedDescription)")
        }
        return conn
    }

    /// Raw TCP Chrome 158 TLS 1.3 mimicry (`-look quic` / `-look tls`).
    private static func dialMimicTLS(
        endpoint: ServerEndpoint,
        psk: Data,
        serverName: String,
        queue: DispatchQueue,
        makeLink: (TsubasaSession, Int) throws -> TsubasaLink,
        onMessages: @escaping @Sendable ([Data]) -> Void,
        onDisconnect: @escaping @Sendable (String) -> Void
    ) throws -> (link: TsubasaLink, stream: TCPTLSStream, rttMs: Int) {
        let conn = try dialRawNWConnection(
            endpoint: endpoint,
            useTLS: false,
            sni: "",
            insecure: false,
            queue: queue
        )
        let hsStart: ContinuousClock.Instant = .now
        let hsResult: MimicTLSClient.HandshakeResult
        do {
            hsResult = try MimicTLSClient.handshake(
                psk: psk,
                serverName: serverName,
                caps: TsubasaCrypto.capPQ | TsubasaCrypto.cap310 | TsubasaCrypto.cap312,
                writeAll: { data in
                    try syncSendRaw(conn: conn, data: data, timeout: handshakeTimeoutSeconds)
                },
                readExact: { count in
                    try syncReadExact(conn: conn, count: count, timeout: handshakeTimeoutSeconds)
                }
            )
        } catch {
            conn.cancel()
            throw error
        }
        let rttMs = max(1, Int((durationSeconds(.now - hsStart) * 1000.0).rounded()))
        let link: TsubasaLink
        do {
            link = try makeLink(hsResult.session, rttMs)
        } catch {
            conn.cancel()
            throw error
        }
        let stream = TCPTLSStream(
            conn: conn,
            queue: queue,
            mimicC2S: hsResult.c2sStream,
            mimicS2C: hsResult.s2cStream,
            onMessages: onMessages,
            onDisconnect: onDisconnect
        )
        return (link, stream, rttMs)
    }

    private static func dialOnce(
        endpoint: ServerEndpoint,
        psk: Data,
        useTLS: Bool,
        sni: String,
        insecure: Bool,
        pqEnabled: Bool,
        queue: DispatchQueue,
        makeLink: (TsubasaSession, Int) throws -> TsubasaLink,
        onMessages: @escaping @Sendable ([Data]) -> Void,
        onDisconnect: @escaping @Sendable (String) -> Void
    ) throws -> (link: TsubasaLink, stream: TCPTLSStream, rttMs: Int) {
        let conn = try dialRawNWConnection(
            endpoint: endpoint,
            useTLS: useTLS,
            sni: sni,
            insecure: insecure,
            queue: queue
        )

        let initiator: TsubasaInitiator
        let hello: Data
        do {
            let streamCaps: UInt64 = (pqEnabled ? TsubasaCrypto.capPQ : 0) | TsubasaCrypto.cap310 | TsubasaCrypto.cap312
            initiator = try TsubasaInitiator(psk: psk, caps: streamCaps)
            hello = try initiator.makeHello()
        } catch {
            conn.cancel()
            throw error
        }
        let hsStart: ContinuousClock.Instant = .now
        try syncSendFramed(conn: conn, msg: hello, timeout: handshakeTimeoutSeconds)

        let resp = try syncReadFramed(conn: conn, timeout: handshakeTimeoutSeconds)
        let rttMs = max(1, Int((durationSeconds(.now - hsStart) * 1000.0).rounded()))
        let session: TsubasaSession
        let link: TsubasaLink
        do {
            session = try initiator.finish(response: resp)
            link = try makeLink(session, rttMs)
            // Lossless two-step CapPQ upgrade over stream (14 key sources -> 13 ct sources -> 1 phase-1 confirm).
            if link.isPQPending {
                try performLosslessPQUpgrade(conn: conn, link: link, timeout: handshakeTimeoutSeconds)
            }
        } catch {
            conn.cancel()
            throw error
        }

        let stream = TCPTLSStream(
            conn: conn,
            queue: queue,
            mimicC2S: nil,
            mimicS2C: nil,
            onMessages: onMessages,
            onDisconnect: onDisconnect
        )
        return (link, stream, rttMs)
    }

    private static func performLosslessPQUpgrade(
        conn: NWConnection,
        link: TsubasaLink,
        timeout: Double
    ) throws {
        let first = try link.pqInitiate()
        guard link.isPQPending else { return }
        let deadline = ContinuousClock.now + .milliseconds(Int(timeout * 1000))
        for w in first {
            let rem = durationSeconds(deadline - .now)
            if rem <= 0 { throw TsubasaEngineError.handshakeTimeout }
            try syncSendFramed(conn: conn, msg: w, timeout: rem)
        }
        while link.isPQPending {
            if let err = link.pqError() {
                throw TsubasaEngineError.handshakeFailed("post-quantum exchange: \(err.localizedDescription)")
            }
            let rem = durationSeconds(deadline - .now)
            if rem <= 0 { throw TsubasaEngineError.handshakeTimeout }
            let msg = try syncReadFramed(conn: conn, timeout: rem)
            if let evs = try? link.decode(msg) {
                for ev in evs {
                    if case .reply(let replies) = ev {
                        for r in replies {
                            let sendRem = durationSeconds(deadline - .now)
                            if sendRem <= 0 { throw TsubasaEngineError.handshakeTimeout }
                            try syncSendFramed(conn: conn, msg: r, timeout: sendRem)
                        }
                    }
                }
            }
        }
    }

    private static func syncSendRaw(conn: NWConnection, data: Data, timeout: Double) throws {
        let sem = DispatchSemaphore(value: 0)
        let sendErr = OSAllocatedUnfairLock<Error?>(initialState: nil)
        conn.send(content: data, completion: .contentProcessed { err in
            if let err { sendErr.withLock { $0 = err } }
            sem.signal()
        })
        if sem.wait(timeout: .now() + timeout) == .timedOut {
            conn.cancel()
            throw TsubasaEngineError.handshakeTimeout
        }
        if let err = sendErr.withLock({ $0 }) {
            conn.cancel()
            throw TsubasaEngineError.handshakeFailed("stream write: \(err.localizedDescription)")
        }
    }

    private static func syncSendFramed(conn: NWConnection, msg: Data, timeout: Double) throws {
        try syncSendRaw(conn: conn, data: frameMessage(msg), timeout: timeout)
    }

    private static func syncReadExact(conn: NWConnection, count: Int, timeout: Double) throws -> Data {
        var acc = Data(capacity: count)
        let deadline = ContinuousClock.now + .milliseconds(Int(timeout * 1000))
        while acc.count < count {
            let rem = durationSeconds(deadline - .now)
            if rem <= 0 {
                conn.cancel()
                throw TsubasaEngineError.handshakeTimeout
            }
            let need = count - acc.count
            let sem = DispatchSemaphore(value: 0)
            let chunkLock = OSAllocatedUnfairLock<(Data?, Error?, Bool)>(initialState: (nil, nil, false))
            conn.receive(minimumIncompleteLength: 1, maximumLength: need) { data, _, isComplete, err in
                chunkLock.withLock { $0 = (data, err, isComplete) }
                sem.signal()
            }
            if sem.wait(timeout: .now() + rem) == .timedOut {
                conn.cancel()
                throw TsubasaEngineError.handshakeTimeout
            }
            let (data, err, isComplete) = chunkLock.withLock { $0 }
            if let data, !data.isEmpty {
                acc.append(data)
            }
            if let err {
                conn.cancel()
                throw TsubasaEngineError.handshakeFailed("stream read: \(err.localizedDescription)")
            }
            if isComplete && acc.count < count {
                conn.cancel()
                throw TsubasaEngineError.handshakeFailed("stream EOF during handshake")
            }
        }
        return acc
    }

    private static func syncReadFramed(conn: NWConnection, timeout: Double) throws -> Data {
        let hdr = try syncReadExact(conn: conn, count: 2, timeout: timeout)
        let msgLen = (Int(hdr[hdr.startIndex]) << 8) | Int(hdr[hdr.startIndex + 1])
        guard msgLen > 0 && msgLen <= 65535 else {
            conn.cancel()
            throw TsubasaEngineError.handshakeFailed("invalid stream message length \(msgLen)")
        }
        return try syncReadExact(conn: conn, count: msgLen, timeout: timeout)
    }

    private static func frameMessage(_ msg: Data) -> Data {
        var out = Data(capacity: 2 + msg.count)
        let n = UInt16(msg.count)
        out.append(UInt8(truncatingIfNeeded: n >> 8))
        out.append(UInt8(truncatingIfNeeded: n))
        out.append(msg)
        return out
    }

    private init(
        conn: NWConnection,
        queue: DispatchQueue,
        mimicC2S: AESCTRStream?,
        mimicS2C: AESCTRStream?,
        onMessages: @escaping @Sendable ([Data]) -> Void,
        onDisconnect: @escaping @Sendable (String) -> Void
    ) {
        self.conn = conn
        self.queue = queue
        self.mimicC2S = mimicC2S
        self.mimicDecoder = mimicS2C.map { MimicTLSClient.RecordDecoder(s2c: $0) }
        self.onMessages = onMessages
        self.onDisconnect = onDisconnect

        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed(let err):
                self?.triggerDisconnect("stream failed: \(err.localizedDescription)")
            case .cancelled:
                self?.triggerDisconnect("stream cancelled")
            default:
                break
            }
        }

        scheduleReceive()
    }

    func startPulse(queue pulseQueue: DispatchQueue, link: TsubasaLink, beatSeconds: Double = streamBeatSeconds) {
        let beat = beatSeconds > 0 ? beatSeconds : Self.streamBeatSeconds
        let firstKeep = Self.jittered(beat)
        let now: ContinuousClock.Instant = .now

        let timer = DispatchSource.makeTimerSource(queue: pulseQueue)
        timer.schedule(deadline: .now() + .milliseconds(Int(Self.pathTickSeconds * 1000)), leeway: .milliseconds(5))
        timer.setEventHandler { [weak self] in
            self?.runPulseStep()
        }

        let ok = stateLock.withLock { st -> Bool in
            guard !st.closed else { return false }
            st.pulseTimer?.cancel()
            st.pulseQueue = pulseQueue
            st.pulseLink = link
            st.pulseTimer = timer
            st.pulseBegan = now
            st.pulseBeatSeconds = beat
            st.pulseKeepSeconds = firstKeep
            st.pulsePending = false
            return true
        }
        if ok {
            timer.resume()
            tell()
        } else {
            timer.cancel()
        }
    }

    func heard(events: [LinkEvent]) {
        var needTell = false
        for ev in events {
            if case .answer = ev {
                needTell = true
                break
            }
        }
        stateLock.withLock { st in
            st.lastRX = .now
        }
        if needTell {
            tell()
        }
    }

    func tell() {
        let q: DispatchQueue? = stateLock.withLock { st in
            guard !st.closed, let pq = st.pulseQueue, !st.pulsePending else { return nil }
            st.pulsePending = true
            return pq
        }
        q?.async { [weak self] in
            self?.runPulseStep()
        }
    }

    private func runPulseStep() {
        let snap: (link: TsubasaLink, began: ContinuousClock.Instant, beat: Double, keep: Double)? = stateLock.withLock { st in
            st.pulsePending = false
            guard !st.closed, let l = st.pulseLink else { return nil }
            return (l, st.pulseBegan, st.pulseBeatSeconds, st.pulseKeepSeconds)
        }
        guard let snap else { return }
        let link = snap.link
        let now: ContinuousClock.Instant = .now
        let sent = link.sentAt() ?? snap.began
        var keep = snap.keep

        var ws = link.tell()
        ws.append(contentsOf: link.pathProbes())
        if !link.isAsking {
            if durationSeconds(now - sent) >= keep {
                keep = Self.jittered(snap.beat)
                let newKeep = keep
                stateLock.withLock { $0.pulseKeepSeconds = newKeep }
                ws.append(contentsOf: link.ask())
            }
        }
        for w in ws {
            send(w, priority: true)
        }
        if link.isSilent {
            let (late, answers) = link.lateness()
            let asked = link.pathsSnapshot().first?.asked ?? 0
            triggerDisconnect("stream silent: \(asked) question(s) unanswered (\(late)/\(answers) late)")
            return
        }

        let nextSec: Double
        if link.isAsking || link.isDue {
            nextSec = Self.pathTickSeconds
        } else {
            let rem = keep - durationSeconds(now - sent)
            nextSec = min(Self.pathAckIntervalSeconds, max(rem, Self.pathTickSeconds))
        }
        let nextMs = max(10, Int((nextSec * 1000.0).rounded()))
        stateLock.withLock { st in
            guard !st.closed else { return }
            st.pulseTimer?.schedule(deadline: .now() + .milliseconds(nextMs), leeway: .milliseconds(5))
        }
    }

    private static func jittered(_ base: Double) -> Double {
        let factor = Double.random(in: (1.0 - streamJitterSpread)...(1.0 + streamJitterSpread))
        return max(0.5, base * factor)
    }

    private func sendEncodedBytes(_ plainFramed: Data, priority: Bool) {
        let allowed = stateLock.withLock { st -> Bool in
            guard !st.closed else { return false }
            if !priority && st.inFlightBytes >= Self.maxInFlightBytes {
                return false
            }
            st.inFlightBytes += plainFramed.count
            return true
        }
        guard allowed else { return }
        let trackLen = plainFramed.count

        if let c2s = mimicC2S {
            // Serialize AES-256-CTR encryption and NWConnection enqueue strictly together!
            mimicWriteLock.withLock { _ in
                let records = MimicTLSClient.wrapRecords(plainFramed, c2s: c2s)
                conn.send(content: records, completion: .contentProcessed { [weak self] err in
                    guard let self else { return }
                    self.stateLock.withLock { st in
                        st.inFlightBytes = max(0, st.inFlightBytes - trackLen)
                    }
                    if let err {
                        self.triggerDisconnect("stream write: \(err.localizedDescription)")
                    }
                })
            }
        } else {
            conn.send(content: plainFramed, completion: .contentProcessed { [weak self] err in
                guard let self else { return }
                self.stateLock.withLock { st in
                    st.inFlightBytes = max(0, st.inFlightBytes - trackLen)
                }
                if let err {
                    self.triggerDisconnect("stream write: \(err.localizedDescription)")
                }
            })
        }
    }

    func send(_ msg: Data, priority: Bool = false) {
        guard !msg.isEmpty, msg.count <= 0xFFFF else { return }
        sendEncodedBytes(Self.frameMessage(msg), priority: priority)
    }

    func sendBatch(_ msgs: [Data]) {
        guard !msgs.isEmpty else { return }
        if msgs.count == 1 {
            send(msgs[0], priority: false)
            return
        }
        var chunks: [Data] = []
        var cur = Data()
        cur.reserveCapacity(min(Self.sendBatchChunkLimit, msgs.count * 1400))
        for m in msgs {
            guard !m.isEmpty, m.count <= 0xFFFF else { continue }
            let need = 2 + m.count
            if !cur.isEmpty && cur.count + need > Self.sendBatchChunkLimit {
                chunks.append(cur)
                cur = Data()
                cur.reserveCapacity(Self.sendBatchChunkLimit)
            }
            let n = UInt16(m.count)
            cur.append(UInt8(truncatingIfNeeded: n >> 8))
            cur.append(UInt8(truncatingIfNeeded: n))
            cur.append(m)
        }
        if !cur.isEmpty {
            chunks.append(cur)
        }
        for chunk in chunks {
            sendEncodedBytes(chunk, priority: false)
        }
    }

    func close() {
        let timer = stateLock.withLock { st -> DispatchSourceTimer? in
            if st.closed { return nil }
            st.closed = true
            st.recvBuf = []
            st.recvOffset = 0
            st.pulseLink = nil
            st.pulseQueue = nil
            st.pulsePending = false
            let t = st.pulseTimer
            st.pulseTimer = nil
            return t
        }
        timer?.cancel()
        conn.stateUpdateHandler = nil
        conn.cancel()
    }

    private func scheduleReceive() {
        conn.receive(minimumIncompleteLength: 1, maximumLength: Self.recvMaxChunkBytes) { [weak self] data, _, isComplete, err in
            guard let self else { return }
            let closed = self.stateLock.withLock { $0.closed }
            if closed { return }

            if let data, !data.isEmpty {
                do {
                    let plainChunk: Data
                    if let dec = self.mimicDecoder {
                        plainChunk = try dec.feed(data)
                    } else {
                        plainChunk = data
                    }
                    if !plainChunk.isEmpty {
                        let messages = self.extractFrames(appending: plainChunk)
                        if !messages.isEmpty {
                            self.onMessages(messages)
                        }
                    }
                } catch {
                    self.triggerDisconnect("mimic TLS decode: \(error.localizedDescription)")
                    return
                }
            }
            if let err {
                self.triggerDisconnect("stream read: \(err.localizedDescription)")
                return
            }
            if isComplete {
                self.triggerDisconnect("stream closed by peer")
                return
            }
            self.scheduleReceive()
        }
    }

    private func extractFrames(appending chunk: Data) -> [Data] {
        stateLock.withLock { st in
            Self.extractFrames(from: &st.recvBuf, offset: &st.recvOffset, appending: chunk)
        }
    }

    static func extractFrames(from buf: inout [UInt8], offset: inout Int, appending chunk: Data) -> [Data] {
        chunk.withUnsafeBytes { raw in
            if let ptr = raw.bindMemory(to: UInt8.self).baseAddress, raw.count > 0 {
                buf.append(contentsOf: UnsafeBufferPointer(start: ptr, count: raw.count))
            }
        }
        var out: [Data] = []
        let total = buf.count
        while total - offset >= 2 {
            let msgLen = (Int(buf[offset]) << 8) | Int(buf[offset + 1])
            if msgLen == 0 {
                offset += 2
                continue
            }
            if total - offset < 2 + msgLen {
                break
            }
            let start = offset + 2
            let end = start + msgLen
            out.append(Data(buf[start..<end]))
            offset = end
        }
        if offset == buf.count {
            offset = 0
            if buf.capacity > recvMaxRetainedCapacity {
                buf = []
            } else {
                buf.removeAll(keepingCapacity: true)
            }
        } else if offset >= recvCompactThreshold {
            buf = Array(buf[offset...])
            offset = 0
        }
        return out
    }

    private func triggerDisconnect(_ reason: String) {
        let shouldFire = stateLock.withLock { st -> Bool in
            if st.closed { return false }
            st.closed = true
            st.recvBuf = []
            st.recvOffset = 0
            st.pulseLink = nil
            st.pulseQueue = nil
            st.pulsePending = false
            st.pulseTimer?.cancel()
            st.pulseTimer = nil
            return true
        }
        if shouldFire {
            conn.stateUpdateHandler = nil
            conn.cancel()
            onDisconnect(reason)
        }
    }
}
