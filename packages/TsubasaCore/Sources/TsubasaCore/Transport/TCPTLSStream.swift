// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import Network
import os

/// Length-delimited TCP / TLS stream transport matching `tsubasa/streamconn` and
/// `tsubasa/relay/stream.go` (`StreamClient`).
///
/// Wire format: repeated `[uint16_be len][message bytes]`.
/// FEC, obfuscation, and drop-window padding are OFF on stream transport.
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
    /// Bound queued outbound bytes under iOS's 50 MiB NEPacketTunnelProvider Jetsam limit
    /// and prevent 20s+ bufferbloat from starving `streamPulse` keepalives on 5G uploads.
    private static let maxInFlightBytes = 1 * 1024 * 1024
    #else
    private static let maxInFlightBytes = 4 * 1024 * 1024
    #endif

    let connectedAt: ContinuousClock.Instant = .now

    private let conn: NWConnection
    private let queue: DispatchQueue
    private let onMessages: @Sendable ([Data]) -> Void
    private let onDisconnect: @Sendable (String) -> Void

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

    /// Connects TCP (wrapped in TLS by default, with strict CA verification when SNI is configured,
    /// or certificate-agnostic TLS when SNI is empty — inner tsubasa X25519+PSK already authenticates
    /// the peer; falls back to plaintext TCP only if TLS itself fails when no SNI is set),
    /// completes the 1-RTT tsubasa handshake, and returns `(session, stream, rttMs)`.
    static func dialAndHandshake(
        endpoint: ServerEndpoint,
        psk: Data,
        sni: String,
        insecure: Bool,
        queue: DispatchQueue,
        onMessages: @escaping @Sendable ([Data]) -> Void,
        onDisconnect: @escaping @Sendable (String) -> Void
    ) throws -> (session: TsubasaSession, stream: TCPTLSStream, rttMs: Int) {
        let trimmedSNI = sni.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedSNI.isEmpty {
            return try dialOnce(
                endpoint: endpoint,
                psk: psk,
                useTLS: true,
                sni: trimmedSNI,
                insecure: insecure,
                queue: queue,
                onMessages: onMessages,
                onDisconnect: onDisconnect
            )
        }

        // Empty SNI: try TLS first (handles all dual-stack tsubasa-tun TLS listeners, both CA-signed
        // and self-signed, while inner X25519+PSK enforces cryptographic peer authentication);
        // fall back to plaintext TCP only if the server has no TLS listener.
        do {
            return try dialOnce(
                endpoint: endpoint,
                psk: psk,
                useTLS: true,
                sni: "",
                insecure: true,
                queue: queue,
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
                queue: queue,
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
                queue: queue,
                onMessages: onMessages,
                onDisconnect: onDisconnect
            )
        }
    }

    private static func dialOnce(
        endpoint: ServerEndpoint,
        psk: Data,
        useTLS: Bool,
        sni: String,
        insecure: Bool,
        queue: DispatchQueue,
        onMessages: @escaping @Sendable ([Data]) -> Void,
        onDisconnect: @escaping @Sendable (String) -> Void
    ) throws -> (session: TsubasaSession, stream: TCPTLSStream, rttMs: Int) {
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

        // Wait synchronously for TCP + TLS ready (bounded by handshakeTimeoutSeconds).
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
                // TLS protocol/trust errors will not recover by waiting; fail fast instead of stalling 10s.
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

        // Send [uint16_be len][Handshake-Init]
        let initiator: TsubasaInitiator
        let hello: Data
        do {
            initiator = try TsubasaInitiator(psk: psk, caps: 0)
            hello = try initiator.makeHello()
        } catch {
            conn.cancel()
            throw error
        }
        let hsStart: ContinuousClock.Instant = .now
        try syncSendFramed(conn: conn, msg: hello, timeout: handshakeTimeoutSeconds)

        // Read [uint16_be len][Handshake-Resp]
        let resp = try syncReadFramed(conn: conn, timeout: handshakeTimeoutSeconds)
        let rttMs = max(1, Int((durationSeconds(.now - hsStart) * 1000.0).rounded()))
        let session: TsubasaSession
        do {
            session = try initiator.finish(response: resp)
        } catch {
            conn.cancel()
            throw error
        }

        let stream = TCPTLSStream(
            conn: conn,
            queue: queue,
            onMessages: onMessages,
            onDisconnect: onDisconnect
        )
        return (session, stream, rttMs)
    }

    private static func syncSendFramed(conn: NWConnection, msg: Data, timeout: Double) throws {
        let framed = frameMessage(msg)
        let sem = DispatchSemaphore(value: 0)
        let sendErr = OSAllocatedUnfairLock<Error?>(initialState: nil)
        conn.send(content: framed, completion: .contentProcessed { err in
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
        onMessages: @escaping @Sendable ([Data]) -> Void,
        onDisconnect: @escaping @Sendable (String) -> Void
    ) {
        self.conn = conn
        self.queue = queue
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

    /// Runs Wire v2 `streamPulse` on `pulseQueue` (matching `third_party/tsubasa/relay/stream.go:93`):
    /// - Drains `link.tell()` and `link.pathProbes()`
    /// - Sends jittered `5s ± 30%` `link.ask()` keepalive questions when `!link.isAsking`
    /// - Checks `link.isSilent` to tear down truly dead streams without blocking `ioQueue`
    /// - Responds asynchronously to `.answer` events via `tell()` (NEVER writes inside `readLoop`!).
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
            // Flush initial declarations (e.g. FieldEvery) immediately without waiting for first tick.
            tell()
        } else {
            timer.cancel()
        }
    }

    /// Notes an authenticated inbound datagram and asynchronously wakes `streamPulse`
    /// whenever the peer asked for an answer (`.answer`). NEVER writes synchronously on `ioQueue`!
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

    /// Asynchronously wakes `streamPulse` on `pulseQueue` to drain pending `FieldReport`/`FieldSeen`/declarations.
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

    func send(_ msg: Data, priority: Bool = false) {
        guard !msg.isEmpty, msg.count <= 0xFFFF else { return }
        let frameLen = 2 + msg.count
        let allowed = stateLock.withLock { st -> Bool in
            guard !st.closed else { return false }
            if !priority && st.inFlightBytes >= Self.maxInFlightBytes {
                return false
            }
            st.inFlightBytes += frameLen
            return true
        }
        guard allowed else { return }
        let framed = Self.frameMessage(msg)
        conn.send(content: framed, completion: .contentProcessed { [weak self] err in
            guard let self else { return }
            self.stateLock.withLock { st in
                st.inFlightBytes = max(0, st.inFlightBytes - frameLen)
            }
            if let err {
                self.triggerDisconnect("stream write: \(err.localizedDescription)")
            }
        })
    }

    /// Coalesces a burst of outbound wire messages into contiguous framed sends (<= 64 KiB each),
    /// respecting the bounded `maxInFlightBytes` cap so fast TUN bursts shed cleanly instead of
    /// overflowing iOS's 50 MiB Jetsam ceiling or starving keepalives.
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
            let chunkLen = chunk.count
            let allowed = stateLock.withLock { st -> Bool in
                guard !st.closed else { return false }
                if st.inFlightBytes >= Self.maxInFlightBytes {
                    return false
                }
                st.inFlightBytes += chunkLen
                return true
            }
            guard allowed else { break }
            conn.send(content: chunk, completion: .contentProcessed { [weak self] err in
                guard let self else { return }
                self.stateLock.withLock { st in
                    st.inFlightBytes = max(0, st.inFlightBytes - chunkLen)
                }
                if let err {
                    self.triggerDisconnect("stream write: \(err.localizedDescription)")
                }
            })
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
                let messages = self.extractFrames(appending: data)
                if !messages.isEmpty {
                    self.onMessages(messages)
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

    /// Compacting `[uint16_be len][msg]` frame extractor backed by `[UInt8] + offset`.
    /// Unlike `Foundation.Data.removeFirst(_:)` (whose `startIndex` advances monotonically
    /// without freeing backing memory when the buffer stays non-empty mid-stream), this
    /// compacts at 64 KiB intervals so steady-state memory stays <= 256 KiB even after 100 GB.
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
