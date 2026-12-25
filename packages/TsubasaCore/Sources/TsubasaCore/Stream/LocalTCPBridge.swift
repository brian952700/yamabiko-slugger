// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os

/// Event-driven, zero-thread-per-connection local-TUN IPv4 TCP terminator that bridges
/// OS TCP sockets directly into `TsubasaStream` (BBR + Tail-FEC) over UDP `CapStream`.
///
/// Design properties:
/// - **Zero threads per TCP flow**: all state transitions run on one serial GCD queue (`bridgeQueue`).
/// - **Zero-Hz idle timer**: timer parks at `.distantFuture` when no connections exist, and relaxes
///   to 30s idle sweep when all active TCP flows have 0 unacked local segments.
/// - **Darwin utun-safe batching**: hard-caps every `deliverToTUN` burst to `<= 32` packets
///   (well below Darwin `net.utun.ring_size=64` / `rx_fsw_ring_size=128`), with fair per-flow pacing.
/// - **Full modern TCP options**: negotiates MSS, WScale(7), RFC 7323 Timestamps (unlocking Apple
///   XNU `tcp_do_autorcvbuf` up to 4 MiB), and RFC 2018 SACK + RFC 6582 NewReno continuous recovery.
/// - **Jetsam-safe memory bounds**: capped per-connection unacked & out-of-order buffers suitable
///   for iOS's 50 MiB `NEPacketTunnelProvider` ceiling.
public final class LocalTCPBridge: @unchecked Sendable {
    private static let flagFIN: UInt8 = 0x01
    private static let flagSYN: UInt8 = 0x02
    private static let flagRST: UInt8 = 0x04
    private static let flagPSH: UInt8 = 0x08
    private static let flagACK: UInt8 = 0x10

    private static let ourWScale: UInt8 = 7 // 128x scale -> up to ~8 MiB window in 16-bit field
    #if os(iOS)
    private static let maxConnections = 512
    private static let localRecvWindow = 512 * 1024
    private static let maxLocalInFlight = 512 * 1024
    #else
    private static let maxConnections = 1024
    private static let localRecvWindow = 1024 * 1024
    private static let maxLocalInFlight = 1024 * 1024
    #endif
    private static let maxDeliverBatch = 32
    private static let maxSegsPerFlowPerTurn = 16
    private static let maxSegsPerBridgeTurn = 32
    private static let maxRetxPerBurst = 8
    private static let minSegRetxGapSec: Double = 0.004
    private static let maxOutOfOrderSegs = 32
    private static let retxIntervalSec: Double = 0.080
    private static let maxRetxAttempts = 12
    private static let timeWaitSec: Double = 2.0
    private static let pendingResetGraceSec: Double = 0.250
    private static let idleConnSec: Double = 300.0

    private struct FlowKey: Hashable, Sendable {
        let srcIP: UInt32
        let srcPort: UInt16
        let dstIP: UInt32
        let dstPort: UInt16
    }

    private enum TCPState {
        case synReceived
        case established
        case closeWait
        case finWait1
        case closing
        case lastAck
        case timeWait
    }

    private struct TxSegment {
        let seq: UInt32
        let flags: UInt8
        let payload: Data
        let options: [UInt8]
        var sentAt: ContinuousClock.Instant
        var retries: Int
        var sacked: Bool = false

        var seqLen: UInt32 {
            var n = UInt32(payload.count)
            if (flags & LocalTCPBridge.flagSYN) != 0 { n &+= 1 }
            if (flags & LocalTCPBridge.flagFIN) != 0 { n &+= 1 }
            return n
        }
    }

    private final class TCPConn {
        let key: FlowKey
        let stream: TsubasaStream
        var state: TCPState = .synReceived
        var peerMSS: Int
        var effectiveMSS: Int
        var peerWScale: UInt8
        var wscaleNegotiated: Bool
        var sackNegotiated: Bool
        var timestampsNegotiated: Bool
        var tsRecent: UInt32

        // Local -> OS (sending downstream bytes from TsubasaStream into local OS TCP stack)
        var sndUna: UInt32
        var sndNxt: UInt32
        var sndWnd: UInt32
        var txQueue: [TxSegment] = []
        var txHead: Int = 0
        var txBytes: Int = 0
        var dupAckCount: Int = 0
        var inRecovery: Bool = false
        var recoverSeq: UInt32 = 0
        var hasSackInfo: Bool = false
        var highestSackedSeq: UInt32 = 0
        var finQueuedToOS: Bool = false
        var pendingResetToOS: Bool = false
        var pendingResetAt: ContinuousClock.Instant? = nil

        var hasTxPending: Bool { txHead < txQueue.count }

        func compactTxIfNeeded() {
            if txHead >= txQueue.count {
                txQueue.removeAll(keepingCapacity: true)
                txHead = 0
            } else if txHead >= 64 && txHead * 2 >= txQueue.count {
                txQueue.removeFirst(txHead)
                txHead = 0
            }
        }

        // OS -> Local (receiving upstream bytes from local OS TCP stack into TsubasaStream)
        var rcvNxt: UInt32
        var rcvFinSeen: Bool = false
        var ooo: [(seq: UInt32, data: Data, fin: Bool)] = []
        var pendingToStream = StreamByteQueue()
        var pendingFinToStream: Bool = false
        var lastAdvertisedWnd: Int = 0

        var lastActivity: ContinuousClock.Instant = .now
        var closedAt: ContinuousClock.Instant?

        init(
            key: FlowKey,
            stream: TsubasaStream,
            iss: UInt32,
            clientISN: UInt32,
            peerMSS: Int,
            effectiveMSS: Int,
            peerWScale: UInt8,
            wscaleNegotiated: Bool,
            sackNegotiated: Bool,
            timestampsNegotiated: Bool,
            tsRecent: UInt32,
            initialPeerWnd: UInt32
        ) {
            self.key = key
            self.stream = stream
            self.peerMSS = peerMSS
            self.effectiveMSS = effectiveMSS
            self.peerWScale = peerWScale
            self.wscaleNegotiated = wscaleNegotiated
            self.sackNegotiated = sackNegotiated
            self.timestampsNegotiated = timestampsNegotiated
            self.tsRecent = tsRecent
            self.sndUna = iss
            self.sndNxt = iss &+ 1
            self.sndWnd = initialPeerWnd
            self.rcvNxt = clientISN &+ 1
        }
    }

    private let tunMTU: Int
    private let ourMSS: Int
    private let virtualDNSIPLock: OSAllocatedUnfairLock<UInt32>
    private let remoteDNSIP: UInt32
    private let openStream: @Sendable (String) throws -> TsubasaStream
    private let deliverToTUN: @Sendable ([Data]) -> Void
    private let onByteCount: (@Sendable (UInt64, UInt64) -> Void)?
    private let tsEpoch: ContinuousClock.Instant = .now

    private enum TimerMode {
        case off
        case fast
        case idle
    }

    private struct PendingStreamEvents {
        var keys: Set<FlowKey> = []
        var scheduled: Bool = false
    }

    private let bridgeQueue = DispatchQueue(label: "com.yamabiko.tcpbridge", qos: .userInitiated)
    private let activeKeysLock = OSAllocatedUnfairLock(initialState: Set<FlowKey>())
    private let pendingEventsLock = OSAllocatedUnfairLock(initialState: PendingStreamEvents())
    private var conns: [FlowKey: TCPConn] = [:]
    private var timer: DispatchSourceTimer?
    private var timerMode: TimerMode = .off
    private var stopped: Bool = false
    private var ipIDCounter: UInt16 = UInt16.random(in: 1...UInt16.max)
    private var drainCursor: Int = 0

    public init(
        tunMTU: Int,
        virtualDNSIP: UInt32 = 0,
        remoteDNSIP: UInt32 = 0x0101_0101,
        openStream: @escaping @Sendable (String) throws -> TsubasaStream,
        deliverToTUN: @escaping @Sendable ([Data]) -> Void,
        onByteCount: (@Sendable (UInt64, UInt64) -> Void)? = nil
    ) {
        self.tunMTU = max(576, min(tunMTU, 1500))
        self.ourMSS = max(536, self.tunMTU - 40)
        self.virtualDNSIPLock = OSAllocatedUnfairLock(initialState: virtualDNSIP)
        self.remoteDNSIP = remoteDNSIP
        self.openStream = openStream
        self.deliverToTUN = deliverToTUN
        self.onByteCount = onByteCount

        let t = DispatchSource.makeTimerSource(queue: bridgeQueue)
        t.schedule(deadline: .distantFuture)
        t.setEventHandler { [weak self] in
            self?.onMaintenanceTick()
        }
        self.timer = t
        t.resume()
    }

    public func setVirtualDNSIP(_ ip: UInt32) {
        virtualDNSIPLock.withLock { $0 = ip }
    }

    public var currentVirtualDNSIP: UInt32 {
        virtualDNSIPLock.withLock { $0 }
    }

    public func stop() {
        activeKeysLock.withLock { $0.removeAll() }
        pendingEventsLock.withLock {
            $0.keys.removeAll()
            $0.scheduled = false
        }
        bridgeQueue.sync {
            stopped = true
            timer?.cancel()
            timer = nil
            timerMode = .off
            for (_, c) in conns {
                c.stream.setEventObserver(nil)
                c.stream.close()
            }
            conns.removeAll()
        }
    }

    /// Synchronously filters a burst of outbound IPv4 packets from TUN.
    /// Returns packets that should continue through the classic FEC datagram tunnel
    /// (UDP/ICMP/non-intercepted TCP). Intercepted TCP packets are dispatched asynchronously
    /// to `bridgeQueue` without blocking the TUN read loop.
    public func interceptOutbound(_ packets: [Data], allowNewStreams: Bool) -> [Data] {
        var passthrough: [Data] = []
        passthrough.reserveCapacity(packets.count)
        var captured: [Data] = []

        for pkt in packets {
            guard let hdr = Self.quickParseIPv4TCPHeader(pkt) else {
                passthrough.append(pkt)
                continue
            }
            let key = FlowKey(srcIP: hdr.srcIP, srcPort: hdr.srcPort, dstIP: hdr.dstIP, dstPort: hdr.dstPort)
            let isSynOnly = (hdr.flags & (Self.flagSYN | Self.flagACK | Self.flagRST)) == Self.flagSYN
            let known = activeKeysLock.withLock { $0.contains(key) }

            if known {
                captured.append(pkt)
            } else if isSynOnly && allowNewStreams {
                let underCap = activeKeysLock.withLock { keys -> Bool in
                    guard keys.count < Self.maxConnections else { return false }
                    keys.insert(key)
                    return true
                }
                if underCap {
                    captured.append(pkt)
                } else {
                    passthrough.append(pkt)
                }
            } else {
                passthrough.append(pkt)
            }
        }

        if !captured.isEmpty {
            let batch = captured
            bridgeQueue.async { [weak self] in
                self?.processInboundFromOS(batch)
            }
        }
        return passthrough
    }

    // MARK: - Event Loop (Runs strictly on `bridgeQueue`)

    private func deliverBatched(_ packets: [Data]) {
        let count = packets.count
        guard count > 0 else { return }
        if count <= Self.maxDeliverBatch {
            deliverToTUN(packets)
            return
        }
        var off = 0
        while off < count {
            let end = min(off + Self.maxDeliverBatch, count)
            deliverToTUN(Array(packets[off..<end]))
            off = end
        }
    }

    @inline(__always)
    private func currentTSVal(now: ContinuousClock.Instant) -> UInt32 {
        let ms = Int64(durationSeconds(now - tsEpoch) * 1000.0)
        return UInt32(truncatingIfNeeded: max(1, ms &+ 1))
    }

    private func processInboundFromOS(_ packets: [Data]) {
        guard !stopped else { return }
        let now: ContinuousClock.Instant = .now
        var toDeliver: [Data] = []
        toDeliver.reserveCapacity(Self.maxDeliverBatch)
        var turnBudget = Self.maxSegsPerBridgeTurn

        for pkt in packets {
            guard let seg = Self.parseIPv4TCP(pkt) else { continue }
            let key = FlowKey(srcIP: seg.srcIP, srcPort: seg.srcPort, dstIP: seg.dstIP, dstPort: seg.dstPort)
            let isSynOnly = (seg.flags & (Self.flagSYN | Self.flagACK | Self.flagRST)) == Self.flagSYN

            if isSynOnly {
                handleSYN(key: key, seg: seg, now: now, out: &toDeliver)
                continue
            }
            guard let conn = conns[key] else {
                activeKeysLock.withLock { _ = $0.remove(key) }
                continue
            }
            handleSegment(conn: conn, seg: seg, now: now, turnBudget: &turnBudget, out: &toDeliver)
        }

        if !toDeliver.isEmpty {
            deliverBatched(toDeliver)
        }
        rescheduleTimer()
    }

    private func handleSYN(key: FlowKey, seg: ParsedTCP, now: ContinuousClock.Instant, out: inout [Data]) {
        if let existing = conns[key] {
            if existing.state == .synReceived && existing.rcvNxt == seg.seq &+ 1 {
                // Duplicate SYN: resend SYN-ACK
                if existing.hasTxPending {
                    let synAck = existing.txQueue[existing.txHead]
                    out.append(buildSegment(conn: existing, seq: synAck.seq, flags: synAck.flags, options: synAck.options, payload: Data(), now: now))
                }
                return
            }
            // Stale flow on reused ephemeral port -> tear down and open fresh
            tearDown(conn: existing, resetStream: true)
        }

        let vdns = virtualDNSIPLock.withLock { $0 }
        let targetIP = (vdns != 0 && key.dstIP == vdns && key.dstPort == 53)
            ? remoteDNSIP
            : key.dstIP
        let targetAddr = "\(Self.ipv4String(targetIP)):\(key.dstPort)"
        let stream: TsubasaStream
        do {
            stream = try openStream(targetAddr)
        } catch {
            activeKeysLock.withLock { _ = $0.remove(key) }
            out.append(buildRawRST(
                srcIP: key.dstIP, srcPort: key.dstPort,
                dstIP: key.srcIP, dstPort: key.srcPort,
                seq: 0, ack: seg.seq &+ 1, ackFlag: true
            ))
            return
        }

        let peerMSS = min(max(seg.mss ?? ourMSS, 536), ourMSS)
        let wscaleNeg = seg.wscale != nil
        let peerWS = min(seg.wscale ?? 0, 14)
        let sackNeg = seg.sackPermitted
        let tsNeg = seg.tsVal != nil
        let tsRecent = seg.tsVal ?? 0
        // Account for 12-byte RFC 7323 Timestamps header option on post-SYN segments so wire length <= tunMTU.
        let effectiveMSS = tsNeg ? max(536, min(peerMSS, tunMTU - 52)) : peerMSS
        let iss = UInt32.random(in: 1...0x7FFF_FFFF)

        let conn = TCPConn(
            key: key,
            stream: stream,
            iss: iss,
            clientISN: seg.seq,
            peerMSS: peerMSS,
            effectiveMSS: effectiveMSS,
            peerWScale: peerWS,
            wscaleNegotiated: wscaleNeg,
            sackNegotiated: sackNeg,
            timestampsNegotiated: tsNeg,
            tsRecent: tsRecent,
            initialPeerWnd: UInt32(seg.window)
        )
        conns[key] = conn

        var synOpts: [UInt8] = [
            2, 4, UInt8((ourMSS >> 8) & 0xFF), UInt8(ourMSS & 0xFF), // MSS
        ]
        if sackNeg {
            synOpts.append(contentsOf: [4, 2]) // SACK Permitted (RFC 2018)
        }
        if tsNeg {
            let tsVal = currentTSVal(now: now)
            synOpts.append(contentsOf: [
                8, 10,
                UInt8((tsVal >> 24) & 0xFF), UInt8((tsVal >> 16) & 0xFF),
                UInt8((tsVal >> 8) & 0xFF), UInt8(tsVal & 0xFF),
                UInt8((tsRecent >> 24) & 0xFF), UInt8((tsRecent >> 16) & 0xFF),
                UInt8((tsRecent >> 8) & 0xFF), UInt8(tsRecent & 0xFF),
            ])
        }
        if wscaleNeg {
            synOpts.append(contentsOf: [1, 3, 3, Self.ourWScale]) // NOP + WScale(7)
        }
        while (synOpts.count & 3) != 0 {
            synOpts.append(1) // NOP pad to 4-byte boundary
        }
        let tx = TxSegment(seq: iss, flags: Self.flagSYN | Self.flagACK, payload: Data(), options: synOpts, sentAt: now, retries: 0)
        conn.txQueue.append(tx)
        out.append(buildSegment(conn: conn, seq: tx.seq, flags: tx.flags, options: tx.options, payload: Data(), now: now))

        stream.setEventObserver { [weak self] in
            self?.enqueueStreamEvent(key: key)
        }
    }

    /// Coalesces rapid stream notifications (across one or many active flows) into a single
    /// `bridgeQueue.async` turn and a utun-safe (`<= 32` pkt) `deliverToTUN` write.
    private func enqueueStreamEvent(key: FlowKey) {
        let shouldDispatch = pendingEventsLock.withLock { st -> Bool in
            st.keys.insert(key)
            if st.scheduled { return false }
            st.scheduled = true
            return true
        }
        if shouldDispatch {
            bridgeQueue.async { [weak self] in
                self?.drainStreamEvents()
            }
        }
    }

    private func drainStreamEvents() {
        let keys: [FlowKey] = pendingEventsLock.withLock { st in
            let list = Array(st.keys)
            st.keys.removeAll(keepingCapacity: true)
            st.scheduled = false
            return list
        }
        guard !stopped, !keys.isEmpty else { return }
        let now: ContinuousClock.Instant = .now
        var out: [Data] = []
        out.reserveCapacity(Self.maxDeliverBatch)

        let nKeys = keys.count
        let start = drainCursor % nKeys
        drainCursor &+= 1
        var turnBudget = Self.maxSegsPerBridgeTurn
        let fairCap = max(4, min(Self.maxSegsPerFlowPerTurn, Self.maxSegsPerBridgeTurn / nKeys))

        for offset in 0..<nKeys {
            let key = keys[(start + offset) % nKeys]
            guard let conn = conns[key] else { continue }
            // 1. Flush any backpressured upstream bytes into TsubasaStream
            let prevWnd = conn.lastAdvertisedWnd
            flushPendingToStream(conn: conn)
            let curWnd = advertisedRecvWindow(conn)
            if prevWnd < ourMSS && curWnd >= Self.localRecvWindow / 2 {
                out.append(buildSegment(conn: conn, seq: conn.sndNxt, flags: Self.flagACK, options: [], payload: Data(), now: now, cachedStreamWriteCap: nil))
            }
            // 2. Pump new downstream bytes / EOF / reset from TsubasaStream -> local OS within utun-safe budget
            if turnBudget > 0 {
                let flowBudget = min(fairCap, turnBudget)
                let emitted = pumpStreamToOS(conn: conn, now: now, maxSegs: flowBudget, out: &out)
                turnBudget = max(0, turnBudget - emitted)
            } else {
                // Re-enqueue deferred flows immediately for the next bridgeQueue turn
                enqueueStreamEvent(key: key)
            }
        }
        if !out.isEmpty {
            deliverBatched(out)
        }
        rescheduleTimer()
    }

    private func applySackBlocks(conn: TCPConn, blocks: [(UInt32, UInt32)]) {
        guard !blocks.isEmpty, conn.hasTxPending else { return }
        var highest = conn.hasSackInfo ? conn.highestSackedSeq : conn.sndUna
        var updatedHighest = conn.hasSackInfo
        for (left, right) in blocks {
            guard Self.seqGT(right, left) else { continue }
            if !updatedHighest || Self.seqGT(right, highest) {
                highest = right
                updatedHighest = true
            }
            var i = conn.txHead
            while i < conn.txQueue.count {
                let tx = conn.txQueue[i]
                let txEnd = tx.seq &+ tx.seqLen
                if Self.seqGE(tx.seq, right) { break }
                if Self.seqGE(tx.seq, left) && Self.seqLE(txEnd, right) {
                    conn.txQueue[i].sacked = true
                }
                i += 1
            }
        }
        if updatedHighest {
            conn.hasSackInfo = true
            conn.highestSackedSeq = highest
        }
    }

    /// Retransmits unsacked lost segments using SACK hole info + NewReno recovery without
    /// the old 40ms single-packet cooldown stall, bounded by `maxRetxPerBurst` and `turnBudget`.
    private func retransmitLostSegments(
        conn: TCPConn,
        now: ContinuousClock.Instant,
        turnBudget: inout Int,
        forceHead: Bool,
        out: inout [Data]
    ) {
        guard conn.hasTxPending else { return }
        let cap = min(Self.maxRetxPerBurst, max(1, turnBudget))
        var sent = 0
        var i = conn.txHead
        while i < conn.txQueue.count && sent < cap {
            var tx = conn.txQueue[i]
            let isHead = (i == conn.txHead)
            if tx.sacked {
                i += 1
                continue
            }
            let txEnd = tx.seq &+ tx.seqLen
            if !isHead {
                // Only retransmit non-head segments when SACK proves later segments arrived past them.
                guard conn.hasSackInfo && Self.seqLE(txEnd, conn.highestSackedSeq) else {
                    break
                }
            }
            let age = durationSeconds(now - tx.sentAt)
            if (isHead && forceHead) || age >= Self.minSegRetxGapSec {
                tx.sentAt = now
                conn.txQueue[i] = tx
                out.append(buildSegment(conn: conn, seq: tx.seq, flags: tx.flags, options: tx.options, payload: tx.payload, now: now))
                sent += 1
                if turnBudget > 0 {
                    turnBudget -= 1
                }
            }
            if !conn.hasSackInfo {
                break // Without SACK blocks, only retransmit the left edge (NewReno)
            }
            i += 1
        }
    }

    private func handleSegment(conn: TCPConn, seg: ParsedTCP, now: ContinuousClock.Instant, turnBudget: inout Int, out: inout [Data]) {
        conn.lastActivity = now

        if (seg.flags & Self.flagRST) != 0 {
            tearDown(conn: conn, resetStream: true)
            return
        }

        if conn.timestampsNegotiated, let tv = seg.tsVal, Self.seqLE(seg.seq, conn.rcvNxt) {
            conn.tsRecent = tv
        }

        if (seg.flags & Self.flagACK) != 0 {
            let scaledWnd: UInt32 = conn.wscaleNegotiated
                ? (UInt32(seg.window) << UInt32(conn.peerWScale))
                : UInt32(seg.window)
            conn.sndWnd = scaledWnd

            if Self.seqGT(seg.ack, conn.sndUna) && Self.seqLE(seg.ack, conn.sndNxt) {
                conn.sndUna = seg.ack
                conn.dupAckCount = 0
                while conn.hasTxPending {
                    let first = conn.txQueue[conn.txHead]
                    let end = first.seq &+ first.seqLen
                    if Self.seqLE(end, conn.sndUna) {
                        conn.txBytes -= first.payload.count
                        conn.txHead += 1
                    } else {
                        break
                    }
                }
                conn.compactTxIfNeeded()
                if !seg.sackBlocks.isEmpty {
                    applySackBlocks(conn: conn, blocks: seg.sackBlocks)
                }
                if conn.state == .synReceived && Self.seqGE(conn.sndUna, conn.sndNxt) {
                    conn.state = .established
                } else if conn.pendingResetToOS && !conn.hasTxPending {
                    // Ordered Stream.Cut(): all queued reply segments were ACKed by local OS; now deliver RST.
                    out.append(buildRawRST(
                        srcIP: conn.key.dstIP, srcPort: conn.key.dstPort,
                        dstIP: conn.key.srcIP, dstPort: conn.key.srcPort,
                        seq: conn.sndNxt, ack: conn.rcvNxt, ackFlag: true
                    ))
                    tearDown(conn: conn, resetStream: false)
                    return
                } else if conn.state == .finWait1 && conn.finQueuedToOS && !conn.hasTxPending {
                    conn.state = .timeWait
                    conn.closedAt = now
                    return
                } else if conn.state == .closing && !conn.hasTxPending {
                    conn.state = .timeWait
                    conn.closedAt = now
                    return
                } else if conn.state == .lastAck && !conn.hasTxPending {
                    tearDown(conn: conn, resetStream: false)
                    return
                }
                // RFC 6582 NewReno + RFC 6675 SACK Partial-ACK continuous recovery
                if conn.inRecovery {
                    if !conn.hasTxPending || Self.seqGE(conn.sndUna, conn.recoverSeq) {
                        conn.inRecovery = false
                        conn.hasSackInfo = false
                    } else {
                        retransmitLostSegments(conn: conn, now: now, turnBudget: &turnBudget, forceHead: true, out: &out)
                    }
                }
            } else if seg.ack == conn.sndUna && seg.payload.isEmpty && conn.hasTxPending {
                if !seg.sackBlocks.isEmpty {
                    applySackBlocks(conn: conn, blocks: seg.sackBlocks)
                }
                conn.dupAckCount += 1
                if conn.dupAckCount >= 3 || (conn.inRecovery && !seg.sackBlocks.isEmpty) {
                    let enteringRecovery = !conn.inRecovery
                    if enteringRecovery {
                        conn.inRecovery = true
                        conn.recoverSeq = conn.sndNxt
                    }
                    retransmitLostSegments(
                        conn: conn,
                        now: now,
                        turnBudget: &turnBudget,
                        forceHead: enteringRecovery || conn.dupAckCount == 3,
                        out: &out
                    )
                }
            }
        }

        // Process inbound payload + FIN from local OS -> TsubasaStream
        let hasFin = (seg.flags & Self.flagFIN) != 0
        var needAck = false

        if !seg.payload.isEmpty || hasFin {
            let segEnd = seg.seq &+ UInt32(seg.payload.count)
            if Self.seqLE(seg.seq, conn.rcvNxt) {
                // In-order or partially overlapping
                if Self.seqGT(segEnd, conn.rcvNxt) {
                    let skip = Int(conn.rcvNxt &- seg.seq)
                    let fresh = skip == 0
                        ? seg.payload
                        : Data(seg.payload[seg.payload.startIndex.advanced(by: skip)...])
                    acceptUpstreamBytes(conn: conn, data: fresh)
                }
                if hasFin && segEnd == conn.rcvNxt && !conn.rcvFinSeen {
                    conn.rcvFinSeen = true
                    conn.rcvNxt &+= 1
                    conn.pendingFinToStream = true
                }
                // Drain any buffered out-of-order segments that are now contiguous
                drainOutOfOrder(conn: conn)
                flushPendingToStream(conn: conn)
                needAck = true
            } else {
                // Out-of-order segment from local OS: buffer if room
                if conn.ooo.count < Self.maxOutOfOrderSegs {
                    insertOOO(conn: conn, seq: seg.seq, data: seg.payload, fin: hasFin)
                }
                needAck = true
            }
        }

        // Pump downstream bytes from TsubasaStream -> local OS within utun-safe turn budget
        var sentDown = false
        if turnBudget > 0 {
            let flowBudget = min(Self.maxSegsPerFlowPerTurn, turnBudget)
            let emitted = pumpStreamToOS(conn: conn, now: now, maxSegs: flowBudget, out: &out)
            if emitted > 0 {
                sentDown = true
                turnBudget = max(0, turnBudget - emitted)
            }
        } else if conn.state == .established || conn.state == .closeWait {
            enqueueStreamEvent(key: conn.key)
        }

        // If we haven't already piggybacked ACK on a downstream data segment, emit pure ACK now
        if needAck && !sentDown {
            out.append(buildSegment(conn: conn, seq: conn.sndNxt, flags: Self.flagACK, options: [], payload: Data(), now: now))
        }
    }

    private func acceptUpstreamBytes(conn: TCPConn, data: Data) {
        guard !data.isEmpty else { return }
        conn.rcvNxt &+= UInt32(data.count)
        onByteCount?(UInt64(data.count), 0)
        if conn.pendingToStream.count == 0 {
            let written = conn.stream.writeNonBlocking(data)
            if written < 0 {
                return
            }
            if written < data.count {
                let rem = Data(data[data.startIndex.advanced(by: written)...])
                conn.pendingToStream.push(rem)
            }
        } else {
            conn.pendingToStream.push(data)
        }
    }

    private func flushPendingToStream(conn: TCPConn) {
        while conn.pendingToStream.count > 0 {
            let cap = conn.stream.availableWriteCapacity
            if cap <= 0 { break }
            let chunk = conn.pendingToStream.read(maxBytes: min(cap, 65536))
            let written = conn.stream.writeNonBlocking(chunk)
            if written < 0 {
                conn.pendingToStream.reset()
                break
            }
            if written < chunk.count {
                var rest = StreamByteQueue()
                rest.push(Data(chunk[chunk.startIndex.advanced(by: written)...]))
                while conn.pendingToStream.count > 0 {
                    rest.push(conn.pendingToStream.read(maxBytes: 65536))
                }
                conn.pendingToStream = rest
                break
            }
        }
        if conn.pendingFinToStream && conn.pendingToStream.count == 0 {
            conn.pendingFinToStream = false
            conn.stream.closeWrite()
            if conn.state == .established {
                conn.state = .closeWait
            } else if conn.state == .finWait1 {
                conn.state = .closing
            }
        }
    }

    private func insertOOO(conn: TCPConn, seq: UInt32, data: Data, fin: Bool) {
        var idx = 0
        while idx < conn.ooo.count && Self.seqLT(conn.ooo[idx].seq, seq) {
            idx += 1
        }
        conn.ooo.insert((seq, data, fin), at: idx)
    }

    private func drainOutOfOrder(conn: TCPConn) {
        while let first = conn.ooo.first {
            if Self.seqGT(first.seq, conn.rcvNxt) { break }
            conn.ooo.removeFirst()
            let segEnd = first.seq &+ UInt32(first.data.count)
            if Self.seqGT(segEnd, conn.rcvNxt) {
                let skip = Int(conn.rcvNxt &- first.seq)
                let fresh = skip == 0
                    ? first.data
                    : Data(first.data[first.data.startIndex.advanced(by: skip)...])
                acceptUpstreamBytes(conn: conn, data: fresh)
            }
            if first.fin && segEnd == conn.rcvNxt && !conn.rcvFinSeen {
                conn.rcvFinSeen = true
                conn.rcvNxt &+= 1
                conn.pendingFinToStream = true
            }
        }
    }

    /// Drains ready downstream bytes from `conn.stream` into local TCP segments up to the OS window
    /// and `maxSegs`, using a single `readChunkAndState` lock acquisition per segment.
    /// Returns the number of segments emitted.
    private func pumpStreamToOS(conn: TCPConn, now: ContinuousClock.Instant, maxSegs: Int, out: inout [Data]) -> Int {
        guard conn.state == .established || conn.state == .closeWait, maxSegs > 0 else { return 0 }
        var segsThisTurn = 0
        var lastRemainingReadBytes = 0

        while segsThisTurn < maxSegs {
            let maxWin = min(Int(conn.sndWnd), Self.maxLocalInFlight)
            let room = maxWin - conn.txBytes
            if room <= 0 { break }
            let want = min(conn.effectiveMSS, room)
            let snap = conn.stream.readChunkAndState(maxBytes: want)
            lastRemainingReadBytes = snap.remainingReadBytes

            switch snap.result {
            case .data(let chunk):
                guard !chunk.isEmpty else { continue }
                conn.lastActivity = now
                onByteCount?(0, UInt64(chunk.count))
                let seq = conn.sndNxt
                conn.sndNxt &+= UInt32(chunk.count)
                let flags: UInt8 = (snap.remainingReadBytes == 0) ? (Self.flagACK | Self.flagPSH) : Self.flagACK
                let tx = TxSegment(seq: seq, flags: flags, payload: chunk, options: [], sentAt: now, retries: 0)
                conn.txQueue.append(tx)
                conn.txBytes += chunk.count
                out.append(buildSegment(
                    conn: conn, seq: seq, flags: flags, options: [], payload: chunk,
                    now: now, cachedStreamWriteCap: snap.availableWriteCapacity
                ))
                segsThisTurn += 1

            case .eof:
                if !conn.finQueuedToOS {
                    conn.finQueuedToOS = true
                    let seq = conn.sndNxt
                    conn.sndNxt &+= 1
                    let tx = TxSegment(seq: seq, flags: Self.flagFIN | Self.flagACK, payload: Data(), options: [], sentAt: now, retries: 0)
                    conn.txQueue.append(tx)
                    out.append(buildSegment(
                        conn: conn, seq: seq, flags: tx.flags, options: [], payload: Data(),
                        now: now, cachedStreamWriteCap: snap.availableWriteCapacity
                    ))
                    if conn.state == .closeWait {
                        conn.state = .lastAck
                    } else {
                        conn.state = .finWait1
                    }
                    segsThisTurn += 1
                }
                return segsThisTurn

            case .error:
                // Ordered Stream.Cut() semantics: if local OS still has unacked reply segments in txQueue,
                // let them drain briefly before emitting RST so trailing response bytes are not truncated.
                if conn.hasTxPending && !conn.pendingResetToOS {
                    conn.pendingResetToOS = true
                    conn.pendingResetAt = now
                    return segsThisTurn
                }
                if conn.pendingResetToOS && conn.hasTxPending {
                    return segsThisTurn
                }
                out.append(buildRawRST(
                    srcIP: conn.key.dstIP, srcPort: conn.key.dstPort,
                    dstIP: conn.key.srcIP, dstPort: conn.key.srcPort,
                    seq: conn.sndNxt, ack: conn.rcvNxt, ackFlag: true
                ))
                tearDown(conn: conn, resetStream: false)
                return segsThisTurn + 1

            case .wouldBlock:
                return segsThisTurn
            }
        }
        // If this turn hit `maxSegs` while buffered stream data and OS window room remain,
        // schedule the next `bridgeQueue.async` turn immediately so bursts pace smoothly
        // through Darwin's 64/128-slot utun ring without dropping tail segments.
        if segsThisTurn == maxSegs && lastRemainingReadBytes > 0 {
            let maxWin = min(Int(conn.sndWnd), Self.maxLocalInFlight)
            if maxWin - conn.txBytes > 0 {
                enqueueStreamEvent(key: conn.key)
            }
        }
        return segsThisTurn
    }

    private func tearDown(conn: TCPConn, resetStream: Bool) {
        conn.stream.setEventObserver(nil)
        if resetStream {
            conn.stream.reset(code: 4)
        } else {
            conn.stream.close()
        }
        conns.removeValue(forKey: conn.key)
        activeKeysLock.withLock { _ = $0.remove(conn.key) }
    }

    // MARK: - Maintenance Timer (Retx + Idle Sweep, 0 Hz When Empty)

    private func onMaintenanceTick() {
        guard !stopped else { return }
        let now: ContinuousClock.Instant = .now
        var out: [Data] = []
        out.reserveCapacity(Self.maxDeliverBatch)
        var toDrop: [TCPConn] = []

        for (_, conn) in conns {
            if conn.state == .timeWait {
                if let at = conn.closedAt, durationSeconds(now - at) >= Self.timeWaitSec {
                    toDrop.append(conn)
                }
                continue
            }
            if conn.pendingResetToOS {
                if !conn.hasTxPending || (conn.pendingResetAt.map { durationSeconds(now - $0) >= Self.pendingResetGraceSec } ?? true) {
                    out.append(buildRawRST(
                        srcIP: conn.key.dstIP, srcPort: conn.key.dstPort,
                        dstIP: conn.key.srcIP, dstPort: conn.key.srcPort,
                        seq: conn.sndNxt, ack: conn.rcvNxt, ackFlag: true
                    ))
                    toDrop.append(conn)
                    continue
                }
            }
            if durationSeconds(now - conn.lastActivity) >= Self.idleConnSec {
                toDrop.append(conn)
                continue
            }
            if conn.hasTxPending {
                var retxForConn = 0
                var i = conn.txHead
                while i < conn.txQueue.count && retxForConn < Self.maxRetxPerBurst && out.count < Self.maxDeliverBatch {
                    var seg = conn.txQueue[i]
                    if seg.sacked {
                        i += 1
                        continue
                    }
                    if durationSeconds(now - seg.sentAt) < Self.retxIntervalSec {
                        break // txQueue is ordered by original send time
                    }
                    if seg.retries >= Self.maxRetxAttempts {
                        toDrop.append(conn)
                        break
                    }
                    seg.retries += 1
                    seg.sentAt = now
                    conn.txQueue[i] = seg
                    conn.inRecovery = true
                    conn.recoverSeq = conn.sndNxt
                    out.append(buildSegment(conn: conn, seq: seg.seq, flags: seg.flags, options: seg.options, payload: seg.payload, now: now))
                    retxForConn += 1
                    i += 1
                }
            }
        }

        for c in toDrop {
            tearDown(conn: c, resetStream: c.state != .timeWait)
        }
        if !out.isEmpty {
            deliverBatched(out)
        }
        rescheduleTimer()
    }

    private func rescheduleTimer() {
        guard !stopped, let timer else { return }
        let targetMode: TimerMode
        if conns.isEmpty {
            targetMode = .off
        } else {
            var needFast = false
            for (_, c) in conns {
                if c.hasTxPending || c.pendingResetToOS || c.state == .timeWait || c.state == .synReceived {
                    needFast = true
                    break
                }
            }
            targetMode = needFast ? .fast : .idle
        }
        guard targetMode != timerMode else { return }
        timerMode = targetMode
        switch targetMode {
        case .off:
            timer.schedule(deadline: .distantFuture)
        case .fast:
            timer.schedule(deadline: .now() + .milliseconds(80), repeating: .milliseconds(80), leeway: .milliseconds(10))
        case .idle:
            // All open connections are quietly established with 0 unacked local segments:
            // coarse 30s sweep preserves mobile battery.
            timer.schedule(deadline: .now() + .seconds(30), repeating: .seconds(30), leeway: .seconds(2))
        }
    }

    // MARK: - IPv4 + TCP Packet Codec

    private func advertisedRecvWindow(_ conn: TCPConn, cachedStreamWriteCap: Int? = nil) -> Int {
        let streamRoom = cachedStreamWriteCap ?? conn.stream.availableWriteCapacity
        let pending = conn.pendingToStream.count
        let avail = min(Self.localRecvWindow, max(0, streamRoom - pending))
        conn.lastAdvertisedWnd = avail
        return avail
    }

    private func buildSegment(
        conn: TCPConn,
        seq: UInt32,
        flags: UInt8,
        options: [UInt8],
        payload: Data,
        now: ContinuousClock.Instant = .now,
        cachedStreamWriteCap: Int? = nil
    ) -> Data {
        let rawWnd = advertisedRecvWindow(conn, cachedStreamWriteCap: cachedStreamWriteCap)
        let scaled: UInt16
        let isSyn = (flags & Self.flagSYN) != 0
        if isSyn || !conn.wscaleNegotiated {
            scaled = UInt16(min(rawWnd, 65535))
        } else {
            scaled = UInt16(min(rawWnd >> Int(Self.ourWScale), 65535))
        }
        let emitInlineTS = !isSyn && conn.timestampsNegotiated
        return buildIPv4TCP(
            srcIP: conn.key.dstIP,
            srcPort: conn.key.dstPort,
            dstIP: conn.key.srcIP,
            dstPort: conn.key.srcPort,
            seq: seq,
            ack: conn.rcvNxt,
            flags: flags,
            window: scaled,
            tsPair: emitInlineTS ? (currentTSVal(now: now), conn.tsRecent) : nil,
            options: options,
            payload: payload
        )
    }

    private func buildRawRST(srcIP: UInt32, srcPort: UInt16, dstIP: UInt32, dstPort: UInt16, seq: UInt32, ack: UInt32, ackFlag: Bool) -> Data {
        buildIPv4TCP(
            srcIP: srcIP, srcPort: srcPort,
            dstIP: dstIP, dstPort: dstPort,
            seq: seq, ack: ack,
            flags: Self.flagRST | (ackFlag ? Self.flagACK : 0),
            window: 0, tsPair: nil, options: [], payload: Data()
        )
    }

    private func buildIPv4TCP(
        srcIP: UInt32,
        srcPort: UInt16,
        dstIP: UInt32,
        dstPort: UInt16,
        seq: UInt32,
        ack: UInt32,
        flags: UInt8,
        window: UInt16,
        tsPair: (UInt32, UInt32)?,
        options: [UInt8],
        payload: Data
    ) -> Data {
        let tsBytes = tsPair != nil ? 12 : 0
        let rawOptLen = tsBytes + options.count
        let optPaddedLen = (rawOptLen + 3) & ~3
        let tcpHdrLen = 20 + optPaddedLen
        let tcpLen = tcpHdrLen + payload.count
        let totalLen = 20 + tcpLen
        ipIDCounter &+= 1
        let ipID = ipIDCounter

        var data = Data(count: totalLen)
        data.withUnsafeMutableBytes { raw in
            guard let buf = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }

            // IPv4 Header (20 B)
            buf[0] = 0x45
            buf[2] = UInt8((totalLen >> 8) & 0xFF)
            buf[3] = UInt8(totalLen & 0xFF)
            buf[4] = UInt8(ipID >> 8)
            buf[5] = UInt8(ipID & 0xFF)
            buf[6] = 0x40 // DF
            buf[8] = 64   // TTL
            buf[9] = 6    // TCP
            buf[12] = UInt8((srcIP >> 24) & 0xFF)
            buf[13] = UInt8((srcIP >> 16) & 0xFF)
            buf[14] = UInt8((srcIP >> 8) & 0xFF)
            buf[15] = UInt8(srcIP & 0xFF)
            buf[16] = UInt8((dstIP >> 24) & 0xFF)
            buf[17] = UInt8((dstIP >> 16) & 0xFF)
            buf[18] = UInt8((dstIP >> 8) & 0xFF)
            buf[19] = UInt8(dstIP & 0xFF)
            let ipCS = Self.onesComplementChecksum(buf, offset: 0, length: 20, initialSum: 0)
            buf[10] = UInt8(ipCS >> 8)
            buf[11] = UInt8(ipCS & 0xFF)

            // TCP Header
            buf[20] = UInt8(srcPort >> 8)
            buf[21] = UInt8(srcPort & 0xFF)
            buf[22] = UInt8(dstPort >> 8)
            buf[23] = UInt8(dstPort & 0xFF)
            buf[24] = UInt8((seq >> 24) & 0xFF)
            buf[25] = UInt8((seq >> 16) & 0xFF)
            buf[26] = UInt8((seq >> 8) & 0xFF)
            buf[27] = UInt8(seq & 0xFF)
            buf[28] = UInt8((ack >> 24) & 0xFF)
            buf[29] = UInt8((ack >> 16) & 0xFF)
            buf[30] = UInt8((ack >> 8) & 0xFF)
            buf[31] = UInt8(ack & 0xFF)
            buf[32] = UInt8((tcpHdrLen / 4) << 4)
            buf[33] = flags
            buf[34] = UInt8(window >> 8)
            buf[35] = UInt8(window & 0xFF)

            var optOff = 40
            if let (tsVal, tsEcr) = tsPair {
                // Standard 12-byte aligned RFC 7323 Timestamp option: NOP, NOP, Kind=8, Len=10, TSval, TSecr
                buf[optOff] = 1
                buf[optOff + 1] = 1
                buf[optOff + 2] = 8
                buf[optOff + 3] = 10
                buf[optOff + 4] = UInt8((tsVal >> 24) & 0xFF)
                buf[optOff + 5] = UInt8((tsVal >> 16) & 0xFF)
                buf[optOff + 6] = UInt8((tsVal >> 8) & 0xFF)
                buf[optOff + 7] = UInt8(tsVal & 0xFF)
                buf[optOff + 8] = UInt8((tsEcr >> 24) & 0xFF)
                buf[optOff + 9] = UInt8((tsEcr >> 16) & 0xFF)
                buf[optOff + 10] = UInt8((tsEcr >> 8) & 0xFF)
                buf[optOff + 11] = UInt8(tsEcr & 0xFF)
                optOff += 12
            }
            for i in 0..<options.count {
                buf[optOff + i] = options[i]
            }
            if !payload.isEmpty {
                payload.copyBytes(to: buf.advanced(by: 20 + tcpHdrLen), count: payload.count)
            }

            var pseudo: UInt32 = 0
            pseudo &+= (srcIP >> 16) & 0xFFFF
            pseudo &+= srcIP & 0xFFFF
            pseudo &+= (dstIP >> 16) & 0xFFFF
            pseudo &+= dstIP & 0xFFFF
            pseudo &+= 6
            pseudo &+= UInt32(tcpLen)
            let tcpCS = Self.onesComplementChecksum(buf, offset: 20, length: tcpLen, initialSum: pseudo)
            buf[36] = UInt8(tcpCS >> 8)
            buf[37] = UInt8(tcpCS & 0xFF)
        }
        return data
    }

    private struct QuickTCPHeader {
        let srcIP: UInt32
        let dstIP: UInt32
        let srcPort: UInt16
        let dstPort: UInt16
        let flags: UInt8
    }

    private struct ParsedTCP {
        let srcIP: UInt32
        let dstIP: UInt32
        let srcPort: UInt16
        let dstPort: UInt16
        let seq: UInt32
        let ack: UInt32
        let flags: UInt8
        let window: UInt16
        let mss: Int?
        let wscale: UInt8?
        let sackPermitted: Bool
        let tsVal: UInt32?
        let tsEcr: UInt32?
        let sackBlocks: [(UInt32, UInt32)]
        let payload: Data
    }

    private static func quickParseIPv4TCPHeader(_ pkt: Data) -> QuickTCPHeader? {
        guard pkt.count >= 40 else { return nil }
        return pkt.withUnsafeBytes { raw -> QuickTCPHeader? in
            guard let b = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            guard (b[0] >> 4) == 4, b[9] == 6 else { return nil }
            let ihl = Int(b[0] & 0x0F) * 4
            guard ihl >= 20, pkt.count >= ihl + 20 else { return nil }
            let fragOff = ((UInt16(b[6]) & 0x1F) << 8) | UInt16(b[7])
            let mf = (b[6] & 0x20) != 0
            if fragOff != 0 || mf { return nil } // pass fragmented IPv4 through
            let srcIP = (UInt32(b[12]) << 24) | (UInt32(b[13]) << 16) | (UInt32(b[14]) << 8) | UInt32(b[15])
            let dstIP = (UInt32(b[16]) << 24) | (UInt32(b[17]) << 16) | (UInt32(b[18]) << 8) | UInt32(b[19])
            let srcPort = (UInt16(b[ihl]) << 8) | UInt16(b[ihl + 1])
            let dstPort = (UInt16(b[ihl + 2]) << 8) | UInt16(b[ihl + 3])
            let flags = b[ihl + 13]
            return QuickTCPHeader(srcIP: srcIP, dstIP: dstIP, srcPort: srcPort, dstPort: dstPort, flags: flags)
        }
    }

    private static func parseIPv4TCP(_ pkt: Data) -> ParsedTCP? {
        guard pkt.count >= 40 else { return nil }
        return pkt.withUnsafeBytes { raw -> ParsedTCP? in
            guard let b = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            guard (b[0] >> 4) == 4, b[9] == 6 else { return nil }
            let ihl = Int(b[0] & 0x0F) * 4
            let ipTotal = Int((UInt16(b[2]) << 8) | UInt16(b[3]))
            guard ihl >= 20, ipTotal <= pkt.count, ipTotal >= ihl + 20 else { return nil }
            let tcpHdrLen = Int((b[ihl + 12] >> 4) & 0x0F) * 4
            guard tcpHdrLen >= 20, ihl + tcpHdrLen <= ipTotal else { return nil }

            let srcIP = (UInt32(b[12]) << 24) | (UInt32(b[13]) << 16) | (UInt32(b[14]) << 8) | UInt32(b[15])
            let dstIP = (UInt32(b[16]) << 24) | (UInt32(b[17]) << 16) | (UInt32(b[18]) << 8) | UInt32(b[19])
            let srcPort = (UInt16(b[ihl]) << 8) | UInt16(b[ihl + 1])
            let dstPort = (UInt16(b[ihl + 2]) << 8) | UInt16(b[ihl + 3])
            let seq = (UInt32(b[ihl + 4]) << 24) | (UInt32(b[ihl + 5]) << 16) | (UInt32(b[ihl + 6]) << 8) | UInt32(b[ihl + 7])
            let ack = (UInt32(b[ihl + 8]) << 24) | (UInt32(b[ihl + 9]) << 16) | (UInt32(b[ihl + 10]) << 8) | UInt32(b[ihl + 11])
            let flags = b[ihl + 13]
            let window = (UInt16(b[ihl + 14]) << 8) | UInt16(b[ihl + 15])

            var mss: Int?
            var wscale: UInt8?
            var sackPermitted = false
            var tsVal: UInt32?
            var tsEcr: UInt32?
            var sackBlocks: [(UInt32, UInt32)] = []
            var oi = ihl + 20
            let optEnd = ihl + tcpHdrLen
            while oi < optEnd {
                let kind = b[oi]
                if kind == 0 { break }
                if kind == 1 { oi += 1; continue }
                guard oi + 1 < optEnd else { break }
                let len = Int(b[oi + 1])
                guard len >= 2, oi + len <= optEnd else { break }
                if kind == 2 && len == 4 {
                    mss = Int((UInt16(b[oi + 2]) << 8) | UInt16(b[oi + 3]))
                } else if kind == 3 && len == 3 {
                    wscale = b[oi + 2]
                } else if kind == 4 && len == 2 {
                    sackPermitted = true
                } else if kind == 5 && len >= 10 && ((len - 2) & 7) == 0 {
                    var bi = oi + 2
                    let bEnd = oi + len
                    while bi + 8 <= bEnd && sackBlocks.count < 4 {
                        let left = (UInt32(b[bi]) << 24) | (UInt32(b[bi + 1]) << 16) | (UInt32(b[bi + 2]) << 8) | UInt32(b[bi + 3])
                        let right = (UInt32(b[bi + 4]) << 24) | (UInt32(b[bi + 5]) << 16) | (UInt32(b[bi + 6]) << 8) | UInt32(b[bi + 7])
                        sackBlocks.append((left, right))
                        bi += 8
                    }
                } else if kind == 8 && len == 10 {
                    tsVal = (UInt32(b[oi + 2]) << 24) | (UInt32(b[oi + 3]) << 16) | (UInt32(b[oi + 4]) << 8) | UInt32(b[oi + 5])
                    tsEcr = (UInt32(b[oi + 6]) << 24) | (UInt32(b[oi + 7]) << 16) | (UInt32(b[oi + 8]) << 8) | UInt32(b[oi + 9])
                }
                oi += len
            }

            let payloadOff = ihl + tcpHdrLen
            let payloadLen = ipTotal - payloadOff
            let payload = payloadLen > 0
                ? Data(bytes: b.advanced(by: payloadOff), count: payloadLen)
                : Data()
            return ParsedTCP(
                srcIP: srcIP, dstIP: dstIP, srcPort: srcPort, dstPort: dstPort,
                seq: seq, ack: ack, flags: flags, window: window,
                mss: mss, wscale: wscale, sackPermitted: sackPermitted,
                tsVal: tsVal, tsEcr: tsEcr, sackBlocks: sackBlocks, payload: payload
            )
        }
    }

    private static func onesComplementChecksum(_ buf: UnsafePointer<UInt8>, offset: Int, length: Int, initialSum: UInt32) -> UInt16 {
        var sum = initialSum
        var i = offset
        let end = offset + length
        while i + 1 < end {
            sum &+= (UInt32(buf[i]) << 8) | UInt32(buf[i + 1])
            i += 2
        }
        if i < end {
            sum &+= UInt32(buf[i]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) &+ (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
    }

    @inline(__always) private static func seqLT(_ a: UInt32, _ b: UInt32) -> Bool { Int32(bitPattern: a &- b) < 0 }
    @inline(__always) private static func seqLE(_ a: UInt32, _ b: UInt32) -> Bool { Int32(bitPattern: a &- b) <= 0 }
    @inline(__always) private static func seqGT(_ a: UInt32, _ b: UInt32) -> Bool { Int32(bitPattern: a &- b) > 0 }
    @inline(__always) private static func seqGE(_ a: UInt32, _ b: UInt32) -> Bool { Int32(bitPattern: a &- b) >= 0 }

    private static func ipv4String(_ ip: UInt32) -> String {
        "\((ip >> 24) & 0xFF).\((ip >> 16) & 0xFF).\((ip >> 8) & 0xFF).\(ip & 0xFF)"
    }
}
