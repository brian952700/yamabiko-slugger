// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os

public struct HopStatus: Equatable, Sendable {
    public var hop: Int
    public var minRTTSeconds: Double
    public var loss: Double
    public var btlBwBytesPerSec: Double
    public var win: DropWindow

    public init(hop: Int, minRTTSeconds: Double, loss: Double, btlBwBytesPerSec: Double, win: DropWindow) {
        self.hop = hop
        self.minRTTSeconds = minRTTSeconds
        self.loss = loss
        self.btlBwBytesPerSec = btlBwBytesPerSec
        self.win = win
    }
}

/// Wire v2 piggybacked TLV fields state machine, matching `third_party/tsubasa/link/fields.go`.
///
/// Lock hierarchy invariant: `flagLock` is a strict leaf lock (never calls out), so
/// `ctlLock -> flagLock` and `recvLock -> flagLock` form an acyclic lock DAG.
final class LinkControl: @unchecked Sendable {
    static let nDecl = Int(FrameCodec.fieldDeclHi - FrameCodec.fieldDeclLo) + 1 // 8

    static let dueSeen: UInt32 = 1 << 0
    static let dueDecl: UInt32 = 1 << 1
    static let dueAsk: UInt32 = 1 << 2
    static let dueHops: UInt32 = 1 << 3

    struct Declaration {
        var val: [UInt8] = []
        var ver: UInt16 = 0
        var said: Bool = false
        var seen: Bool = false
        var first: ContinuousClock.Instant = .now
        var again: ContinuousClock.Instant?
        var tries: Int = 0
    }

    struct TheirDecl {
        var ver: UInt16 = 0
        var have: Bool = false
    }

    struct Flags {
        var owed: UInt32 = 0
        var due: UInt32 = 0
        var everyNs: Int64 = 0
        var roundNs: Int64 = 0
        var hopsAt: ContinuousClock.Instant?
    }

    struct State {
        var mine: [Declaration] = [Declaration](repeating: Declaration(), count: LinkControl.nDecl)
        var theirs: [TheirDecl] = [TheirDecl](repeating: TheirDecl(), count: LinkControl.nDecl)
        var seen: [UInt8] = []
        var hopsVal: [UInt8] = []
        var wantMicros: Int64 = 0
        var hopsProvider: (@Sendable () -> [HopStatus])?
    }

    let flagLock = OSAllocatedUnfairLock(initialState: Flags())
    let ctlLock = OSAllocatedUnfairLock(initialState: State())

    var owedMask: UInt32 { flagLock.withLock { $0.owed } }
    var dueMask: UInt32 { flagLock.withLock { $0.due } }
    var everyNanos: Int64 { flagLock.withLock { $0.everyNs } }
    var roundNanos: Int64 { flagLock.withLock { $0.roundNs } }
    var isDue: Bool { flagLock.withLock { $0.owed != 0 || $0.due != 0 } }

    func orOwed(_ bits: UInt32) {
        flagLock.withLock { $0.owed |= bits }
    }

    /// Atomically clears `bit` in `owed` and returns whether it was set.
    func takeOwed(bit: UInt32) -> Bool {
        flagLock.withLock { fl in
            let was = (fl.owed & bit) != 0
            fl.owed &= ~bit
            return was
        }
    }

    func orDue(_ bits: UInt32) {
        flagLock.withLock { $0.due |= bits }
    }

    func clearDue(_ bits: UInt32) {
        flagLock.withLock { $0.due &= ~bits }
    }

    func setEveryNanos(_ ns: Int64) {
        flagLock.withLock { $0.everyNs = ns }
    }

    func setRoundNanos(_ ns: Int64) {
        flagLock.withLock { $0.roundNs = ns }
    }

    @discardableResult
    func declare(tag: UInt8, val: [UInt8]) -> Bool {
        guard tag >= FrameCodec.fieldDeclLo && tag <= FrameCodec.fieldDeclHi, val.count <= 253 else {
            return false
        }
        let idx = Int(tag - FrameCodec.fieldDeclLo)
        let changed = ctlLock.withLock { st -> Bool in
            if st.mine[idx].said && st.mine[idx].val == val {
                return false
            }
            st.mine[idx].val = val
            st.mine[idx].ver &+= 1
            st.mine[idx].said = true
            st.mine[idx].seen = false
            st.mine[idx].tries = 0
            st.mine[idx].again = nil
            return true
        }
        if changed {
            orDue(Self.dueDecl)
        }
        return changed
    }
}

// MARK: - TsubasaLink Wire v2 Piggybacked Fields Extension

extension TsubasaLink {
    /// Exponential backoff wait before re-sending an unacknowledged declaration alone.
    func retellNanos(tries: Int) -> Int64 {
        var base = ctl.roundNanos
        if base == 0 {
            base = handshakeRTTNanos()
        }
        let minWait = max(2 &* base, 20_000_000)
        let shift = max(0, min(tries - 1, 6))
        return minWait << shift
    }

    /// How many bytes of trailing TLV fields fit behind a plaintext of `n` bytes
    /// while staying under `baseMaxWire` and outside the calibrated drop window.
    func roomBehind(_ n: Int) -> Int {
        let (win, most, ov) = paramsLock.withLock { ($0.params.win, $0.baseMaxWire, aroundLocked($0)) }
        var room = most - ov - n - 2
        if win.isActive && ov + n < win.lo {
            room = min(room, win.lo - 1 - ov - n - 2)
        }
        return room
    }

    /// Gathers due TLV fields that fit in `room` bytes for `path`.
    func gather(path: UInt8, now: ContinuousClock.Instant, room: Int, alone: Bool) -> [UInt8] {
        guard room >= 2 else { return [] }
        let dueSnap = ctl.dueMask
        var out: [UInt8] = ctl.ctlLock.withLock { st in
            var buf: [UInt8] = []
            if !st.seen.isEmpty && buf.count + 2 + st.seen.count <= room {
                FrameCodec.appendField(&buf, tag: FrameCodec.fieldSeen, value: st.seen)
                st.seen.removeAll(keepingCapacity: true)
                ctl.clearDue(LinkControl.dueSeen)
            }
            for i in 0..<LinkControl.nDecl {
                let d = st.mine[i]
                if !d.said || d.seen || buf.count + 4 + d.val.count > room {
                    continue
                }
                let tag = FrameCodec.fieldDeclLo + UInt8(i)
                buf.append(tag)
                buf.append(UInt8(2 + d.val.count))
                buf.append(UInt8(truncatingIfNeeded: d.ver >> 8))
                buf.append(UInt8(truncatingIfNeeded: d.ver))
                buf.append(contentsOf: d.val)
                let dueAgain = d.again == nil || now >= d.again!
                if d.tries == 0 || (alone && dueAgain) {
                    st.mine[i].tries += 1
                    if st.mine[i].tries == 1 {
                        st.mine[i].first = now
                    }
                    let waitNs = retellNanos(tries: st.mine[i].tries)
                    st.mine[i].again = now.advanced(by: .nanoseconds(waitNs))
                }
            }
            if (dueSnap & LinkControl.dueAsk) != 0 && buf.count + 2 <= room {
                buf.append(FrameCodec.fieldWantHops)
                buf.append(0)
                ctl.clearDue(LinkControl.dueAsk)
            }
            if (dueSnap & LinkControl.dueHops) != 0 && buf.count + 2 + st.hopsVal.count <= room {
                FrameCodec.appendField(&buf, tag: FrameCodec.fieldHops, value: st.hopsVal)
                ctl.clearDue(LinkControl.dueHops)
            }
            return buf
        }

        while out.count + 2 + FrameCodec.ackLen <= room {
            let owed = ctl.owedMask
            if owed == 0 { break }
            let targetPath: UInt8
            if (owed & (UInt32(1) << UInt32(path))) != 0 {
                targetPath = path
            } else {
                targetPath = UInt8(owed.trailingZeroBitCount)
            }
            let bit = UInt32(1) << UInt32(targetPath)
            let ack: AckPayload? = recvLock.withLock { st in
                let idx = Int(targetPath)
                guard idx < st.paths.count, ctl.takeOwed(bit: bit), st.paths[idx].pkts > 0 else { return nil }
                let nowLocked: ContinuousClock.Instant = .now
                st.paths[idx].toldAt = nowLocked
                st.paths[idx].toldPkts = st.paths[idx].pkts
                let recvAtUs = max(0, durationNanos(st.paths[idx].highAt - epoch) / 1_000)
                let holdUs = max(0, min(Int64(UInt32.max), durationNanos(nowLocked - st.paths[idx].highAt) / 1_000))
                return AckPayload(
                    path: targetPath,
                    ctr: st.paths[idx].high,
                    packets: st.paths[idx].pkts,
                    bytes: st.paths[idx].bytes,
                    recvAtMicros: UInt64(recvAtUs),
                    holdMicros: UInt32(holdUs)
                )
            }
            if let ack {
                out.append(FrameCodec.fieldReport)
                out.append(UInt8(FrameCodec.ackLen))
                FrameCodec.appendAck(&out, ack)
            } else if ctl.owedMask == owed {
                break
            }
        }
        return out
    }

    /// Returns a standalone `TypeNone` datagram carrying due fields on `path`, or `nil` if none are due.
    public func tellOn(path: UInt8) -> Data? {
        if isPQPending {
            return nil
        }
        let (win, most, ov) = paramsLock.withLock { ($0.params.win, $0.baseMaxWire, aroundLocked($0)) }
        let fields = gather(path: path, now: .now, room: most - ov - 1 - 2, alone: true)
        guard !fields.isEmpty else { return nil }
        var body = FrameCodec.buildNone(padTo: 1)
        let n = ov + 1 + fields.count + 2
        if win.isActive && n >= win.lo && n <= win.hi {
            body = FrameCodec.buildNone(padTo: 1 + win.hi + 1 - n)
        }
        return sealWith(path: path, payload: FrameCodec.joinFields(body: body, fields: fields), flags: 0, traffic: false)
    }

    /// Returns standalone `TypeNone` datagrams for every owed report and any due declarations/seen tags.
    public func tell() -> [Data] {
        var out: [Data] = []
        var owed = ctl.owedMask
        var path: UInt8 = 0
        while owed != 0 {
            if (owed & 1) != 0 {
                if let w = tellOn(path: path) {
                    out.append(w)
                }
            }
            owed >>= 1
            path &+= 1
        }
        if !out.isEmpty {
            return out
        }
        let dueFlags = ctl.dueMask
        var shouldSend = (dueFlags & ~LinkControl.dueDecl) != 0
        if !shouldSend && (dueFlags & LinkControl.dueDecl) != 0 {
            let now: ContinuousClock.Instant = .now
            shouldSend = ctl.ctlLock.withLock { st in
                for d in st.mine where d.said && !d.seen {
                    if d.again == nil || now >= d.again! {
                        return true
                    }
                }
                return false
            }
        }
        if shouldSend, let w = tellOn(path: pathSet.pick()) {
            out.append(w)
        }
        return out
    }

    public var isDue: Bool { ctl.isDue }

    public func reportsEverySeconds() -> Double {
        Double(ctl.everyNanos) * 1e-9
    }

    /// Declares `FieldEvery` so the peer reports arrivals on each path at least every `intervalSeconds`.
    public func wantReports(_ intervalSeconds: Double) {
        let usRaw = Int64(intervalSeconds * 1_000_000.0)
        let us = min(max(usRaw, 1), Int64(UInt32.max))
        let changed = ctl.ctlLock.withLock { st -> Bool in
            if st.wantMicros == 0 || us < st.wantMicros {
                st.wantMicros = us
                return true
            }
            return false
        }
        if changed {
            var val: [UInt8] = []
            FrameCodec.appendBE32(&val, UInt32(us))
            ctl.declare(tag: FrameCodec.fieldEvery, val: val)
            pathSet.setEveryNanos(us &* 1_000)
        }
        setTimed(true)
    }

    /// Registers a callback invoked when a `FieldReport` arrives (NOT piggybacked on `.stream`).
    public func onReport(_ callback: @escaping @Sendable () -> Void) {
        onReportLock.withLock { $0.callbacks.append(callback) }
    }

    /// Marks every path that received packets since its last report (or `retold` on `again: true`)
    /// so the next outbound datagram carries a `FieldReport`.
    public func reportNow(again: Bool) {
        guard ctl.everyNanos != 0 else { return }
        let news: UInt32 = recvLock.withLock { st in
            var bits: UInt32 = 0
            for i in 0..<st.paths.count {
                if st.paths[i].pkts != st.paths[i].toldPkts {
                    bits |= (UInt32(1) << UInt32(i))
                }
            }
            if again {
                bits |= st.retold
            } else {
                st.retold = bits
            }
            return bits
        }
        if news != 0 {
            ctl.orOwed(news)
        }
    }

    /// Processes trailing TLV fields on an inbound datagram.
    func told(fields rawFields: Data, path: UInt8, now: ContinuousClock.Instant, wake: Bool) -> (events: [LinkEvent], fresh: Bool, repeatDecl: Bool) {
        var fields = rawFields
        var events: [LinkEvent] = []
        var fresh = false
        var repeatDecl = false

        while let (tag, val, rest) = FrameCodec.nextField(fields) {
            fields = rest
            if tag == FrameCodec.fieldReport {
                if let ack = FrameCodec.parseAck(val) {
                    reported(ack, now: now, wake: wake)
                    events.append(.ack(path: ack.path, number: TsubasaPacketHeader.parse(counter: ack.ctr).number))
                }
            } else if tag == FrameCodec.fieldWantHops {
                let provider = ctl.ctlLock.withLock { $0.hopsProvider }
                let hops = provider?() ?? []
                let encoded = Self.encodeHops(hops)
                ctl.ctlLock.withLock { $0.hopsVal = encoded }
                ctl.orDue(LinkControl.dueHops)
                fresh = true
            } else if tag == FrameCodec.fieldHops {
                ctl.flagLock.withLock { $0.hopsAt = nil }
                events.append(.hops(Self.decodeHops(val)))
            } else if tag == FrameCodec.fieldSeen {
                let seenBytes = val
                ctl.ctlLock.withLock { st in
                    var slice = seenBytes
                    while slice.count >= 3 {
                        let b = slice.startIndex
                        let dTag = slice[b]
                        let ver = FrameCodec.readBE16(slice, b + 1)
                        slice = slice[(b + 3)..<slice.endIndex]
                        if dTag < FrameCodec.fieldDeclLo || dTag > FrameCodec.fieldDeclHi { continue }
                        let idx = Int(dTag - FrameCodec.fieldDeclLo)
                        if st.mine[idx].said && !st.mine[idx].seen && st.mine[idx].ver == ver {
                            st.mine[idx].seen = true
                            if st.mine[idx].tries == 1 {
                                ctl.setRoundNanos(max(0, durationNanos(now - st.mine[idx].first)))
                            }
                        }
                    }
                    let unseen = st.mine.contains { $0.said && !$0.seen }
                    if !unseen {
                        ctl.clearDue(LinkControl.dueDecl)
                    }
                }
            } else if tag >= FrameCodec.fieldDeclLo && tag <= FrameCodec.fieldDeclHi && val.count >= 2 {
                let ver = FrameCodec.readBE16(val, val.startIndex)
                let idx = Int(tag - FrameCodec.fieldDeclLo)
                let isNew = ctl.ctlLock.withLock { st -> Bool in
                    let cur = st.theirs[idx]
                    let newer = !cur.have || Int16(bitPattern: ver &- cur.ver) > 0
                    if newer {
                        st.theirs[idx].ver = ver
                        st.theirs[idx].have = true
                    }
                    let ackVer = st.theirs[idx].ver
                    var named = false
                    var i = 0
                    while i + 3 <= st.seen.count {
                        if st.seen[i] == tag {
                            st.seen[i + 1] = UInt8(truncatingIfNeeded: ackVer >> 8)
                            st.seen[i + 2] = UInt8(truncatingIfNeeded: ackVer)
                            named = true
                        }
                        i += 3
                    }
                    if !named {
                        st.seen.append(tag)
                        st.seen.append(UInt8(truncatingIfNeeded: ackVer >> 8))
                        st.seen.append(UInt8(truncatingIfNeeded: ackVer))
                    }
                    return newer
                }
                ctl.orDue(LinkControl.dueSeen)
                if isNew {
                    fresh = true
                    let payload = Data(val[(val.startIndex + 2)..<val.endIndex])
                    events.append(contentsOf: declared(tag: tag, value: payload))
                } else {
                    repeatDecl = true
                }
            }
        }
        return (events, fresh, repeatDecl)
    }

    private func declared(tag: UInt8, value v: Data) -> [LinkEvent] {
        let base = v.startIndex
        switch tag {
        case FrameCodec.fieldFEC:
            guard v.count >= 5 else { return [] }
            let redundancy = Int(FrameCodec.readBE16(v, base))
            let lossQ16 = FrameCodec.readBE16(v, base + 2)
            let flags = v[base + 4]
            counterLock.withLock { $0.peerHARQ = (flags & FrameCodec.fecCfgHARQ) != 0 }
            let isRest = (flags & FrameCodec.fecCfgRest) != 0
            let isWide = (flags & (FrameCodec.fecCfgRest | FrameCodec.fecCfgWide)) != 0
            let isKeep = (flags & FrameCodec.fecCfgKeep) != 0
            sendLock.withLock { st in
                st.rest = isRest
                st.wide = isWide
                if isKeep && st.redundancy < redundancy {
                    st.redundancy = min(redundancy, st.maxGen)
                }
            }
            if isKeep { return [] }
            return [.fecCfg(redundancy: redundancy, lossPPM: Self.lossQ16ToPPM(lossQ16))]

        case FrameCodec.fieldShape:
            guard v.count >= 6 else { return [] }
            let lo = Int(FrameCodec.readBE16(v, base))
            let hi = Int(FrameCodec.readBE16(v, base + 2))
            let maxWire = Int(FrameCodec.readBE16(v, base + 4))
            return [.shapeCfg(win: DropWindow(lo: lo, hi: hi), maxWire: maxWire)]

        case FrameCodec.fieldCarry:
            guard v.count >= 1 else { return [] }
            return [.carry(Int(v[base]))]

        case FrameCodec.fieldPorts:
            let n = min(v.count / 2, FrameCodec.maxPorts)
            var ports: [UInt16] = []
            ports.reserveCapacity(n)
            for i in 0..<n {
                ports.append(FrameCodec.readBE16(v, base + 2 * i))
            }
            return [.ports(ports)]

        case FrameCodec.fieldPlace:
            return [.place(Data(v))]

        case FrameCodec.fieldAddrs4, FrameCodec.fieldAddrs6:
            let isIPv6 = (tag == FrameCodec.fieldAddrs6)
            let addrSize = isIPv6 ? 16 : 4
            var prefixes: [String] = []
            var pos = base
            while pos + addrSize + 1 <= v.endIndex {
                let bits = Int(v[pos + addrSize])
                if isIPv6 {
                    var addr = in6_addr()
                    withUnsafeMutableBytes(of: &addr) { raw in
                        for i in 0..<16 { raw[i] = v[pos + i] }
                    }
                    var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil && bits <= 128 {
                        prefixes.append("\(String(cString: buf))/\(bits)")
                    }
                } else {
                    if bits <= 32 {
                        prefixes.append("\(v[pos]).\(v[pos + 1]).\(v[pos + 2]).\(v[pos + 3])/\(bits)")
                    }
                }
                pos += addrSize + 1
            }
            return [.addrs(prefixes: prefixes, isIPv6: isIPv6)]

        case FrameCodec.fieldEvery:
            if v.count >= 4 {
                let us = Int64(FrameCodec.readBE32(v, base))
                ctl.setEveryNanos(us &* 1_000)
            }
            return []

        default:
            return []
        }
    }

    private func reported(_ a: AckPayload, now: ContinuousClock.Instant, wake: Bool) {
        guard Int(a.path) < TsubasaCrypto.maxPaths else { return }
        if !isTimed {
            pathSet.clearAsked(path: a.path)
            return
        }
        let est = estimators[Int(a.path)]
        if pathSet.checkWasDeadBeforeReport(path: a.path, now: now) {
            est.skipOutage()
        }
        let byNs = PathSet.answerTimeNanos(est.view())
        let sampledBefore = est.rttSamples()
        let hdr = TsubasaPacketHeader.parse(counter: a.ctr)
        let sample = est.onAck(PathAck(
            ctr: a.ctr,
            number: hdr.number,
            packets: a.packets,
            bytes: a.bytes,
            recvAtMicros: a.recvAtMicros,
            holdMicros: a.holdMicros
        ), now: now)
        if sample.vanished > 0 {
            counterLock.withLock { $0.vanishedLength = sample.vanished }
        }
        if pathSet.isLossless && est.rttSamples() > sampledBefore {
            let lastRTTNs = Int64(est.lastRTTSeconds() * 1e9)
            pathSet.recordLosslessSample(path: a.path, late: sampledBefore > 0 && lastRTTNs > byNs)
        }
        pathSet.onPathAcked(path: a.path, estimators: estimators, now: now)
        if wake {
            let cbs = onReportLock.withLock { $0.callbacks }
            for cb in cbs {
                cb()
            }
        }
    }

    // MARK: - Declarations

    @discardableResult
    public func askFEC(redundancy: Int, lossPPM: Int, flags rawFlags: UInt8) -> Bool {
        let harqOn = sendLock.withLock { $0.harqOn }
        let flags = harqOn ? (rawFlags | FrameCodec.fecCfgHARQ) : rawFlags
        var v: [UInt8] = []
        v.reserveCapacity(5)
        FrameCodec.appendBE16(&v, Self.u16Clamp(redundancy))
        FrameCodec.appendBE16(&v, Self.lossPPMToQ16(lossPPM))
        v.append(flags)
        return ctl.declare(tag: FrameCodec.fieldFEC, val: v)
    }

    @discardableResult
    public func askShape(win: DropWindow, maxWire: Int) -> Bool {
        var v: [UInt8] = []
        v.reserveCapacity(6)
        FrameCodec.appendBE16(&v, Self.u16Clamp(win.lo))
        FrameCodec.appendBE16(&v, Self.u16Clamp(win.hi))
        FrameCodec.appendBE16(&v, Self.u16Clamp(maxWire))
        return ctl.declare(tag: FrameCodec.fieldShape, val: v)
    }

    @discardableResult
    public func sayCarry(_ carry: Int) -> Bool {
        ctl.declare(tag: FrameCodec.fieldCarry, val: [UInt8(min(max(carry, 0), 255))])
    }

    @discardableResult
    public func sayPorts(_ ports: [UInt16]) -> Bool {
        let capped = ports.prefix(FrameCodec.maxPorts)
        var v: [UInt8] = []
        v.reserveCapacity(capped.count * 2)
        for p in capped {
            FrameCodec.appendBE16(&v, p)
        }
        return ctl.declare(tag: FrameCodec.fieldPorts, val: v)
    }

    @discardableResult
    public func sayInPlaceOf(_ old: TsubasaLink) -> Bool {
        let token = old.sealWith(path: old.pathSet.pick(), payload: FrameCodec.buildKeepMoved(sid: id), flags: 0, traffic: false)
        return ctl.declare(tag: FrameCodec.fieldPlace, val: Array(token))
    }

    /// Declares this client's inner tunnel CIDR prefixes (`FieldAddrs4` / `FieldAddrs6`),
    /// matching Go `Link.SayAddrs` (`third_party/tsubasa/link/fields.go`).
    @discardableResult
    public func sayAddrs(_ cidrs: [String]) -> Bool {
        var v4: [UInt8] = []
        var v6: [UInt8] = []
        for raw in cidrs {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
            let ipStr = String(parts[0])
            var a4 = in_addr()
            if ipStr.withCString({ inet_pton(AF_INET, $0, &a4) == 1 }) {
                let bits = parts.count == 2 ? (Int(parts[1]) ?? 32) : 32
                guard bits >= 0 && bits <= 32 else { continue }
                if v4.count + 5 <= 250 {
                    withUnsafeBytes(of: &a4) { rawBytes in
                        for i in 0..<4 { v4.append(rawBytes[i]) }
                    }
                    v4.append(UInt8(bits))
                }
                continue
            }
            var a6 = in6_addr()
            if ipStr.withCString({ inet_pton(AF_INET6, $0, &a6) == 1 }) {
                let bits = parts.count == 2 ? (Int(parts[1]) ?? 128) : 128
                guard bits >= 0 && bits <= 128 else { continue }
                if v6.count + 17 <= 238 {
                    withUnsafeBytes(of: &a6) { rawBytes in
                        for i in 0..<16 { v6.append(rawBytes[i]) }
                    }
                    v6.append(UInt8(bits))
                }
            }
        }
        let c4 = ctl.declare(tag: FrameCodec.fieldAddrs4, val: v4)
        let c6 = ctl.declare(tag: FrameCodec.fieldAddrs6, val: v6)
        return c4 || c6
    }

    @discardableResult
    public func encodeAddrs(_ cidrs: [String]) -> Data? {
        guard sayAddrs(cidrs) else { return nil }
        return tellOn(path: pathSet.pick())
    }

    @discardableResult
    public func encodeInPlaceOf(_ old: TsubasaLink) -> Data? {
        guard sayInPlaceOf(old) else { return nil }
        return tellOn(path: pathSet.pick())
    }

    @discardableResult
    public func askHops() -> Bool {
        let now: ContinuousClock.Instant = .now
        let waitNs = retellNanos(tries: 1)
        let ok = ctl.flagLock.withLock { fl -> Bool in
            if let at = fl.hopsAt, durationNanos(now - at) < waitNs {
                return false
            }
            fl.hopsAt = now
            fl.due |= LinkControl.dueAsk
            return true
        }
        return ok
    }

    public func setHopsProvider(_ provider: @escaping @Sendable () -> [HopStatus]) {
        ctl.ctlLock.withLock { $0.hopsProvider = provider }
    }

    private static func encodeHops(_ hops: [HopStatus]) -> [UInt8] {
        var b: [UInt8] = []
        for hs in hops {
            if b.count + FrameCodec.hopLen > 255 { break }
            b.append(UInt8(min(max(hs.hop, 0), 0xFF)))
            FrameCodec.appendBE16(&b, u16Clamp(Int(hs.minRTTSeconds * 1000.0)))
            FrameCodec.appendBE16(&b, u16Clamp(Int(hs.loss * 65535.0 + 0.5)))
            let kbps = min(max(hs.btlBwBytesPerSec * 8.0 / 1000.0 + 0.5, 0.0), Double(UInt32.max))
            FrameCodec.appendBE32(&b, UInt32(kbps))
            FrameCodec.appendBE16(&b, u16Clamp(hs.win.lo))
            FrameCodec.appendBE16(&b, u16Clamp(hs.win.hi))
        }
        return b
    }

    private static func decodeHops(_ raw: Data) -> [HopStatus] {
        var slice = raw
        var out: [HopStatus] = []
        while slice.count >= FrameCodec.hopLen {
            let b = slice.startIndex
            let hop = Int(slice[b])
            let minRTTMs = FrameCodec.readBE16(slice, b + 1)
            let lossQ = FrameCodec.readBE16(slice, b + 3)
            let kbps = FrameCodec.readBE32(slice, b + 5)
            let winLo = Int(FrameCodec.readBE16(slice, b + 9))
            let winHi = Int(FrameCodec.readBE16(slice, b + 11))
            out.append(HopStatus(
                hop: hop,
                minRTTSeconds: Double(minRTTMs) / 1000.0,
                loss: Double(lossQ) / 65535.0,
                btlBwBytesPerSec: Double(kbps) * 1000.0 / 8.0,
                win: DropWindow(lo: winLo, hi: winHi)
            ))
            slice = slice[(b + FrameCodec.hopLen)..<slice.endIndex]
        }
        return out
    }

    static func u16Clamp(_ n: Int) -> UInt16 {
        if n <= 0 { return 0 }
        if n > 0xFFFF { return 0xFFFF }
        return UInt16(n)
    }
}
