import Foundation
import os
import TsubasaCore

private func elapsedMs(since t0: ContinuousClock.Instant) -> Int {
    let (s, a) = (ContinuousClock.now - t0).components
    return Int(((Double(s) + Double(a) * 1e-18) * 1000.0).rounded())
}

// Standalone zero-dependency Swift + Live Go Interop verification suite
// (runs directly under macOS Command Line Tools as well as Xcode CI).

private var failures = 0

private func check(_ cond: Bool, _ msg: String) {
    if cond {
        print("  [PASS] \(msg)")
    } else {
        fputs("  [FAIL] \(msg)\n", stderr)
        failures += 1
    }
}

private func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

private func runGoldenVectors() throws {
    print("=== 1. Golden Vectors vs Go tsubasa-stealth ===")

    // Argon2id DerivePSK (64 MiB, t=3, p=4)
    let pskCases: [(String, String)] = [
        ("", "907a115508b7acec14018bb840ec9cde066b1182a99971c0a05e1c9f3f6e713b"),
        ("yamabiko-test-secret", "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"),
        ("你好世界-tsubasa-2026!", "48b8bd514d5226deca9d903a311c180d00cb409f430ea3e8ebb91b1f261cf878"),
    ]
    for (pw, expected) in pskCases {
        let t0 = ContinuousClock.now
        let got = Argon2id.derivePSKHex(password: pw)
        let ms = elapsedMs(since: t0)
        check(got == expected, "Argon2id DerivePSK(\"\(pw)\") matches Go bit-for-bit (\(ms) ms)")
        if got != expected {
            fputs("    got:      \(got)\n    expected: \(expected)\n", stderr)
        }
    }

    // HKDF handshakeKey
    let psk = ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039")!
    let bind = Data("0123456789abcdef0123456789abcdef".utf8)
    let hk = TsubasaCrypto.handshakeKey(psk: psk, bind: bind)
    let hkHex = hk.withUnsafeBytes { raw in raw.map { String(format: "%02x", $0) }.joined() }
    check(hkHex == "e1d8acb3ce5085ef80b00f00d08af6cfbe2626a1148e3d4cd239cd2445bf6139", "HKDF-Expand handshakeKey matches Go")

    // Obfuscator QUIC / DTLS / TLS / Plain
    let expectedInner = ConfigParsers.decodeHex("12345678aabbccdd0102030405060708090a")!
    let goWrapped = ConfigParsers.decodeHex("645a6326041809ec03458a0f4953e321f05e8ed74963570849597f81cb36606a7b2e47")!
    let obf = Obfuscator(psk: psk, mode: .quic)
    check((try obf.unwrap(goWrapped)) == expectedInner, "Obfuscator AES-256-CTR unwraps Go QUIC vector bit-exact")

    let swWrapped = obf.wrap(expectedInner)
    check((swWrapped[0] & 0xC0) == 0x40 && swWrapped[1...4] == goWrapped[1...4], "Obfuscator QUIC 1-RTT header & DCID match Go")
    for m in ObfsMode.allCases {
        obf.mode = m
        let w = obf.wrap(expectedInner)
        let u = try obf.unwrap(w)
        check(w.count == expectedInner.count + 17 && u == expectedInner, "Obfuscator roundtrip mode=\(m.rawValue)")
    }

    // GF(256) FEC Encoder + FrameCodec + Decoder erasure recovery
    let enc = FECEncoder()
    let s0 = Data("packet-zero-hello".utf8)
    let s1 = Data("packet-one-world-longer-payload!".utf8)
    let s2 = Data("pkt2".utf8)
    _ = enc.addSource(s0)
    _ = enc.addSource(s1)
    _ = enc.addSource(s2)
    let (metas, coded) = enc.seal(repairs: 2)
    check(
        metas[0] == RepairMeta(gen: 0, k: 3, e: 34, seed: 0, mixed: false)
            && hex(coded[0]) == "004971f5d5b10000003cf1be0f59dabe00320f6eadec9f1da3a22104526ead045c89",
        "GF(256) SplitMix64 FEC repair #0 matches Go rc.2.1 bit-for-bit"
    )
    check(
        metas[1] == RepairMeta(gen: 0, k: 3, e: 34, seed: 885_181_228, mixed: false)
            && hex(coded[1]) == "00ca85e85e095d3604573da1af654abefbfeafb5d0f3d59370be361f10b5d01fb037",
        "GF(256) SplitMix64 FEC repair #1 matches Go rc.2.1 bit-for-bit"
    )

    // Mixed SplitMix64 coefficients (used by Tail-FEC)
    let encM = FECEncoder()
    encM.mixed = true
    _ = encM.addSource(s0)
    _ = encM.addSource(s1)
    _ = encM.addSource(s2)
    let (_, codedM) = encM.seal(repairs: 2)
    check(
        hex(codedM[0]) == "00614e40f2988e821c76e2c6d7dc179bdbfdd780ca07ec6b7e60f9781280ca78a655"
            && hex(codedM[1]) == "0009c329485f6f8e80c57a35b05bfbf216c7b09256e187f469e31a127c92561243d4",
        "GF(256) genCoeffsMixed (Tail-FEC) matches Go rc.2.1 bit-for-bit"
    )

    let df = try FrameCodec.buildData(Data("hello".utf8), seq: 42, padTo: 16)
    check(hex(df) == "0100050000002a68656c6c6f00000000", "FrameCodec DATA matches Go bit-for-bit")
    let rf = FrameCodec.buildFecRepair(gen: metas[0].gen, k: metas[0].k, e: metas[0].e, seed: metas[0].seed, coded: coded[0])
    check(
        hex(rf) == "08000000000003002200000000004971f5d5b10000003cf1be0f59dabe00320f6eadec9f1da3a22104526ead045c89",
        "FrameCodec FECREPAIR matches Go rc.2.1 bit-for-bit"
    )

    let dec = FECDecoder()
    let direct = dec.addSource(gen: 0, idx: 1, payload: s1)
    let r0 = dec.addRepair(metas[0], coded: coded[0])
    let r1 = dec.addRepair(metas[1], coded: coded[1])
    let byIdx = Dictionary(uniqueKeysWithValues: r1.map { ($0.idx, $0) })
    check(
        direct.count == 1 && r0.isEmpty && r1.count == 2 && byIdx[0]?.payload == s0 && byIdx[2]?.payload == s2,
        "GF(256) Gauss-Jordan FEC recovers 2/3 dropped sources cleanly"
    )

    // ReplayWindow + ReorderBuffer
    var rw = ReplayWindow()
    check(
        rw.admit(0) == .accepted && rw.admit(0) == .duplicate && rw.admit(9000) == .accepted
            && rw.admit(872) == .tooOld && rw.admit(873) == .accepted,
        "RFC 6479 8128-counter anti-replay window"
    )
    let rb = ReorderBuffer(start: 0, maxDepth: 16, hold: .milliseconds(40))
    rb.acceptLate(.seconds(1))
    let t0: ContinuousClock.Instant = .now
    check(
        rb.push(seq: 0, payload: Data([0]), now: t0) == [Data([0])]
            && rb.push(seq: 2, payload: Data([2]), now: t0).isEmpty
            && rb.push(seq: 1, payload: Data([1]), now: t0) == [Data([1]), Data([2])]
            && rb.push(seq: 4, payload: Data([4]), now: t0).isEmpty
            && rb.flush(now: t0 + .milliseconds(45)) == [Data([4])]
            && rb.push(seq: 3, payload: Data([3]), now: t0 + .milliseconds(100)) == [Data([3])],
        "ReorderBuffer resequences, skips timed-out gaps, and admits late FEC repairs"
    )
}

private struct InteropPorts: Decodable {
    let udp_port: Int
    let lossy_port: Int
    let tls_port: Int
    let sni: String
    let tcp_echo_addr: String
    let tcp_bulk_addr: String
}

private func makeSyntheticTCPPacket(
    srcIP: UInt32,
    srcPort: UInt16,
    dstIP: UInt32,
    dstPort: UInt16,
    seq: UInt32,
    ack: UInt32,
    flags: UInt8,
    window: UInt16 = 65535,
    payload: Data = Data()
) -> Data {
    let tcpLen = 20 + payload.count
    let totalLen = 20 + tcpLen
    var buf = [UInt8](repeating: 0, count: totalLen)
    buf[0] = 0x45
    buf[2] = UInt8((totalLen >> 8) & 0xFF)
    buf[3] = UInt8(totalLen & 0xFF)
    buf[8] = 64
    buf[9] = 6
    buf[12] = UInt8((srcIP >> 24) & 0xFF)
    buf[13] = UInt8((srcIP >> 16) & 0xFF)
    buf[14] = UInt8((srcIP >> 8) & 0xFF)
    buf[15] = UInt8(srcIP & 0xFF)
    buf[16] = UInt8((dstIP >> 24) & 0xFF)
    buf[17] = UInt8((dstIP >> 16) & 0xFF)
    buf[18] = UInt8((dstIP >> 8) & 0xFF)
    buf[19] = UInt8(dstIP & 0xFF)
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
    buf[32] = 0x50
    buf[33] = flags
    buf[34] = UInt8(window >> 8)
    buf[35] = UInt8(window & 0xFF)
    if !payload.isEmpty {
        payload.copyBytes(to: &buf[40], count: payload.count)
    }
    return Data(buf)
}

private func makeFakeIPv4Packet(seq: UInt32, payloadSize: Int = 180) -> Data {
    var bytes = [UInt8](repeating: 0, count: 20 + payloadSize)
    bytes[0] = 0x45
    let totalLen = UInt16(bytes.count)
    bytes[2] = UInt8(totalLen >> 8)
    bytes[3] = UInt8(totalLen & 0xFF)
    bytes[8] = 64
    bytes[9] = 17
    bytes[12] = 10; bytes[13] = 9; bytes[14] = 0; bytes[15] = 42
    bytes[16] = 1; bytes[17] = 1; bytes[18] = 1; bytes[19] = 1
    bytes[20] = UInt8(truncatingIfNeeded: seq >> 24)
    bytes[21] = UInt8(truncatingIfNeeded: seq >> 16)
    bytes[22] = UInt8(truncatingIfNeeded: seq >> 8)
    bytes[23] = UInt8(truncatingIfNeeded: seq)
    for i in 24..<bytes.count {
        bytes[i] = UInt8(truncatingIfNeeded: Int(seq) &+ i)
    }
    return Data(bytes)
}

private func extractSeq(from pkt: Data) -> UInt32? {
    guard pkt.count >= 24 else { return nil }
    let b = pkt.startIndex
    return (UInt32(pkt[b + 20]) << 24)
        | (UInt32(pkt[b + 21]) << 16)
        | (UInt32(pkt[b + 22]) << 8)
        | UInt32(pkt[b + 23])
}

private func runLiveGoInterop() throws {
    #if os(macOS)
    print("\n=== 2. Live End-to-End Swift TsubasaEngine <-> Real Go tsubasa-stealth Server ===")
    let fileURL = URL(fileURLWithPath: #filePath)
    let repoRoot = fileURL
        .deletingLastPathComponent() // TsubasaVerify
        .deletingLastPathComponent() // Tests
        .deletingLastPathComponent() // TsubasaCore
        .deletingLastPathComponent() // Packages
        .deletingLastPathComponent() // repo root
    let tsubasaDir = repoRoot.appendingPathComponent("third_party/tsubasa")
    guard FileManager.default.fileExists(atPath: tsubasaDir.appendingPathComponent("tools/interopserver/main.go").path) else {
        print("  [SKIP] third_party/tsubasa interopserver not found")
        return
    }

    let proc = Process()
    proc.currentDirectoryURL = tsubasaDir
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    proc.arguments = ["go", "run", "./tools/interopserver", "-password", "yamabiko-test-secret", "-drop-every", "7"]
    let inPipe = Pipe()
    let outPipe = Pipe()
    let errPipe = Pipe()
    proc.standardInput = inPipe
    proc.standardOutput = outPipe
    proc.standardError = errPipe
    try proc.run()
    defer {
        try? inPipe.fileHandleForWriting.close()
        proc.terminate()
        proc.waitUntilExit()
    }

    let lineSem = DispatchSemaphore(value: 0)
    let lineBox = OSAllocatedUnfairLock<Data>(initialState: Data())
    DispatchQueue.global().async {
        var acc = Data()
        while true {
            let chunk = outPipe.fileHandleForReading.availableData
            if chunk.isEmpty { break }
            acc.append(chunk)
            if let nl = acc.firstIndex(of: 0x0A) {
                let firstLine = Data(acc[..<nl])
                lineBox.withLock { $0 = firstLine }
                lineSem.signal()
                return
            }
        }
        lineSem.signal()
    }
    guard lineSem.wait(timeout: .now() + 25.0) == .success else {
        check(false, "Go interopserver startup")
        return
    }
    let jsonLine = lineBox.withLock { $0 }
    guard !jsonLine.isEmpty else {
        let errText = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        check(false, "Go interopserver failed: \(errText)")
        return
    }
    let ports = try JSONDecoder().decode(InteropPorts.self, from: jsonLine)
    let pskHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"

    // 2A. UDP + QUIC + 4-path + FEC + HARQ
    do {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-UDP-4Path",
            server: "127.0.0.1:\(ports.udp_port)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: true,
            obfsPrefix: "quic",
            fecEnabled: true,
            fecGen: 8,
            fecMin: 2,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 80 && map.count >= 80
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<80 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 200)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 80 && sent.allSatisfy { got[$0.key] == $0.value }
        let snap = engine.telemetrySnapshot()
        check(
            exact && snap.transport == "udp+bbr" && snap.paths.count == 4 && engine.streamsAvailable,
            "UDP + QUIC obfs + 4-path + CapStream + FEC: echoed 80/80 byte-exact IPv4 packets (transport=\(snap.transport), paths=\(snap.paths.count), delivered=\(snap.stats.delivered))"
        )
    }

    // 2B. UDP + QUIC + 14% Artificial Erasure -> Swift GF(256) FEC + HARQ Recovery
    do {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<Set<UInt32>>(initialState: [])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-UDP-Lossy",
            server: "127.0.0.1:\(ports.lossy_port)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 1,
            obfsEnabled: true,
            obfsPrefix: "quic",
            fecEnabled: true,
            fecGen: 8,
            fecMin: 2,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { set -> Bool in
                let prev = set.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { set.insert(seq) }
                }
                return prev < 64 && set.count >= 64
            }
            if hit { done.signal() }
        }
        for i in UInt32(0)..<64 {
            engine.pushPackets([makeFakeIPv4Packet(seq: i, payloadSize: 180)])
            if i % 8 == 7 {
                Thread.sleep(forTimeInterval: 0.04)
            }
        }
        let ok = done.wait(timeout: .now() + 6.0) == .success
        let gotCount = recLock.withLock { $0.count }
        let snap = engine.telemetrySnapshot()
        check(
            ok && gotCount == 64 && snap.stats.recovered > 0,
            "14% packet-loss erasure proxy: recovered 64/64 (0.00% residual! FEC reconstructed \(snap.stats.recovered) pkts)"
        )
    }

    // 2C. TCP/TLS Fallback (against real Go StreamServer with TLS + SNI)
    do {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-TCP-TLS",
            server: "127.0.0.1:\(ports.tls_port)",
            pskHex: pskHex,
            transport: "tcp",
            tcpSNI: ports.sni,
            tcpInsecure: true,
            portHop: "",
            paths: 1,
            obfsEnabled: false,
            fecEnabled: false
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 40 && map.count >= 40
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<40 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 300)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 40 && sent.allSatisfy { got[$0.key] == $0.value }
        let snap = engine.telemetrySnapshot()
        check(
            exact && snap.transport == "tcp/tls",
            "TCP/TLS StreamServer fallback: echoed 40/40 byte-exact IPv4 packets over TLS (sni=\(ports.sni))"
        )
    }

    // 2D. Full-Stack Idle Quiescence & Zero-Latency Wakeup (Swift 2.1 <-> Patched Go Server)
    do {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<Set<UInt32>>(initialState: [])
        let phase1Done = DispatchSemaphore(value: 0)
        let phase2Done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-UDP-IdleQuiesce",
            server: "127.0.0.1:\(ports.udp_port)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: true,
            obfsPrefix: "quic",
            fecEnabled: true,
            fecGen: 16,
            fecMin: 1,
            fecMax: 4,
            fecHARQ: true,
            reorder: true,
            keepalive: "15s"
        )
        try engine.start(config: cfg) { pkts in
            let (hit1, hit2) = recLock.withLock { set -> (Bool, Bool) in
                let prev = set.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { set.insert(seq) }
                }
                return (prev < 20 && set.count >= 20, prev < 36 && set.count >= 36)
            }
            if hit1 { phase1Done.signal() }
            if hit2 { phase2Done.signal() }
        }
        for i in UInt32(0)..<20 {
            engine.pushPackets([makeFakeIPv4Packet(seq: i, payloadSize: 180)])
        }
        let ok1 = phase1Done.wait(timeout: .now() + 4.0) == .success

        // Wait 7.0s so both Swift client (5.5s) and Go server (5.0s) settle into idle quiescence.
        Thread.sleep(forTimeInterval: 7.0)
        let snapBefore = engine.telemetrySnapshot()
        let sentBefore = snapBefore.paths.reduce(UInt64(0)) { $0 + $1.sent }
        let recvBefore = snapBefore.paths.reduce(UInt64(0)) { $0 + $1.received }

        // Observe 8.0s of silence (effective keepalive = 20s on macOS -> expect 0..1 packet total!).
        Thread.sleep(forTimeInterval: 8.0)
        let snapAfter = engine.telemetrySnapshot()
        let sentAfter = snapAfter.paths.reduce(UInt64(0)) { $0 + $1.sent }
        let recvAfter = snapAfter.paths.reduce(UInt64(0)) { $0 + $1.received }
        let deltaSent = sentAfter &- sentBefore
        let deltaRecv = recvAfter &- recvBefore

        // Wake up from 0 Hz idle gear immediately with 16 new packets.
        let wakeT0 = ContinuousClock.now
        for i in UInt32(20)..<36 {
            engine.pushPackets([makeFakeIPv4Packet(seq: i, payloadSize: 180)])
        }
        let ok2 = phase2Done.wait(timeout: .now() + 3.0) == .success
        let wakeMs = elapsedMs(since: wakeT0)

        check(
            ok1 && deltaSent <= 1 && deltaRecv <= 1 && ok2,
            "Idle quiescence (8s window): tx=\(deltaSent) pkt, rx=\(deltaRecv) pkt (<=1 each!), instant wake 16/16 echoed in \(wakeMs)ms"
        )
    }

    // 2E. Native Swift Streams (BBR + Tail-FEC) <-> Real Go rc.2.1 `-streams` over 14% Loss Proxy!
    if !ports.tcp_echo_addr.isEmpty && !ports.tcp_bulk_addr.isEmpty {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let cfg = TunnelConfig(
            name: "Go-Streams-Lossy",
            server: "127.0.0.1:\(ports.lossy_port)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 1,
            obfsEnabled: true,
            obfsPrefix: "quic",
            fecEnabled: true,
            fecGen: 8,
            fecMin: 2,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { _ in }
        check(engine.streamsAvailable, "Streams CapStream negotiated against Go rc.2.1 lossy proxy")

        // 2E-1: 1-RTT Stream echo
        let echoStream = try engine.openStream(addr: ports.tcp_echo_addr)
        let msg = Data("hello-tsubasa-rc21-streams-over-14pct-loss!".utf8)
        try echoStream.write(msg)
        echoStream.closeWrite()
        var echoed = Data()
        while true {
            let chunk = try echoStream.read(maxBytes: 4096, timeoutSeconds: 5.0)
            if chunk.isEmpty { break }
            echoed.append(chunk)
        }
        echoStream.close()
        check(echoed == msg, "Streams 1-RTT echo over 14% loss: byte-exact (\(echoed.count) B)")

        // 2E-2: 2 MiB bulk download through Go rc.2.1 BBR + Tail-FEC under 14% packet loss!
        let bulkSize = 2 * 1024 * 1024
        let bulkStream = try engine.openStream(addr: ports.tcp_bulk_addr)
        var sizeHdr = [UInt8](repeating: 0, count: 4)
        sizeHdr[0] = UInt8((bulkSize >> 24) & 0xFF)
        sizeHdr[1] = UInt8((bulkSize >> 16) & 0xFF)
        sizeHdr[2] = UInt8((bulkSize >> 8) & 0xFF)
        sizeHdr[3] = UInt8(bulkSize & 0xFF)
        let t0 = ContinuousClock.now
        try bulkStream.write(Data(sizeHdr))
        bulkStream.closeWrite()
        var received = Data()
        received.reserveCapacity(bulkSize)
        while received.count < bulkSize {
            let chunk = try bulkStream.read(maxBytes: 65536, timeoutSeconds: 10.0)
            if chunk.isEmpty { break }
            received.append(chunk)
        }
        let bulkMs = max(1, elapsedMs(since: t0))
        bulkStream.close()

        var byteExact = (received.count == bulkSize)
        if byteExact {
            received.withUnsafeBytes { raw in
                guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    byteExact = false
                    return
                }
                for i in 0..<bulkSize {
                    if p[i] != UInt8((i &* 31 &+ 17) & 0xFF) {
                        byteExact = false
                        break
                    }
                }
            }
        }
        let st = engine.streamStats()
        let mbps = (Double(received.count) * 8.0) / (Double(bulkMs) * 1000.0)
        check(
            byteExact,
            String(format: "Streams 2 MiB bulk download over 14%% loss: %d/%d B byte-exact in %dms (%.1f Mbps, rebuilt=%llu, lost=%llu)", received.count, bulkSize, bulkMs, mbps, st?.tailRebuilt ?? 0, st?.lost ?? 0)
        )
    }

    // 2F. LocalTCPBridge Raw IPv4 TCP -> TsubasaStream -> Real Go rc.2.1 `-streams` Echo Server!
    if !ports.tcp_echo_addr.isEmpty {
        let parts = ports.tcp_echo_addr.split(separator: ":")
        if parts.count == 2,
           let dstIP = SplitRules.parseIPv4HostOrder(String(parts[0])),
           let dstPort = UInt16(parts[1])
        {
            let engine = TsubasaEngine()
            defer { engine.stop() }
            let srcIP: UInt32 = 0x0A09_002A // 10.9.0.42
            let srcPort: UInt16 = 54321
            let clientISN: UInt32 = 1000

            struct BridgeState {
                var synAckSeq: UInt32?
                var receivedPayload = Data()
                var sawFin = false
            }
            let bLock = OSAllocatedUnfairLock(initialState: BridgeState())
            let synSem = DispatchSemaphore(value: 0)
            let dataSem = DispatchSemaphore(value: 0)
            let expectedPayload = Data("LocalTCPBridge-TUN-to-BBR-Stream-100%-Native-Swift!".utf8)

            let cfg = TunnelConfig(
                name: "Go-TCPBridge",
                server: "127.0.0.1:\(ports.udp_port)",
                pskHex: pskHex,
                transport: "udp",
                portHop: "",
                paths: 2,
                obfsEnabled: true,
                obfsPrefix: "quic",
                fecEnabled: true,
                fecGen: 8,
                fecMin: 1,
                fecMax: 4,
                fecHARQ: true,
                reorder: true
            )
            try engine.start(config: cfg) { pkts in
                for pkt in pkts {
                    guard pkt.count >= 40, (pkt[pkt.startIndex] >> 4) == 4, pkt[pkt.startIndex + 9] == 6 else { continue }
                    let ihl = Int(pkt[pkt.startIndex] & 0x0F) * 4
                    let tcpHdr = Int((pkt[pkt.startIndex + ihl + 12] >> 4) & 0x0F) * 4
                    let flags = pkt[pkt.startIndex + ihl + 13]
                    let seq = (UInt32(pkt[pkt.startIndex + ihl + 4]) << 24)
                        | (UInt32(pkt[pkt.startIndex + ihl + 5]) << 16)
                        | (UInt32(pkt[pkt.startIndex + ihl + 6]) << 8)
                        | UInt32(pkt[pkt.startIndex + ihl + 7])
                    let ipTotal = Int((UInt16(pkt[pkt.startIndex + 2]) << 8) | UInt16(pkt[pkt.startIndex + 3]))
                    let payOff = ihl + tcpHdr
                    let payload = (ipTotal > payOff) ? Data(pkt[(pkt.startIndex + payOff)..<(pkt.startIndex + ipTotal)]) : Data()

                    let (sigSyn, sigData) = bLock.withLock { st -> (Bool, Bool) in
                        var s1 = false
                        var s2 = false
                        if (flags & 0x12) == 0x12 && st.synAckSeq == nil {
                            st.synAckSeq = seq
                            s1 = true
                        }
                        if !payload.isEmpty {
                            let prev = st.receivedPayload.count
                            st.receivedPayload.append(payload)
                            if prev < expectedPayload.count && st.receivedPayload.count >= expectedPayload.count {
                                s2 = true
                            }
                        }
                        if (flags & 0x01) != 0 {
                            st.sawFin = true
                        }
                        return (s1, s2)
                    }
                    if sigSyn { synSem.signal() }
                    if sigData { dataSem.signal() }
                }
            }

            // 1. Send SYN into engine.pushPackets (intercepted by LocalTCPBridge -> opens TsubasaStream!)
            engine.pushPackets([makeSyntheticTCPPacket(
                srcIP: srcIP, srcPort: srcPort, dstIP: dstIP, dstPort: dstPort,
                seq: clientISN, ack: 0, flags: 0x02
            )])
            let gotSynAck = synSem.wait(timeout: .now() + 3.0) == .success
            let srvSeq = bLock.withLock { $0.synAckSeq } ?? 0

            // 2. Send ACK + PSH(expectedPayload) + FIN
            if gotSynAck {
                engine.pushPackets([makeSyntheticTCPPacket(
                    srcIP: srcIP, srcPort: srcPort, dstIP: dstIP, dstPort: dstPort,
                    seq: clientISN &+ 1, ack: srvSeq &+ 1, flags: 0x19, payload: expectedPayload
                )])
            }
            let gotEcho = gotSynAck && (dataSem.wait(timeout: .now() + 5.0) == .success)
            let gotPayload = bLock.withLock { $0.receivedPayload }
            check(
                gotSynAck && gotEcho && gotPayload == expectedPayload,
                "LocalTCPBridge (TUN IPv4 TCP -> TsubasaStream -> Go rc.2.1): SYN-ACK + byte-exact echo (\(gotPayload.count) B)"
            )
        }
    }
    #endif
}

func runHighThroughputStress() throws {
    print("\n=== 3. High-Throughput Speedtest & Memory Ceiling Stress (25,000 pkts / 10% loss) ===")
    let totalPkts = 25_000
    let pktSize = 1200
    let maxDecBytes = 4 * 1024 * 1024

    let enc = FECEncoder()
    enc.setRetention(gens: 256, maxBytes: 2 * 1024 * 1024, maxAge: .milliseconds(800))
    let dec = FECDecoder(maxGens: 256, maxBytes: maxDecBytes)
    dec.setRetention(maxGens: 256, maxAge: .milliseconds(400), maxBytes: maxDecBytes)

    let t0 = ContinuousClock.now
    var delivered = 0
    var reconstructed = 0
    var peakHeldBytes = 0
    let payloadTemplate = Data(repeating: 0x5A, count: pktSize)

    for i in 0..<totalPkts {
        let (gen, idx) = enc.addSource(payloadTemplate)
        // Drop 1 out of every 10 source packets deterministically (10% loss).
        if i % 10 != 3 {
            let syms = dec.addSource(gen: gen, idx: idx, payload: payloadTemplate)
            for s in syms {
                delivered += 1
                if s.reconstructed { reconstructed += 1 }
            }
        }
        if enc.pending >= 16 {
            let (metas, coded) = enc.seal(repairs: 3)
            for (m, c) in zip(metas, coded) {
                let syms = dec.addRepair(m, coded: c)
                for s in syms {
                    delivered += 1
                    if s.reconstructed { reconstructed += 1 }
                }
            }
        }
        let held = dec.currentHeldBytes
        if held > peakHeldBytes { peakHeldBytes = held }
    }
    let (tailM, tailC) = enc.seal(repairs: 3)
    for (m, c) in zip(tailM, tailC) {
        for s in dec.addRepair(m, coded: c) {
            delivered += 1
            if s.reconstructed { reconstructed += 1 }
        }
    }

    let elapsed = ContinuousClock.now - t0
    let (secs, attos) = elapsed.components
    let elapsedSec = Double(secs) + Double(attos) * 1e-18
    let mbps = (Double(totalPkts * pktSize) * 8.0) / (max(elapsedSec, 0.001) * 1_000_000.0)
    let peakKB = peakHeldBytes / 1024

    check(
        delivered == totalPkts && reconstructed == totalPkts / 10,
        String(format: "FEC stress 25k pkts (10%% loss): %d/%d delivered (%d reconstructed), %.0f Mbps (%.2fs)", delivered, totalPkts, reconstructed, mbps, elapsedSec)
    )
    check(
        peakHeldBytes <= maxDecBytes + 65536,
        "FECDecoder peak held bytes strictly capped: \(peakKB) KiB <= \(maxDecBytes / 1024) KiB"
    )
    check(
        elapsedSec < 3.0,
        String(format: "Zero O(N^2) slowdown across 25k pkts (%.2fs < 3.0s)", elapsedSec)
    )

    // 3B. Worst-case 50% unrecoverable loss storm: verify FECDecoder strictly enforces 4 MiB byte cap!
    let stormDec = FECDecoder(maxGens: 2048, maxBytes: maxDecBytes)
    stormDec.setRetention(maxGens: 2048, maxAge: .seconds(10), maxBytes: maxDecBytes)
    var stormPeak = 0
    for g in UInt32(0)..<800 {
        for idx in 0..<8 {
            _ = stormDec.addSource(gen: g, idx: idx, payload: payloadTemplate)
        }
        if stormDec.currentHeldBytes > stormPeak {
            stormPeak = stormDec.currentHeldBytes
        }
    }
    check(
        stormPeak <= maxDecBytes + 65536 && stormDec.currentHeldBytes <= maxDecBytes,
        "Unrecoverable loss storm strictly capped: peak=\(stormPeak / 1024) KiB, final=\(stormDec.currentHeldBytes / 1024) KiB <= 4096 KiB"
    )

    // 3C. Regression test for Swift OSAllocatedUnfairLock closure reabstraction thunk stack overflow:
    // Run 50,000 callback fetches & invocations on a 512 KiB GCD worker queue + teardown.
    struct TestDeliverBox: Sendable {
        var callback: (@Sendable ([Data]) -> Void)?
    }
    let gcdQueue = DispatchQueue(label: "tsubasa.verify.gcd-stack-test", qos: .userInitiated)
    let boxLock = OSAllocatedUnfairLock(initialState: TestDeliverBox())
    let countLock = OSAllocatedUnfairLock<Int>(initialState: 0)
    boxLock.withLock {
        $0.callback = { pkts in
            countLock.withLock { $0 += pkts.count }
        }
    }
    let gcdDone = DispatchSemaphore(value: 0)
    let samplePkt = [Data([0x45, 0x00, 0x00, 0x14])]
    gcdQueue.async {
        for _ in 0..<50_000 {
            if let cb = boxLock.withLock({ $0.callback }) {
                cb(samplePkt)
            }
        }
        boxLock.withLock { $0.callback = nil }
        gcdDone.signal()
    }
    let gcdOK = gcdDone.wait(timeout: .now() + 5.0) == .success
    let delivered50k = countLock.withLock { $0 }
    check(
        gcdOK && delivered50k == 50_000,
        "50,000 GCD 512KiB-stack callback deliveries + teardown (zero thunk recursion / SIGBUS)"
    )
}

func runV228DataplaneChecks() throws {
    print("\n=== 4. v2.2.8 Dataplane Fixes (LocalTCPBridge <=32/TS/SACK/NewReno + Single-Lock Stream Read) ===")
    check(TsubasaEngine.engineVersion == "2.2.8-swift", "TsubasaEngine.engineVersion == 2.2.8-swift (\(TsubasaEngine.engineVersion))")

    func appendUvarint(_ out: inout [UInt8], _ value: UInt64) {
        var v = value
        while v >= 0x80 {
            out.append(UInt8(v & 0x7F) | 0x80)
            v >>= 7
        }
        out.append(UInt8(v))
    }

    // 4A. Verify LocalTCPBridge <=32 utun batch cap, Timestamps, SACK, NewReno, and single-lock readChunkAndState
    do {
        func buildTCP(
            srcIP: UInt32, srcPort: UInt16, dstIP: UInt32, dstPort: UInt16,
            seq: UInt32, ack: UInt32, flags: UInt8, window: UInt16,
            options: [UInt8] = [], payload: Data = Data()
        ) -> Data {
            let optPad = (options.count + 3) & ~3
            let tcpHdr = 20 + optPad
            let total = 20 + tcpHdr + payload.count
            var b = [UInt8](repeating: 0, count: total)
            b[0] = 0x45
            b[2] = UInt8((total >> 8) & 0xFF); b[3] = UInt8(total & 0xFF)
            b[8] = 64; b[9] = 6
            b[12] = UInt8((srcIP >> 24) & 0xFF); b[13] = UInt8((srcIP >> 16) & 0xFF)
            b[14] = UInt8((srcIP >> 8) & 0xFF); b[15] = UInt8(srcIP & 0xFF)
            b[16] = UInt8((dstIP >> 24) & 0xFF); b[17] = UInt8((dstIP >> 16) & 0xFF)
            b[18] = UInt8((dstIP >> 8) & 0xFF); b[19] = UInt8(dstIP & 0xFF)
            b[20] = UInt8(srcPort >> 8); b[21] = UInt8(srcPort & 0xFF)
            b[22] = UInt8(dstPort >> 8); b[23] = UInt8(dstPort & 0xFF)
            b[24] = UInt8((seq >> 24) & 0xFF); b[25] = UInt8((seq >> 16) & 0xFF)
            b[26] = UInt8((seq >> 8) & 0xFF); b[27] = UInt8(seq & 0xFF)
            b[28] = UInt8((ack >> 24) & 0xFF); b[29] = UInt8((ack >> 16) & 0xFF)
            b[30] = UInt8((ack >> 8) & 0xFF); b[31] = UInt8(ack & 0xFF)
            b[32] = UInt8((tcpHdr / 4) << 4)
            b[33] = flags
            b[34] = UInt8(window >> 8); b[35] = UInt8(window & 0xFF)
            for i in 0..<options.count { b[40 + i] = options[i] }
            if !payload.isEmpty { payload.copyBytes(to: &b[20 + tcpHdr], count: payload.count) }
            return Data(b)
        }

        struct Info: Sendable {
            let seq: UInt32
            let flags: UInt8
            let totalLen: Int
            let payloadLen: Int
            let sackPerm: Bool
            let tsVal: UInt32?
            let tsEcr: UInt32?
        }

        let inspect: @Sendable (Data) -> Info = { pkt in
            let ihl = Int(pkt[0] & 0x0F) * 4
            let total = Int((UInt16(pkt[2]) << 8) | UInt16(pkt[3]))
            let tcpHdr = Int((pkt[ihl + 12] >> 4) & 0x0F) * 4
            let seq = (UInt32(pkt[ihl + 4]) << 24) | (UInt32(pkt[ihl + 5]) << 16) | (UInt32(pkt[ihl + 6]) << 8) | UInt32(pkt[ihl + 7])
            let flags = pkt[ihl + 13]
            var sackPerm = false
            var tsVal: UInt32?
            var tsEcr: UInt32?
            var oi = ihl + 20
            let end = ihl + tcpHdr
            while oi < end {
                let k = pkt[oi]
                if k == 0 { break }
                if k == 1 { oi += 1; continue }
                let len = Int(pkt[oi + 1])
                if k == 4 && len == 2 { sackPerm = true }
                if k == 8 && len == 10 {
                    tsVal = (UInt32(pkt[oi + 2]) << 24) | (UInt32(pkt[oi + 3]) << 16) | (UInt32(pkt[oi + 4]) << 8) | UInt32(pkt[oi + 5])
                    tsEcr = (UInt32(pkt[oi + 6]) << 24) | (UInt32(pkt[oi + 7]) << 16) | (UInt32(pkt[oi + 8]) << 8) | UInt32(pkt[oi + 9])
                }
                oi += max(1, len)
            }
            return Info(seq: seq, flags: flags, totalLen: total, payloadLen: total - ihl - tcpHdr, sackPerm: sackPerm, tsVal: tsVal, tsEcr: tsEcr)
        }

        // Feed real StreamConn packet framing into a local StreamConn to pump 100 KiB into LocalTCPBridge
        let sc = StreamConn(config: StreamConfig(send: { _ in true }, maxPacket: { 1280 }, initialMSS: 1200))
        defer { sc.close() }
        let delivered = OSAllocatedUnfairLock<([Info], Int)>(initialState: ([], 0))
        let rxSem = DispatchSemaphore(value: 0)
        let bridge = LocalTCPBridge(
            tunMTU: 1280,
            openStream: { addr in try sc.open(addr: addr) },
            deliverToTUN: { batch in
                let parsed = batch.map(inspect)
                delivered.withLock { st in
                    st.0.append(contentsOf: parsed)
                    if batch.count > st.1 { st.1 = batch.count }
                }
                rxSem.signal()
            }
        )
        defer { bridge.stop() }

        let srcIP: UInt32 = 0x0A09_002A
        let dstIP: UInt32 = 0x0101_0101
        let clientTS: UInt32 = 0x1122_3344
        let synOpts: [UInt8] = [
            2, 4, 0x04, 0xD8,
            4, 2,
            8, 10, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0,
            1, 3, 3, 7,
        ]
        _ = bridge.interceptOutbound([buildTCP(srcIP: srcIP, srcPort: 50002, dstIP: dstIP, dstPort: 443, seq: 1000, ack: 0, flags: 0x02, window: 65535, options: synOpts)], allowNewStreams: true)
        _ = rxSem.wait(timeout: .now() + 2.0)
        let synAck = delivered.withLock { $0.0.first }
        check(
            synAck != nil && (synAck!.flags & 0x12) == 0x12 && synAck!.sackPerm && synAck!.tsVal != nil && synAck!.tsEcr == clientTS,
            "LocalTCPBridge SYN-ACK negotiates SACK Permitted (Kind 4) + RFC 7323 Timestamps (Kind 8, TSecr echo)"
        )

        if let sa = synAck {
            let ackOpts: [UInt8] = [1, 1, 8, 10, 0x11, 0x22, 0x33, 0x55, 0, 0, 0, 1]
            _ = bridge.interceptOutbound([buildTCP(srcIP: srcIP, srcPort: 50002, dstIP: dstIP, dstPort: 443, seq: 1001, ack: sa.seq &+ 1, flags: 0x10, window: 4096, options: ackOpts)], allowNewStreams: true)
            Thread.sleep(forTimeInterval: 0.02)

            // Inject 100 STREAM packets (100 KiB total) directly into StreamConn (stream id=1)
            var streamPkts: [Data] = []
            for i in 0..<100 {
                var pkt: [UInt8] = []
                appendUvarint(&pkt, UInt64(i + 1))
                pkt.append(0x01) // fStream
                pkt.append(0x00) // flags = 0
                appendUvarint(&pkt, 1) // stream id = 1
                appendUvarint(&pkt, UInt64(i * 1024))
                appendUvarint(&pkt, 1024)
                pkt.append(contentsOf: [UInt8](repeating: 0x5A, count: 1024))
                streamPkts.append(Data(pkt))
            }
            sc.receiveBatch(streamPkts)

            let deadline = Date().addingTimeInterval(2.0)
            while Date() < deadline {
                let n = delivered.withLock { $0.0.filter { $0.payloadLen > 0 }.count }
                if n >= 80 { break }
                Thread.sleep(forTimeInterval: 0.01)
            }
            let (pkts, maxB) = delivered.withLock { $0 }
            let dataPkts = pkts.filter { $0.payloadLen > 0 }
            let allMTUOK = dataPkts.allSatisfy { $0.totalLen <= 1280 && $0.tsVal != nil && $0.tsEcr == 0x1122_3355 }
            check(dataPkts.count >= 80 && maxB <= 32, "LocalTCPBridge hard-caps utun bursts: delivered \(dataPkts.count) segs with maxBatch=\(maxB) <= 32")
            check(allMTUOK, "All LocalTCPBridge data segments carry Timestamps echo and stay <= tunMTU (1280 B)")

            // Verify SACK + NewReno continuous burst recovery (<25ms for 3 dropped segments)
            if dataPkts.count >= 10 {
                let seg1 = dataPkts[1], seg2 = dataPkts[2], seg3 = dataPkts[3]
                let sL = dataPkts[4].seq
                let sR = dataPkts[7].seq &+ UInt32(dataPkts[7].payloadLen)
                let sackOpt: [UInt8] = [
                    1, 1, 5, 10,
                    UInt8((sL >> 24) & 0xFF), UInt8((sL >> 16) & 0xFF), UInt8((sL >> 8) & 0xFF), UInt8(sL & 0xFF),
                    UInt8((sR >> 24) & 0xFF), UInt8((sR >> 16) & 0xFF), UInt8((sR >> 8) & 0xFF), UInt8(sR & 0xFF),
                ]
                Thread.sleep(forTimeInterval: 0.01)
                let beforeIdx = delivered.withLock { $0.0.count }
                let dAck = buildTCP(srcIP: srcIP, srcPort: 50002, dstIP: dstIP, dstPort: 443, seq: 1001, ack: seg1.seq, flags: 0x10, window: 4096, options: sackOpt)
                _ = bridge.interceptOutbound([dAck, dAck, dAck, dAck], allowNewStreams: true)
                Thread.sleep(forTimeInterval: 0.025)
                let retx = Set(delivered.withLock { Array($0.0.dropFirst(beforeIdx)) }.map(\.seq))
                check(
                    retx.contains(seg1.seq) && retx.contains(seg2.seq) && retx.contains(seg3.seq),
                    "LocalTCPBridge SACK continuous recovery immediately retransmits 3 dropped segments in <25ms"
                )

                // NewReno Partial ACK without SACK blocks
                let beforePartial = delivered.withLock { $0.0.count }
                let pAck = buildTCP(srcIP: srcIP, srcPort: 50002, dstIP: dstIP, dstPort: 443, seq: 1001, ack: seg2.seq, flags: 0x10, window: 4096)
                _ = bridge.interceptOutbound([pAck], allowNewStreams: true)
                Thread.sleep(forTimeInterval: 0.02)
                let pRetx = Set(delivered.withLock { Array($0.0.dropFirst(beforePartial)) }.map(\.seq))
                check(pRetx.contains(seg2.seq), "LocalTCPBridge NewReno Partial ACK immediately retransmits next lost segment")
            }
        }
    }

    // 4B. Verify mid-batch ACK flush on large 64-pkt inbound burst + OOO duplicate dedup
    do {
        let ackCount = OSAllocatedUnfairLock<Int>(initialState: 0)
        let scBurst = StreamConn(config: StreamConfig(
            send: { _ in
                ackCount.withLock { $0 += 1 }
                return true
            },
            maxPacket: { 1280 },
            initialMSS: 1200
        ))
        defer { scBurst.close() }
        let bs = try scBurst.open(addr: "1.1.1.1:443")
        Thread.sleep(forTimeInterval: 0.02)
        ackCount.withLock { $0 = 0 }

        // Feed 64 packets in one batch: 10 duplicate OOO packets + 54 contiguous packets
        var burst: [Data] = []
        for d in 0..<10 {
            var pkt: [UInt8] = []
            appendUvarint(&pkt, UInt64(d + 1))
            pkt.append(0x01); pkt.append(0x00)
            appendUvarint(&pkt, 1)
            appendUvarint(&pkt, 50_000) // exact duplicate OOO offset 10x
            appendUvarint(&pkt, 1024)
            pkt.append(contentsOf: [UInt8](repeating: 0x33, count: 1024))
            burst.append(Data(pkt))
        }
        for i in 0..<54 {
            var pkt: [UInt8] = []
            appendUvarint(&pkt, UInt64(11 + i))
            pkt.append(0x01); pkt.append(0x00)
            appendUvarint(&pkt, 1)
            appendUvarint(&pkt, UInt64(i * 1024))
            appendUvarint(&pkt, 1024)
            pkt.append(contentsOf: [UInt8](repeating: 0x44, count: 1024))
            burst.append(Data(pkt))
        }
        scBurst.receiveBatch(burst)
        Thread.sleep(forTimeInterval: 0.04)
        let emittedAcks = ackCount.withLock { $0 }
        let readSnap = bs.readChunkAndState(maxBytes: 65536)
        let gotBytes: Int
        if case .data(let d) = readSnap.result { gotBytes = d.count } else { gotBytes = 0 }
        check(emittedAcks >= 3, "StreamConn emits mid-batch ACKs on 64-pkt burst (acks=\(emittedAcks) >= 3)")
        check(gotBytes == 54 * 1024, "StreamConn OOO dedup + in-order delivery exact (\(gotBytes) == \(54 * 1024) B)")
    }
}

do {
    try runGoldenVectors()
    try runLiveGoInterop()
    try runHighThroughputStress()
    try runV228DataplaneChecks()
    if failures > 0 {
        fputs("\nFAILED: \(failures) check(s) failed\n", stderr)
        exit(1)
    }
    print("\nALL CHECKS PASSED!")
} catch {
    fputs("FATAL ERROR: \(error)\n", stderr)
    exit(1)
}
