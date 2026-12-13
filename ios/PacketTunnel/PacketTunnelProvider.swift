import Foundation
import NetworkExtension

private let activeProviderLock = NSLock()
private weak var activeTunnelProvider: PacketTunnelProvider?

// Pre-allocated AF_INET protocol tokens so batched packetFlow.writePackets does zero NSNumber allocs.
private let cachedIPv4Protocols: [NSNumber] = Array(repeating: NSNumber(value: AF_INET), count: 128)

private func cDeliverBatch(_ data: UnsafeRawPointer?, _ length: Int32) {
    // CRITICAL on iOS: cDeliverBatch runs on a long-lived Go runtime pthread with NO
    // NSRunLoop! Without an explicit autoreleasepool, every NSData/NSArray bridged into
    // NEPacketTunnelFlow.writePackets leaks until iOS Jetsam SIGKILLs the extension at 50 MiB!
    autoreleasepool {
        guard let data = data, length > 2 else { return }
        activeProviderLock.lock()
        let provider = activeTunnelProvider
        activeProviderLock.unlock()
        guard let provider = provider else { return }

        let total = Int(length)
        let bytes = data.assumingMemoryBound(to: UInt8.self)

        var packets: [Data] = []
        packets.reserveCapacity(16)
        var off = 0
        while off + 2 <= total {
            let lo = Int(bytes[off])
            let hi = Int(bytes[off + 1])
            let pktLen = lo | (hi << 8)
            off += 2
            if pktLen <= 0 || off + pktLen > total {
                break
            }
            packets.append(Data(bytes: bytes.advanced(by: off), count: pktLen))
            off += pktLen
        }

        let count = packets.count
        guard count > 0 else { return }
        if count <= cachedIPv4Protocols.count {
            provider.packetFlow.writePackets(packets, withProtocols: Array(cachedIPv4Protocols.prefix(count)))
        } else {
            let protos = Array(repeating: NSNumber(value: AF_INET), count: count)
            provider.packetFlow.writePackets(packets, withProtocols: protos)
        }
    }
}

private func cLogLine(_ msg: UnsafePointer<CChar>?) {
    autoreleasepool {
        guard let msg = msg else { return }
        NSLog("[Yamabiko] %@", String(cString: msg))
    }
}

@objc(PacketTunnelProvider)
public final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let tunnelQueue = DispatchQueue(label: "com.theslugger.yamabiko.tunnel", qos: .userInitiated)
    private var isStopping = false
    private var uploadScratch = Data(capacity: 65536)

    public override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let configJSON = proto.providerConfiguration?["config"] as? String,
              !configJSON.isEmpty else {
            completionHandler(makeError(code: 1001, message: "Missing tsubasa tunnel configuration"))
            return
        }

        let parsed = parseConfig(configJSON)
        guard !parsed.serverIP.isEmpty else {
            completionHandler(makeError(code: 1003, message: "Missing server address in tunnel configuration"))
            return
        }
        let settings = buildNetworkSettings(parsed)
        NSLog("[Yamabiko] startTunnel server=%@ tun=%@ mtu=%d", parsed.serverIP, parsed.tunIP, parsed.mtu)

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                NSLog("[Yamabiko] setTunnelNetworkSettings error: %@", error.localizedDescription)
                completionHandler(error)
                return
            }

            activeProviderLock.lock()
            activeTunnelProvider = self
            activeProviderLock.unlock()
            self.isStopping = false

            self.tunnelQueue.async {
                let errPtr = configJSON.withCString { cStr in
                    TsubasaStart(UnsafeMutablePointer(mutating: cStr), cDeliverBatch, cLogLine)
                }
                if let errPtr = errPtr {
                    let msg = String(cString: errPtr)
                    TsubasaFreeString(errPtr)
                    NSLog("[Yamabiko] TsubasaStart failed: %@", msg)
                    activeProviderLock.lock()
                    if activeTunnelProvider === self { activeTunnelProvider = nil }
                    activeProviderLock.unlock()
                    completionHandler(self.makeError(code: 1002, message: msg))
                    return
                }
                self.startReadingPackets()
                completionHandler(nil)
            }
        }
    }

    public override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        NSLog("[Yamabiko] stopTunnel reason=%ld", reason.rawValue)
        isStopping = true
        activeProviderLock.lock()
        if activeTunnelProvider === self { activeTunnelProvider = nil }
        activeProviderLock.unlock()

        tunnelQueue.async {
            TsubasaStop()
            completionHandler()
        }
    }

    public override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let completionHandler = completionHandler else { return }
        tunnelQueue.async {
            guard let ptr = TsubasaStatusJSON() else {
                completionHandler(nil)
                return
            }
            let str = String(cString: ptr)
            TsubasaFreeString(ptr)
            completionHandler(Data(str.utf8))
        }
    }

    private func startReadingPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self = self, !self.isStopping else { return }
            autoreleasepool {
                // Pack all AF_INET packets from this callback into one flat length-prefixed buffer
                // so we pay only a single CGO transition per readPackets burst.
                self.uploadScratch.removeAll(keepingCapacity: true)
                for i in 0..<packets.count {
                    if protocols[i].int32Value == AF_INET {
                        let pkt = packets[i]
                        let n = pkt.count
                        if n > 0 && n <= 4096 {
                            self.uploadScratch.append(UInt8(n & 0xff))
                            self.uploadScratch.append(UInt8((n >> 8) & 0xff))
                            self.uploadScratch.append(pkt)
                        }
                    }
                }
                if !self.uploadScratch.isEmpty {
                    self.uploadScratch.withUnsafeBytes { rawBuf in
                        if let base = rawBuf.baseAddress {
                            TsubasaPushBatch(UnsafeMutableRawPointer(mutating: base), Int32(rawBuf.count))
                        }
                    }
                }
            }
            self.startReadingPackets()
        }
    }

    private struct ParsedNetConfig {
        var serverIP: String = ""
        var tunIP: String = "10.9.0.42"
        var tunMask: String = "255.255.255.0"
        var tunNetwork: String = "10.9.0.0"
        var mtu: Int = 1280
        var dns: [String] = ["1.1.1.1", "8.8.8.8"]
    }

    private func parseConfig(_ raw: String) -> ParsedNetConfig {
        var cfg = ParsedNetConfig()
        guard let data = raw.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return cfg
        }
        if let server = obj["server"] as? String {
            let host = server.components(separatedBy: ":").first ?? server
            if !host.isEmpty { cfg.serverIP = host }
        }
        if let tunAddr = obj["tun_addr"] as? String {
            let parts = tunAddr.components(separatedBy: "/")
            if let ip = parts.first, !ip.isEmpty { cfg.tunIP = ip }
            if parts.count == 2, let prefixLen = Int(parts[1]) {
                cfg.tunMask = prefixToSubnetMask(prefixLen)
            }
            cfg.tunNetwork = networkAddress(ip: cfg.tunIP, mask: cfg.tunMask)
        }
        if let mtu = obj["tun_mtu"] as? Int, mtu >= 1200 && mtu <= 1500 {
            cfg.mtu = mtu
        }
        if let dns = obj["dns"] as? [String], !dns.isEmpty {
            cfg.dns = dns
        }
        return cfg
    }

    private func buildNetworkSettings(_ cfg: ParsedNetConfig) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: cfg.serverIP)
        settings.mtu = NSNumber(value: cfg.mtu)

        let ipv4 = NEIPv4Settings(addresses: [cfg.tunIP], subnetMasks: [cfg.tunMask])
        ipv4.includedRoutes = [
            NEIPv4Route.default(),
            NEIPv4Route(destinationAddress: cfg.tunNetwork, subnetMask: cfg.tunMask),
        ]

        // Keep LAN, loopback, link-local, and the VPS endpoint outside the tunnel to avoid routing loops.
        var excluded: [NEIPv4Route] = [
            NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
        ]
        if isIPv4Literal(cfg.serverIP) {
            excluded.append(NEIPv4Route(destinationAddress: cfg.serverIP, subnetMask: "255.255.255.255"))
        }
        ipv4.excludedRoutes = excluded
        settings.ipv4Settings = ipv4

        let dns = NEDNSSettings(servers: cfg.dns)
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        return settings
    }

    private func prefixToSubnetMask(_ prefix: Int) -> String {
        let p = max(0, min(32, prefix))
        let mask: UInt32 = p == 0 ? 0 : (~UInt32(0) << UInt32(32 - p))
        return "\((mask >> 24) & 0xff).\((mask >> 16) & 0xff).\((mask >> 8) & 0xff).\(mask & 0xff)"
    }

    private func networkAddress(ip: String, mask: String) -> String {
        var ipAddr = in_addr()
        var maskAddr = in_addr()
        guard ip.withCString({ inet_pton(AF_INET, $0, &ipAddr) == 1 }),
              mask.withCString({ inet_pton(AF_INET, $0, &maskAddr) == 1 }) else {
            return "10.9.0.0"
        }
        let net = UInt32(bigEndian: ipAddr.s_addr) & UInt32(bigEndian: maskAddr.s_addr)
        return "\((net >> 24) & 0xff).\((net >> 16) & 0xff).\((net >> 8) & 0xff).\(net & 0xff)"
    }

    private func isIPv4Literal(_ s: String) -> Bool {
        var addr = in_addr()
        return s.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    private func makeError(code: Int, message: String) -> NSError {
        NSError(domain: "com.theslugger.yamabiko.tunnel", code: code, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
