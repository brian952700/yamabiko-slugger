import Foundation
import NetworkExtension
import Observation
import os
import SwiftUI
import TsubasaCore
import YamabikoShared

/// Main App state controller & cached `NETunnelProviderManager` coordinator.
///
/// Key Apple NE performance optimizations vs v1.0.x:
/// - Caches `NETunnelProviderManager` once (zero repeated `loadAllFromPreferences` polling)
/// - Subscribes to `.NEVPNStatusDidChange` for 0 ms instant state updates
/// - Suspends 1 Hz telemetry IPC automatically when backgrounded (`scenePhase != .active`)
/// - Splits lightweight `"status"` (~400 B) from on-demand `"logs"` IPC
/// - Runs 64 MiB Argon2id PSK derivation asynchronously off-MainActor with in-memory cache
@MainActor
@Observable
final class VPNManager {
    /// Derived dynamically from the running bundle ID so re-signed IPAs with arbitrary
    /// `<your.bundle.id>` + `<your.bundle.id>.tunnel` work without recompiling (config and
    /// telemetry travel via `NETunnelProviderProtocol.providerConfiguration` and
    /// `sendProviderMessage`, requiring no hardcoded App Group container).
    private static let mainBundleID = Bundle.main.bundleIdentifier ?? "com.theslugger.yamabiko"
    private static let tunnelBundleID = "\(mainBundleID).tunnel"
    private static let tunnelDescription = "Yamabiko"

    // Persisted configuration
    var config: AppConfig = AppConfig()

    // Live VPN connection state (driven by .NEVPNStatusDidChange)
    var vpnStatus: NEVPNStatus = .disconnected
    var connectedDate: Date?
    var isBusy: Bool = false
    var toastMessage: String?
    var isExtensionSilent: Bool = false
    var lastDisconnectProblem: String?

    // Live telemetry & derived visualizations
    var telemetry: TelemetrySnapshot?
    var scorecard: ScorecardSummary = ScorecardSummary()
    var throughputHistory: [ThroughputPoint] = []
    var currentDownMbps: Double = 0
    var currentUpMbps: Double = 0

    // Diagnostics logs (fetched strictly on-demand!)
    var logs: [String] = []
    var logSeq: UInt64 = 0
    var logCap: Int = RingLogger.defaultCapacity
    var isLoadingLogs: Bool = false

    // Split rules status
    var ruleVersion: String = SplitRules.shared.ruleVersion
    var ruleCount: Int = SplitRules.shared.cidrCount
    var isUpdatingRules: Bool = false

    // Batch node reachability & RTT probe results
    var nodeProbeResults: [String: NodeProbeResult] = [:]
    var isProbingNodes: Bool = false

    // Internal caches
    @ObservationIgnored private var manager: NETunnelProviderManager?
    @ObservationIgnored private var pskCache: [String: String] = [:]
    @ObservationIgnored private var statusObserver: NSObjectProtocol?
    @ObservationIgnored private var telemetryTask: Task<Void, Never>?
    @ObservationIgnored private var silenceWatchTask: Task<Void, Never>?
    @ObservationIgnored private var toastTask: Task<Void, Never>?
    @ObservationIgnored private var scorecardSamples: [ScorecardSample] = []
    @ObservationIgnored private var lastBytesDown: UInt64 = 0
    @ObservationIgnored private var lastBytesUp: UInt64 = 0
    @ObservationIgnored private var lastSampleDate: Date?
    @ObservationIgnored private var isSceneActive: Bool = true
    @ObservationIgnored private var expectingTunnelStart: Bool = false
    @ObservationIgnored private var userInitiatedDisconnect: Bool = false
    @ObservationIgnored private var consecutiveIPCFailures: Int = 0
    @ObservationIgnored private let configURL: URL
    @ObservationIgnored private let rulesCacheURL: URL

    private struct CachedRulePack: Codable {
        let version: String
        let updatedAt: Double
        let packedBase64: String
    }

    init() {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dir = appSupport.appendingPathComponent("Yamabiko", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        self.configURL = dir.appendingPathComponent("config.json")
        self.rulesCacheURL = dir.appendingPathComponent("rules-cache.json")

        loadConfigWithMigration()
        loadCachedRules()
        observeVPNStatus()
        Task {
            await loadOrRefreshManager()
            await autoRefreshRulesIfNeeded()
        }
    }

    var activeNode: NodeConfig? { config.activeNode }

    var currentLine: ShinkansenLine {
        ShinkansenLine.line(at: config.look.line)
    }

    var preferredColorScheme: ColorScheme? {
        switch config.look.appearance {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }

    var isConnectedOrConnecting: Bool {
        vpnStatus == .connected || vpnStatus == .connecting || vpnStatus == .reasserting
    }

    var statusLabel: String {
        switch vpnStatus {
        case .connected: return "已连接"
        case .connecting: return "连接中…"
        case .reasserting: return "重连中…"
        case .disconnecting: return "断开中…"
        case .disconnected: return "未连接"
        case .invalid: return "未配置"
        @unknown default: return "未连接"
        }
    }

    // MARK: - Scene Lifecycle (Battery-Aware Polling)

    func handleScenePhase(_ phase: ScenePhase) {
        isSceneActive = (phase == .active)
        if isSceneActive {
            syncStatusFromCachedManager()
            startTelemetryLoopIfNeeded()
        } else {
            telemetryTask?.cancel()
            telemetryTask = nil
        }
    }

    // MARK: - VPN Control

    func toggleConnection() async {
        if isConnectedOrConnecting {
            await disconnect()
        } else if let node = activeNode {
            await connect(node: node)
        } else {
            showToast("请先前往「节点」添加服务器")
        }
    }

    func connect(node: NodeConfig) async {
        guard !isBusy else { return }
        let server = node.server.trimmingCharacters(in: .whitespacesAndNewlines)
        let password = node.password.trimmingCharacters(in: .whitespacesAndNewlines)
        guard ServerEndpoint.parse(server) != nil else {
            showToast("服务器地址无效，请检查 主机:端口")
            return
        }
        guard !password.isEmpty else {
            showToast("请先填写连接密钥")
            return
        }
        do {
            _ = try ConfigParsers.parsePortRange(node.portHop)
        } catch {
            showToast(error.localizedDescription)
            return
        }

        isBusy = true
        defer { isBusy = false }

        // Select node as active
        if config.activeID != node.id {
            config.activeID = node.id
            saveConfig()
        }

        // Derive 64 MiB Argon2id PSK safely off the MainActor (never inside 50 MiB extension!)
        let pskHex: String
        if let cached = pskCache[password] {
            pskHex = cached
        } else {
            pskHex = await Task.detached(priority: .userInitiated) {
                Argon2id.derivePSKHex(password: password)
            }.value
            pskCache[password] = pskHex
        }

        let tunnelCfg = node.toTunnelConfig(
            pskHex: pskHex,
            deviceTunAddr: config.deviceTunAddr,
            routingPolicy: config.routingPolicy,
            strictPrivacyDNS: config.strictPrivacyDNS,
            allowHTTP3: config.allowHTTP3
        )
        guard let payloadData = try? JSONEncoder().encode(tunnelCfg),
              let payloadJSON = String(data: payloadData, encoding: .utf8) else {
            showToast("无法序列化隧道配置")
            return
        }

        do {
            let mgr = try await ensureManager()
            // If a tunnel is already running (e.g. seamless node switch or policy switch),
            // cleanly stop and await `.disconnected` before starting the new configuration.
            if mgr.connection.status != .disconnected && mgr.connection.status != .invalid {
                userInitiatedDisconnect = true
                mgr.connection.stopVPNTunnel()
                let deadline = Date().addingTimeInterval(3.0)
                while Date() < deadline {
                    let st = mgr.connection.status
                    if st == .disconnected || st == .invalid { break }
                    try? await Task.sleep(for: .milliseconds(60))
                }
            }

            let proto = (mgr.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = Self.tunnelBundleID
            proto.serverAddress = ServerEndpoint.parse(server)?.host ?? server
            proto.providerConfiguration = [
                "config": payloadJSON,
                "rules_b64": SplitRules.shared.currentPackedBase64,
                "rules_ver": SplitRules.shared.ruleVersion,
            ]
            mgr.protocolConfiguration = proto
            mgr.localizedDescription = Self.tunnelDescription
            mgr.isEnabled = true

            try await mgr.saveToPreferences()
            try await mgr.loadFromPreferences()

            resetMetricsBuffers()
            isExtensionSilent = false
            lastDisconnectProblem = nil
            userInitiatedDisconnect = false
            expectingTunnelStart = true
            try mgr.connection.startVPNTunnel()
            syncStatusFromCachedManager()
            startTelemetryLoopIfNeeded()
        } catch {
            expectingTunnelStart = false
            showToast(Self.formatConnectionError(error.localizedDescription))
        }
    }

    func disconnect() async {
        guard !isBusy else { return }
        isBusy = true
        defer { isBusy = false }

        expectingTunnelStart = false
        userInitiatedDisconnect = true
        isExtensionSilent = false
        lastDisconnectProblem = nil
        silenceWatchTask?.cancel()
        silenceWatchTask = nil
        manager?.connection.stopVPNTunnel()
        syncStatusFromCachedManager()
        resetMetricsBuffers()
    }

    func setRoutingPolicy(_ policy: RoutingPolicy) async {
        guard config.routingPolicy != policy else { return }
        config.routingPolicy = policy
        saveConfig()
        showToast("已切换为\(policy.title)")

        if isConnectedOrConnecting, let node = activeNode {
            await connect(node: node)
        }
    }

    func setAllowHTTP3(_ allow: Bool) async {
        guard config.allowHTTP3 != allow else { return }
        config.allowHTTP3 = allow
        saveConfig()
        showToast(allow ? "已允许 HTTP/3 (QUIC)" : "已关闭 HTTP/3（改走 BBR Streams 加速）")

        if isConnectedOrConnecting, let node = activeNode {
            await connect(node: node)
        }
    }

    /// Direct non-root-safe UDP/TCP batch RTT probe across all saved nodes (never arms Fake-TCP).
    func checkAllNodes() async {
        guard !isProbingNodes else { return }
        let nodes = config.nodes
        guard !nodes.isEmpty else {
            showToast("没有可测速的节点")
            return
        }
        isProbingNodes = true
        defer { isProbingNodes = false }

        var targets: [NodeProbeTarget] = []
        targets.reserveCapacity(nodes.count)
        for n in nodes {
            let pw = n.password.trimmingCharacters(in: .whitespacesAndNewlines)
            var pskHex = ""
            if !pw.isEmpty {
                if let cached = pskCache[pw] {
                    pskHex = cached
                } else {
                    let derived = await Task.detached(priority: .utility) {
                        Argon2id.derivePSKHex(password: pw)
                    }.value
                    pskCache[pw] = derived
                    pskHex = derived
                }
            }
            targets.append(NodeProbeTarget(
                id: n.id,
                name: n.name,
                server: n.server,
                pskHex: pskHex,
                transport: n.transport,
                look: n.look,
                lookName: n.lookName,
                obfsEnabled: n.obfsEnabled,
                obfsPrefix: n.obfsPrefix,
                tcpSNI: n.tcpSNI
            ))
        }

        let results = await TsubasaNodeProbe.probeBatch(targets, timeoutSeconds: 3.0)
        var map = nodeProbeResults
        var okCount = 0
        for r in results {
            map[r.id] = r
            if r.status == .reachable { okCount += 1 }
        }
        nodeProbeResults = map
        showToast("测速完成：\(okCount)/\(results.count) 个节点可达")
    }

    /// Selects a node and seamlessly switches the active VPN tunnel if already connected.
    func switchNode(_ node: NodeConfig) async {
        let wasDifferent = config.activeID != node.id
        config.activeID = node.id
        saveConfig()
        if wasDifferent && isConnectedOrConnecting {
            showToast("正在切换到「\(node.name)」…")
            await connect(node: node)
        } else {
            showToast("已切换到「\(node.name)」")
        }
    }

    // MARK: - Split Rules Cache & Weekly Auto-Refresh

    private func loadCachedRules() {
        guard let raw = try? Data(contentsOf: rulesCacheURL),
              let pack = try? JSONDecoder().decode(CachedRulePack.self, from: raw),
              let applied = SplitRules.shared.applyPackedBase64(pack.packedBase64, version: pack.version) else {
            return
        }
        ruleVersion = SplitRules.shared.ruleVersion
        ruleCount = applied
    }

    private func autoRefreshRulesIfNeeded() async {
        let weekSec: Double = 7 * 24 * 3600
        var needs = true
        if let raw = try? Data(contentsOf: rulesCacheURL),
           let pack = try? JSONDecoder().decode(CachedRulePack.self, from: raw),
           Date().timeIntervalSince1970 - pack.updatedAt < weekSec {
            needs = false
        }
        if needs {
            await refreshRules(silent: true)
        }
    }

    func refreshRules(silent: Bool = false) async {
        guard !isUpdatingRules else { return }
        isUpdatingRules = true
        defer { isUpdatingRules = false }
        do {
            let res = try await SplitRules.shared.refreshFromRemote()
            let pack = CachedRulePack(version: res.version, updatedAt: Date().timeIntervalSince1970, packedBase64: res.packedBase64)
            if let encoded = try? JSONEncoder().encode(pack) {
                try? encoded.write(to: rulesCacheURL, options: [.atomic])
            }
            ruleVersion = res.version
            ruleCount = res.count
            if !silent {
                showToast("规则库已更新至 \(res.version)（\(res.count) 条）")
                if isConnectedOrConnecting && config.routingPolicy == .rule, let node = activeNode {
                    await connect(node: node)
                }
            }
        } catch {
            if !silent {
                showToast("规则更新失败：\(error.localizedDescription)")
            }
        }
    }

    // MARK: - Node & Theme Management

    func importNode(input: String, customName: String = "") throws -> NodeConfig {
        let node = try NodeConfig.parseImport(input, customName: customName)
        config.nodes.append(node)
        config.activeID = node.id
        saveConfig()
        showToast("已导入「\(node.name)」")
        return node
    }

    func saveNode(_ rawNode: NodeConfig) throws {
        var node = rawNode
        node.server = node.server.trimmingCharacters(in: .whitespacesAndNewlines)
        node.password = node.password.trimmingCharacters(in: .whitespacesAndNewlines)
        node.name = node.name.trimmingCharacters(in: .whitespacesAndNewlines)
        node.tunAddr = node.tunAddr.trimmingCharacters(in: .whitespacesAndNewlines)
        node.tcpSNI = node.tcpSNI.trimmingCharacters(in: .whitespacesAndNewlines)
        node.look = node.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        node.lookName = node.lookName.trimmingCharacters(in: .whitespacesAndNewlines)
        node.portHop = node.portHop.trimmingCharacters(in: .whitespacesAndNewlines)
        node.also = node.also
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        guard ServerEndpoint.parse(node.server) != nil else {
            throw NSError(domain: "Yamabiko", code: 10, userInfo: [NSLocalizedDescriptionKey: "服务器地址必须为 主机:端口"])
        }
        guard !node.password.isEmpty else {
            throw NSError(domain: "Yamabiko", code: 11, userInfo: [NSLocalizedDescriptionKey: "请填写连接密钥"])
        }
        if !node.look.isEmpty {
            let cover = node.lookName.isEmpty ? node.tcpSNI : node.lookName
            guard !cover.isEmpty else {
                throw NSError(domain: "Yamabiko", code: 12, userInfo: [NSLocalizedDescriptionKey: "启用浏览器拟态必须填写伪装域名 (SNI)"])
            }
            node.lookName = cover
            node.tcpSNI = cover
            node.obfsEnabled = false
        }
        guard node.fakeTCPPort >= 0 && node.fakeTCPPort <= 65535 else {
            throw NSError(domain: "Yamabiko", code: 13, userInfo: [NSLocalizedDescriptionKey: "Fake-TCP 端口必须为 0-65535"])
        }
        _ = try ConfigParsers.parsePortRange(node.portHop)
        if node.name.isEmpty {
            node.name = ServerEndpoint.parse(node.server)?.host ?? node.server
        }
        node.paths = max(1, min(8, node.paths))

        if let idx = config.nodes.firstIndex(where: { $0.id == node.id }) {
            config.nodes[idx] = node
            showToast("已更新「\(node.name)」")
        } else {
            config.nodes.append(node)
            showToast("已添加「\(node.name)」")
        }
        config.activeID = node.id
        saveConfig()
    }

    func selectNode(_ node: NodeConfig) {
        config.activeID = node.id
        saveConfig()
    }

    func deleteNode(_ node: NodeConfig) {
        config.nodes.removeAll { $0.id == node.id }
        if config.activeID == node.id {
            config.activeID = config.nodes.first?.id ?? ""
        }
        saveConfig()
        showToast("已删除「\(node.name)」")
    }

    func setShinkansenLine(_ id: Int) {
        config.look.line = id
        saveConfig()
    }

    func setAppearance(_ pref: AppearancePreference) {
        config.look.appearance = pref
        saveConfig()
    }

    func showToast(_ message: String) {
        toastTask?.cancel()
        toastMessage = message
        toastTask = Task {
            try? await Task.sleep(for: .seconds(2.4))
            if !Task.isCancelled {
                toastMessage = nil
            }
        }
    }

    // MARK: - Split IPC (Status vs On-Demand Logs)

    func refreshLogs() async {
        guard let session = manager?.connection as? NETunnelProviderSession,
              vpnStatus != .disconnected && vpnStatus != .invalid else {
            return
        }
        isLoadingLogs = true
        defer { isLoadingLogs = false }

        if let data = await sendProviderMessage(session: session, payload: Data("logs".utf8)),
           let snap = try? JSONDecoder().decode(LogsSnapshot.self, from: data) {
            logs = snap.logs
            logSeq = snap.logSeq
            logCap = snap.logCap
        }
    }

    private func pollTelemetryOnce() async {
        guard isSceneActive,
              let session = manager?.connection as? NETunnelProviderSession,
              vpnStatus == .connected || vpnStatus == .connecting || vpnStatus == .reasserting else {
            return
        }
        guard let data = await sendProviderMessage(session: session, payload: Data("status".utf8), timeoutSeconds: 3.5),
              let snap = try? JSONDecoder().decode(TelemetrySnapshot.self, from: data) else {
            consecutiveIPCFailures += 1
            if vpnStatus == .connected && consecutiveIPCFailures >= 2 {
                isExtensionSilent = true
            }
            return
        }
        consecutiveIPCFailures = 0
        isExtensionSilent = false
        telemetry = snap
        logSeq = snap.logSeq
        logCap = snap.logCap
        if snap.running {
            ingestTelemetrySample(snap)
        }
    }

    private func ingestTelemetrySample(_ snap: TelemetrySnapshot) {
        let now = Date()
        let st = snap.stats

        // 1. Scorecard 60s sliding window
        if let last = scorecardSamples.last, st.delivered < last.delivered {
            scorecardSamples.removeAll()
        }
        scorecardSamples.append(ScorecardSample(
            timestamp: now,
            rttMs: st.rttMs,
            minRttMs: st.minRttMs,
            lossRatio: max(0.0, st.lossPct / 100.0),
            delivered: st.delivered,
            recovered: st.recovered
        ))
        while scorecardSamples.count > 2, let first = scorecardSamples.first, now.timeIntervalSince(first.timestamp) > 60.0 {
            scorecardSamples.removeFirst()
        }
        scorecard = ScorecardSummary.compute(samples: scorecardSamples)

        // 2. Instantaneous Down/Up Mbps for Swift Charts sparkline
        if let prevDate = lastSampleDate, st.bytesDown >= lastBytesDown, st.bytesUp >= lastBytesUp {
            let dt = now.timeIntervalSince(prevDate)
            if dt >= 0.25 {
                let dDown = Double(st.bytesDown - lastBytesDown) * 8.0 / (dt * 1_000_000.0)
                let dUp = Double(st.bytesUp - lastBytesUp) * 8.0 / (dt * 1_000_000.0)
                currentDownMbps = dDown
                currentUpMbps = dUp
                throughputHistory.append(ThroughputPoint(timestamp: now, downMbps: dDown, upMbps: dUp))
                if throughputHistory.count > 45 {
                    throughputHistory.removeFirst(throughputHistory.count - 45)
                }
            }
        }
        lastBytesDown = st.bytesDown
        lastBytesUp = st.bytesUp
        lastSampleDate = now
    }

    private func resetMetricsBuffers() {
        telemetry = nil
        scorecard = ScorecardSummary()
        scorecardSamples.removeAll()
        throughputHistory.removeAll()
        currentDownMbps = 0
        currentUpMbps = 0
        lastBytesDown = 0
        lastBytesUp = 0
        lastSampleDate = nil
    }

    private func startTelemetryLoopIfNeeded() {
        telemetryTask?.cancel()
        guard isSceneActive && isConnectedOrConnecting else { return }
        telemetryTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.pollTelemetryOnce()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    // MARK: - NETunnelProviderManager Helpers

    private func observeVPNStatus() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                let prevStatus = self.vpnStatus
                self.syncStatusFromCachedManager()
                if self.vpnStatus == .connected {
                    self.expectingTunnelStart = false
                    self.userInitiatedDisconnect = false
                    self.lastDisconnectProblem = nil
                    self.consecutiveIPCFailures = 0
                    self.silenceWatchTask?.cancel()
                    self.silenceWatchTask = Task { [weak self] in
                        try? await Task.sleep(for: .seconds(5))
                        guard let self, !Task.isCancelled, self.vpnStatus == .connected else { return }
                        if self.telemetry == nil {
                            self.isExtensionSilent = true
                        }
                    }
                }
                if self.isConnectedOrConnecting {
                    self.startTelemetryLoopIfNeeded()
                } else {
                    self.telemetryTask?.cancel()
                    self.telemetryTask = nil
                    self.silenceWatchTask?.cancel()
                    self.silenceWatchTask = nil
                    self.isExtensionSilent = false
                    if self.vpnStatus == .disconnected {
                        self.resetMetricsBuffers()
                        let wasUserStop = self.userInitiatedDisconnect
                        self.userInitiatedDisconnect = false
                        // Surface disconnect/Jetsam errors on unexpected transitions from
                        // `.connected`, `.connecting`, or `.reasserting` (guarding against
                        // user-initiated stop and `.invalid`).
                        let unexpectedDrop = !wasUserStop && (
                            self.expectingTunnelStart
                                || prevStatus == .connected
                                || prevStatus == .connecting
                                || prevStatus == .reasserting
                        )
                        self.expectingTunnelStart = false
                        if unexpectedDrop && prevStatus != .invalid {
                            await self.surfaceLastDisconnectErrorIfAny()
                        }
                    }
                }
            }
        }
    }

    private func loadOrRefreshManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.tunnelBundleID
            }) ?? managers.first {
                self.manager = existing
                syncStatusFromCachedManager()
                startTelemetryLoopIfNeeded()
            }
        } catch {
            // No profile installed yet — created on first Connect tap.
        }
    }

    private func ensureManager() async throws -> NETunnelProviderManager {
        if let mgr = manager {
            try await mgr.loadFromPreferences()
            return mgr
        }
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        if let existing = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.tunnelBundleID
        }) ?? managers.first {
            self.manager = existing
            return existing
        }
        let fresh = NETunnelProviderManager()
        self.manager = fresh
        return fresh
    }

    private func syncStatusFromCachedManager() {
        guard let conn = manager?.connection else {
            vpnStatus = .disconnected
            connectedDate = nil
            return
        }
        vpnStatus = conn.status
        connectedDate = conn.connectedDate
    }

    private func surfaceLastDisconnectErrorIfAny() async {
        guard let conn = manager?.connection, conn.status != .invalid else { return }
        let err: Error? = await withCheckedContinuation { continuation in
            conn.fetchLastDisconnectError { error in
                continuation.resume(returning: error)
            }
        }
        guard let err else { return }
        let nsErr = err as NSError
        let formatted: String
        if nsErr.domain == NEVPNConnectionErrorDomain && nsErr.code == NEVPNConnectionError.pluginFailed.rawValue {
            formatted = "系统已终止隧道扩展：通常因内存超出限制（Jetsam）或扩展意外崩溃。"
        } else {
            let msg = err.localizedDescription
            guard !msg.isEmpty else { return }
            formatted = Self.formatConnectionError(msg)
        }
        if vpnStatus == .disconnected {
            lastDisconnectProblem = formatted
            showToast(formatted)
        }
    }

    private static func formatConnectionError(_ raw: String) -> String {
        let lower = raw.lowercased()
        if lower.contains("unsupported protocol version")
            || lower.contains("wire v2")
            || lower.contains("protocol version")
            || raw.contains("版本不匹配")
        {
            return "服务端/客户端协议版本不匹配（需 Wire v2），请同步更新"
        }
        return "连接失败：\(raw)"
    }

    private func sendProviderMessage(
        session: NETunnelProviderSession,
        payload: Data,
        timeoutSeconds: Double = 4.0
    ) async -> Data? {
        await withCheckedContinuation { continuation in
            let doneLock = OSAllocatedUnfairLock(initialState: false)
            @Sendable func finish(_ value: Data?) {
                let first = doneLock.withLock { done -> Bool in
                    if done { return false }
                    done = true
                    return true
                }
                if first {
                    continuation.resume(returning: value)
                }
            }
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeoutSeconds) {
                finish(nil)
            }
            do {
                try session.sendProviderMessage(payload) { response in
                    finish(response)
                }
            } catch {
                finish(nil)
            }
        }
    }

    // MARK: - Persistence & Seamless v1.0.x Migration

    private func loadConfigWithMigration() {
        let fm = FileManager.default
        let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
        let bundleID = Self.mainBundleID

        // Check our v2 path first, then legacy v1.0.x MyGo paths so upgrading never loses user nodes!
        let candidates: [URL] = [
            configURL,
            appSupport?.appendingPathComponent("\(bundleID)/config.json"),
            appSupport?.appendingPathComponent("yamabiko-ios/config.json"),
        ].compactMap { $0 }

        for url in candidates {
            if let raw = try? Data(contentsOf: url),
               var loaded = try? JSONDecoder().decode(AppConfig.self, from: raw) {
                if loaded.deviceTunAddr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    loaded.deviceTunAddr = AppConfig.generateDeviceTunAddr()
                }
                if loaded.nodes.isEmpty {
                    loaded.activeID = ""
                } else if loaded.activeNode == nil {
                    loaded.activeID = loaded.nodes[0].id
                }
                self.config = loaded
                if url != configURL {
                    saveConfig()
                }
                return
            }
        }
        self.config = AppConfig()
        saveConfig()
    }

    private func saveConfig() {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let raw = try? enc.encode(config) {
            try? raw.write(to: configURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }
}
