import AppKit
import CryptoKit
import Darwin
import Foundation
import Observation
import os
import SwiftUI
import SystemConfiguration
import TsubasaCore
import YamabikoShared

enum MacRoutingMode: String, Codable, CaseIterable, Sendable {
    case proxy
    case tun

    var title: String {
        switch self {
        case .proxy: return "代理模式"
        case .tun: return "TUN 模式"
        }
    }

    var subtitle: String {
        switch self {
        case .proxy: return "自动配置系统代理，轻量化接管浏览器与系统应用"
        case .tun: return "系统级虚拟网卡，接管终端与全机应用流量"
        }
    }
}

struct MacPreferences: Codable, Equatable, Sendable {
    var routingMode: MacRoutingMode = .proxy
    var socksPort: UInt16 = 1080
    var httpPort: UInt16 = 1081
    var autoSystemProxy: Bool = true
}

struct DaemonStatusDTO: Decodable {
    let ok: Bool
    let running: Bool
    let mode: String
    let routingPolicy: String?
    let utunName: String
    let socksPort: UInt16
    let httpPort: UInt16
    let version: String
    let telemetry: TelemetrySnapshot
}

private struct DaemonConnectDTO: Encodable {
    let tunnel: TunnelConfig
    let mode: String
    let socksPort: UInt16
    let httpPort: UInt16
}

private struct DaemonModeDTO: Encodable {
    let mode: String
}

private struct DaemonPolicyDTO: Encodable {
    let policy: String
}

private struct DaemonRulesDTO: Encodable {
    let version: String
    let packedBase64: String
}

private struct DaemonRulesReplyDTO: Decodable {
    let ok: Bool
    let version: String
    let count: Int
}

private struct DaemonHTTP3DTO: Encodable {
    let allowHTTP3: Bool
}

private struct DaemonNodesCheckDTO: Encodable {
    let nodes: [NodeProbeTarget]
}

private struct DaemonNodesCheckReplyDTO: Decodable {
    let ok: Bool
    let results: [NodeProbeResult]
}

private struct CachedRulePackDTO: Codable {
    let version: String
    let updatedAt: Double
    let packedBase64: String
}

private struct DaemonErrorDTO: Decodable {
    let ok: Bool?
    let error: String?
}

@MainActor
@Observable
final class MacAppState {
    static let daemonControlURL = URL(string: "http://127.0.0.1:19301")!
    static let daemonLabel = "com.yamabiko.daemon"
    static let daemonInstallPath = "/Library/PrivilegedHelperTools/com.yamabiko.daemon"
    static let daemonPlistPath = "/Library/LaunchDaemons/com.yamabiko.daemon.plist"
    static let rootDaemonTokenPath = "/var/run/yamabiko-daemon.token"

    var config: AppConfig = AppConfig()
    var prefs: MacPreferences = MacPreferences()

    var daemonOnline: Bool = false
    var isConnected: Bool = false
    var isBusy: Bool = false
    var activeMode: MacRoutingMode = .proxy
    var utunName: String = ""
    var systemProxyEnabled: Bool = false
    @ObservationIgnored private var lastProxiedService: String?
    var toastMessage: String?

    var telemetry: TelemetrySnapshot?
    var scorecard: ScorecardSummary = ScorecardSummary()
    var throughputHistory: [ThroughputPoint] = []
    var currentDownMbps: Double = 0
    var currentUpMbps: Double = 0

    // Diagnostics logs (fetched strictly on-demand!)
    var logs: [String] = []
    var logCap: Int = RingLogger.defaultCapacity
    var isLoadingLogs: Bool = false

    var ruleVersion: String = SplitRules.shared.ruleVersion
    var ruleCount: Int = SplitRules.shared.cidrCount
    var isUpdatingRules: Bool = false

    // Batch node reachability & RTT probe results
    var nodeProbeResults: [String: NodeProbeResult] = [:]
    var isProbingNodes: Bool = false

    @ObservationIgnored private var pskCache: [String: String] = [:]
    @ObservationIgnored private var pollTask: Task<Void, Never>?
    @ObservationIgnored private var windowObservers: [NSObjectProtocol] = []
    @ObservationIgnored private var isMainWindowOpen: Bool = false
    @ObservationIgnored private var isAppHidden: Bool = false
    @ObservationIgnored private var isMainWindowMiniaturized: Bool = false
    @ObservationIgnored private var toastTask: Task<Void, Never>?
    @ObservationIgnored private var consecutivePollFailures: Int = 0
    @ObservationIgnored private var scorecardSamples: [ScorecardSample] = []
    @ObservationIgnored private var lastBytesDown: UInt64 = 0
    @ObservationIgnored private var lastBytesUp: UInt64 = 0
    @ObservationIgnored private var lastSampleDate: Date?
    @ObservationIgnored private let configURL: URL
    @ObservationIgnored private let prefsURL: URL
    @ObservationIgnored private let rulesCacheURL: URL
    @ObservationIgnored private let localDaemonTokenURL: URL
    @ObservationIgnored private var cachedDaemonToken: String?
    @ObservationIgnored private let session: URLSession

    init() {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dir = appSupport.appendingPathComponent("Yamabiko", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        _ = Darwin.chmod(dir.path, mode_t(0o700))
        self.configURL = dir.appendingPathComponent("config.json")
        self.prefsURL = dir.appendingPathComponent("mac-prefs.json")
        self.rulesCacheURL = dir.appendingPathComponent("rules-cache.json")
        self.localDaemonTokenURL = dir.appendingPathComponent("daemon-local.token")

        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 25
        cfg.timeoutIntervalForResource = 30
        cfg.connectionProxyDictionary = [:] // NEVER route localhost control API through proxy!
        self.session = URLSession(configuration: cfg)

        loadConfigWithLegacyMigration()
        loadPrefs()
        loadCachedRules()
        installWindowVisibilityObservers()
        Task { await pollOnce() }
        Task { await syncSystemProxyState() }
        Task { await autoRefreshRulesIfNeeded() }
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

    // MARK: - Connection & Mode Control

    func toggleConnection() async {
        if isConnected {
            await disconnect()
        } else if let node = activeNode {
            await connect(node: node)
        } else {
            showToast("请先前往「节点」添加或导入服务器")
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

        if config.activeID != node.id {
            config.activeID = node.id
            saveConfig()
        }

        // Ensure background YamabikoDaemon is running AND matches our bundled binary (auto-upgrades on app update!)
        if !(await pingDaemon()) || isHelperOutdated {
            let installed = await installHelperService()
            guard installed else { return }
        }
        await pushRulesToDaemonIfNeeded()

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
        let reqBody = DaemonConnectDTO(
            tunnel: tunnelCfg,
            mode: prefs.routingMode.rawValue,
            socksPort: prefs.socksPort,
            httpPort: prefs.httpPort
        )

        do {
            let status: DaemonStatusDTO = try await postJSON(path: "/connect", body: reqBody)
            resetMetricsBuffers()
            applyDaemonStatus(status)
            if prefs.routingMode == .tun {
                await disableSystemProxyIfNeeded()
            } else {
                await setSystemProxy(enabled: true, silent: true)
            }
            showToast("已连接到「\(node.name)」")
        } catch {
            showToast(Self.formatConnectionError(error.localizedDescription))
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

    func disconnect() async {
        guard !isBusy else { return }
        isBusy = true
        defer { isBusy = false }

        await disableSystemProxyIfNeeded()
        _ = try? await postEmpty(path: "/disconnect")
        isConnected = false
        resetMetricsBuffers()
        showToast("已断开连接")
    }

    func switchRoutingMode(_ mode: MacRoutingMode) async {
        prefs.routingMode = mode
        savePrefs()
        guard isConnected, daemonOnline else {
            activeMode = mode
            if mode == .tun {
                await disableSystemProxyIfNeeded()
            }
            return
        }
        isBusy = true
        defer { isBusy = false }
        do {
            let status: DaemonStatusDTO = try await postJSON(path: "/mode", body: DaemonModeDTO(mode: mode.rawValue))
            applyDaemonStatus(status)
            if mode == .tun {
                await disableSystemProxyIfNeeded()
            } else {
                await setSystemProxy(enabled: true, silent: true)
            }
            showToast("已切换为\(mode.title)")
        } catch {
            showToast("切换模式失败：\(error.localizedDescription)")
        }
    }

    func switchRoutingPolicy(_ policy: RoutingPolicy) async {
        config.routingPolicy = policy
        saveConfig()
        guard isConnected, daemonOnline else {
            showToast("已切换为\(policy.title)")
            return
        }
        isBusy = true
        defer { isBusy = false }
        do {
            let status: DaemonStatusDTO = try await postJSON(path: "/policy", body: DaemonPolicyDTO(policy: policy.rawValue))
            applyDaemonStatus(status)
            showToast("已切换为\(policy.title)")
        } catch {
            showToast("切换分流策略失败：\(error.localizedDescription)")
        }
    }

    func setAllowHTTP3(_ allow: Bool) async {
        guard config.allowHTTP3 != allow else { return }
        config.allowHTTP3 = allow
        saveConfig()
        if isConnected && daemonOnline {
            _ = try? await postRawJSON(path: "/http3", body: DaemonHTTP3DTO(allowHTTP3: allow))
        }
        showToast(allow ? "已允许 HTTP/3 (QUIC)" : "已关闭 HTTP/3（浏览器改走 BBR Streams 加速）")
    }

    /// One-click non-root-safe UDP/TCP batch RTT probe across all saved nodes.
    /// Uses `POST /nodes/check` on the daemon when online, or falls back directly to
    /// `TsubasaNodeProbe.probeBatch` in-app (never arming PF or Fake-TCP raw sockets).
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

        let results: [NodeProbeResult]
        if daemonOnline,
           let reply: DaemonNodesCheckReplyDTO = try? await postJSON(path: "/nodes/check", body: DaemonNodesCheckDTO(nodes: targets))
        {
            results = reply.results
        } else {
            results = await TsubasaNodeProbe.probeBatch(targets, timeoutSeconds: 3.0)
        }

        var map = nodeProbeResults
        var okCount = 0
        for r in results {
            map[r.id] = r
            if r.status == .reachable { okCount += 1 }
        }
        nodeProbeResults = map
        showToast("测速完成：\(okCount)/\(results.count) 个节点可达")
    }

    // MARK: - Split Rules Cache & Weekly Auto-Refresh

    private func loadCachedRules() {
        guard let raw = try? Data(contentsOf: rulesCacheURL),
              let pack = try? JSONDecoder().decode(CachedRulePackDTO.self, from: raw),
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
           let pack = try? JSONDecoder().decode(CachedRulePackDTO.self, from: raw),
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
            let pack = CachedRulePackDTO(version: res.version, updatedAt: Date().timeIntervalSince1970, packedBase64: res.packedBase64)
            if let encoded = try? JSONEncoder().encode(pack) {
                try? encoded.write(to: rulesCacheURL, options: [.atomic])
            }
            ruleVersion = res.version
            ruleCount = res.count
            await pushRulesToDaemonIfNeeded()
            if !silent {
                showToast("规则库已更新至 \(res.version)（\(res.count) 条）")
            }
        } catch {
            if !silent {
                showToast("规则更新失败：\(error.localizedDescription)")
            }
        }
    }

    private func pushRulesToDaemonIfNeeded() async {
        guard await pingDaemon() else { return }
        let dto = DaemonRulesDTO(version: SplitRules.shared.ruleVersion, packedBase64: SplitRules.shared.currentPackedBase64)
        let _: DaemonRulesReplyDTO? = try? await postJSON(path: "/rules", body: dto)
    }

    // MARK: - Privileged Helper Daemon Installer (One-Time macOS Touch ID / Admin Prompt)

    func installHelperService() async -> Bool {
        guard let daemonSrc = findBundledDaemonPath() else {
            showToast("未找到 YamabikoDaemon 可执行文件，请先运行 build.sh 构建")
            return false
        }

        // Verify bundled YamabikoDaemon integrity (SHA-256 + codesign --verify when signed) before requesting elevation.
        let bundlePath = Bundle.main.bundlePath
        let preflight: (ok: Bool, sha256: String, error: String?) = await Task.detached(priority: .userInitiated) {
            var st = stat()
            guard Darwin.lstat(daemonSrc, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
                return (false, "", "后台服务文件无效或为符号链接，已中止安装")
            }
            guard let daemonBytes = try? Data(contentsOf: URL(fileURLWithPath: daemonSrc)) else {
                return (false, "", "无法读取内置后台服务文件")
            }
            let digestHex = SHA256.hash(data: daemonBytes).map { String(format: "%02x", $0) }.joined()

            let signInfo = runShell("/usr/bin/codesign", ["-dv", daemonSrc])
            if signInfo.code == 0 {
                let verify = runShell("/usr/bin/codesign", ["--verify", "--strict", daemonSrc])
                if verify.code != 0 {
                    return (false, "", "后台服务代码签名校验失败，已中止安装")
                }
            } else if bundlePath.hasSuffix(".app") {
                // If the enclosing .app bundle is signed, refuse an unsigned helper binary.
                let appSigned = runShell("/usr/bin/codesign", ["-dv", bundlePath])
                if appSigned.code == 0 {
                    return (false, "", "内置后台服务缺少有效代码签名，已中止安装")
                }
            }
            return (true, digestHex, nil)
        }.value

        guard preflight.ok, preflight.sha256.count == 64 else {
            showToast(preflight.error ?? "后台服务完整性校验失败")
            return false
        }

        let plistContent = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>Label</key>
            <string>\(Self.daemonLabel)</string>
            <key>ProgramArguments</key>
            <array>
                <string>\(Self.daemonInstallPath)</string>
                <string>--port</string>
                <string>19301</string>
            </array>
            <key>RunAtLoad</key>
            <true/>
            <key>KeepAlive</key>
            <true/>
            <key>SoftResourceLimits</key>
            <dict>
                <key>NumberOfFiles</key>
                <integer>8192</integer>
            </dict>
            <key>StandardOutPath</key>
            <string>/var/log/yamabiko-daemon.log</string>
            <key>StandardErrorPath</key>
            <string>/var/log/yamabiko-daemon.log</string>
        </dict>
        </plist>
        """
        let plistData = Data(plistContent.utf8)
        let plistSHA256 = SHA256.hash(data: plistData).map { String(format: "%02x", $0) }.joined()
        let tmpPlist = FileManager.default.temporaryDirectory
            .appendingPathComponent("com.yamabiko.daemon.\(UUID().uuidString).plist")
        guard Self.writeRestrictedFile(plistData, to: tmpPlist, mode: 0o600) else {
            showToast("无法生成服务配置文件")
            return false
        }
        defer { try? FileManager.default.removeItem(at: tmpPlist) }

        let escapedSrc = daemonSrc.replacingOccurrences(of: "'", with: "'\\''")
        let escapedTmp = tmpPlist.path.replacingOccurrences(of: "'", with: "'\\''")
        let stageBin = "/Library/PrivilegedHelperTools/.com.yamabiko.daemon.new"
        let stagePlist = "/Library/LaunchDaemons/.com.yamabiko.daemon.plist.new"
        let daemonLog = "/var/log/yamabiko-daemon.log"

        let shellCmd = """
        set -e; \
        mkdir -p /Library/PrivilegedHelperTools && \
        cp '\(escapedSrc)' '\(stageBin)' && \
        chown root:wheel '\(stageBin)' && \
        chmod 755 '\(stageBin)' && \
        ACTUAL_BIN="$(/usr/bin/shasum -a 256 '\(stageBin)' | awk '{print $1}')" && \
        if [ "$ACTUAL_BIN" != "\(preflight.sha256)" ]; then rm -f '\(stageBin)'; exit 11; fi && \
        mv -f '\(stageBin)' '\(Self.daemonInstallPath)' && \
        cp '\(escapedTmp)' '\(stagePlist)' && \
        chown root:wheel '\(stagePlist)' && \
        chmod 644 '\(stagePlist)' && \
        ACTUAL_PL="$(/usr/bin/shasum -a 256 '\(stagePlist)' | awk '{print $1}')" && \
        if [ "$ACTUAL_PL" != "\(plistSHA256)" ]; then rm -f '\(stagePlist)'; exit 12; fi && \
        mv -f '\(stagePlist)' '\(Self.daemonPlistPath)' && \
        if [ -L '\(daemonLog)' ]; then rm -f '\(daemonLog)'; fi && \
        touch '\(daemonLog)' && \
        chown root:admin '\(daemonLog)' && \
        chmod 640 '\(daemonLog)' && \
        (launchctl bootout system/\(Self.daemonLabel) 2>/dev/null || true) && \
        i=0; while /usr/bin/pgrep -f '^/Library/PrivilegedHelperTools/com\\.yamabiko\\.daemon' >/dev/null 2>&1 && [ $i -lt 10 ]; do sleep 0.2; i=$((i + 1)); done; \
        if /usr/bin/pgrep -f '^/Library/PrivilegedHelperTools/com\\.yamabiko\\.daemon' >/dev/null 2>&1; then \
          /usr/bin/pkill -TERM -f '^/Library/PrivilegedHelperTools/com\\.yamabiko\\.daemon' 2>/dev/null || true; \
          i=0; while /usr/bin/pgrep -f '^/Library/PrivilegedHelperTools/com\\.yamabiko\\.daemon' >/dev/null 2>&1 && [ $i -lt 15 ]; do sleep 0.2; i=$((i + 1)); done; \
        fi && \
        launchctl bootstrap system '\(Self.daemonPlistPath)'
        """
        let appleScript = "do shell script \"\(shellCmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\""))\" with administrator privileges with prompt \"Yamabiko 需要安装本地网络服务以支持代理与全局 TUN 模式\""

        // Stop legacy v1.0.x Go LaunchAgent if running so port 1080 is free.
        let uid = getuid()
        let ok = await Task.detached(priority: .userInitiated) {
            _ = runShell("/bin/launchctl", ["bootout", "gui/\(uid)/com.yamabiko.client"])
            let res = runShell("/usr/bin/osascript", ["-e", appleScript])
            return res.code == 0
        }.value

        if !ok {
            showToast("已取消服务授权")
            return false
        }

        cachedDaemonToken = nil

        // Wait up to 3s for daemon HTTP endpoint & token file to come online.
        for _ in 0..<15 {
            cachedDaemonToken = nil
            if await pingDaemon() {
                daemonOnline = true
                showToast("后台网络服务已就绪")
                return true
            }
            try? await Task.sleep(for: .milliseconds(200))
        }
        showToast("服务启动超时，请检查 /var/log/yamabiko-daemon.log")
        return false
    }

    /// Returns `true` if the installed privileged helper differs from the bundled `YamabikoDaemon` binary.
    var isHelperOutdated: Bool {
        guard let bundled = findBundledDaemonPath(), bundled != Self.daemonInstallPath else { return false }
        guard FileManager.default.isExecutableFile(atPath: Self.daemonInstallPath) else { return true }
        return !FileManager.default.contentsEqual(atPath: bundled, andPath: Self.daemonInstallPath)
    }

    private func findBundledDaemonPath() -> String? {
        if let execDir = Bundle.main.executableURL?.deletingLastPathComponent() {
            let sibling = execDir.appendingPathComponent("YamabikoDaemon").path
            if FileManager.default.isExecutableFile(atPath: sibling) {
                return sibling
            }
        }
        if FileManager.default.isExecutableFile(atPath: Self.daemonInstallPath) {
            return Self.daemonInstallPath
        }
        return nil
    }

    // MARK: - macOS System Proxy Control

    /// Standard loopback, mDNS, and RFC 1918 LAN bypass rules (matching Shadowrocket / Clash / Surge)
    /// so local gateways (WKWebView apps, localhost APIs, dev servers, corporate LAN) never enter the proxy.
    private static let defaultProxyBypassDomains: [String] = [
        "127.0.0.1",
        "localhost",
        "*.local",
        "::1",
        "fe80::/10",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "198.18.0.0/15",
        "captive.apple.com",
    ]

    private func disableSystemProxyIfNeeded() async {
        if systemProxyEnabled || lastProxiedService != nil {
            await setSystemProxy(enabled: false, silent: true)
            return
        }
        if await isLocalSystemProxyActive() {
            await setSystemProxy(enabled: false, silent: true)
        }
    }

    func syncSystemProxyState() async {
        systemProxyEnabled = await isLocalSystemProxyActive()
    }

    private func isLocalSystemProxyActive() async -> Bool {
        let httpPort = prefs.httpPort
        let socksPort = prefs.socksPort
        return await Task.detached(priority: .userInitiated) {
            guard let svc = Self.primaryNetworkServiceOffMain() else { return false }
            let web = runShell("/usr/sbin/networksetup", ["-getwebproxy", svc]).out
            let socks = runShell("/usr/sbin/networksetup", ["-getsocksfirewallproxy", svc]).out
            let webOn = web.contains("Enabled: Yes") && web.contains("Server: 127.0.0.1") && web.contains("Port: \(httpPort)")
            let socksOn = socks.contains("Enabled: Yes") && socks.contains("Server: 127.0.0.1") && socks.contains("Port: \(socksPort)")
            return webOn || socksOn
        }.value
    }

    func setSystemProxy(enabled: Bool, silent: Bool = false) async {
        let prevSvc = lastProxiedService
        let httpPort = prefs.httpPort
        let socksPort = prefs.socksPort
        let bypassDomains = Self.defaultProxyBypassDomains

        if enabled {
            let appliedSvc: String? = await Task.detached(priority: .userInitiated) {
                guard let svc = Self.primaryNetworkServiceOffMain() else { return nil }
                if let prev = prevSvc, prev != svc {
                    Self.disableSystemProxyOffMain(on: prev)
                }
                _ = runShell("/usr/sbin/networksetup", ["-setproxybypassdomains", svc] + bypassDomains)
                _ = runShell("/usr/sbin/networksetup", ["-setwebproxy", svc, "127.0.0.1", "\(httpPort)"])
                _ = runShell("/usr/sbin/networksetup", ["-setsecurewebproxy", svc, "127.0.0.1", "\(httpPort)"])
                _ = runShell("/usr/sbin/networksetup", ["-setsocksfirewallproxy", svc, "127.0.0.1", "\(socksPort)"])
                _ = runShell("/usr/sbin/networksetup", ["-setwebproxystate", svc, "on"])
                _ = runShell("/usr/sbin/networksetup", ["-setsecurewebproxystate", svc, "on"])
                _ = runShell("/usr/sbin/networksetup", ["-setsocksfirewallproxystate", svc, "on"])
                return svc
            }.value
            guard let svc = appliedSvc else {
                if !silent { showToast("未找到当前活跃网络接口") }
                return
            }
            lastProxiedService = svc
            systemProxyEnabled = true
            if !silent { showToast("已开启系统代理（\(svc)）") }
        } else {
            await Task.detached(priority: .userInitiated) {
                var services = Set<String>()
                if let prev = prevSvc { services.insert(prev) }
                if let cur = Self.primaryNetworkServiceOffMain() { services.insert(cur) }
                for svc in services {
                    Self.disableSystemProxyOffMain(on: svc)
                }
            }.value
            lastProxiedService = nil
            systemProxyEnabled = false
        }
    }

    private nonisolated static func disableSystemProxyOffMain(on svc: String) {
        _ = runShell("/usr/sbin/networksetup", ["-setwebproxystate", svc, "off"])
        _ = runShell("/usr/sbin/networksetup", ["-setsecurewebproxystate", svc, "off"])
        _ = runShell("/usr/sbin/networksetup", ["-setsocksfirewallproxystate", svc, "off"])
    }

    private nonisolated static func primaryNetworkServiceOffMain() -> String? {
        let ignored = ["utun", "lo", "gif", "stf", "awdl", "llw", "anpi", "ipsec", "ppp", "bridge"]

        // Fast zero-subprocess lookup via SCDynamicStore (immune to 4,500+ TUN bypass routes & other VPN utun interfaces).
        if let store = SCDynamicStoreCreate(nil, "com.yamabiko.app" as CFString, nil, nil) {
            var orderedUUIDs: [String] = []
            var seen = Set<String>()
            if let globalSetup = SCDynamicStoreCopyValue(store, "Setup:/Network/Global/IPv4" as CFString) as? [String: Any],
               let order = globalSetup["ServiceOrder"] as? [String] {
                for u in order where seen.insert(u).inserted {
                    orderedUUIDs.append(u)
                }
            }
            if let stateKeys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/.*/IPv4" as CFString) as? [String] {
                let prefix = "State:/Network/Service/"
                let suffix = "/IPv4"
                for key in stateKeys where key.hasPrefix(prefix) && key.hasSuffix(suffix) {
                    let u = String(key.dropFirst(prefix.count).dropLast(suffix.count))
                    if !u.isEmpty, seen.insert(u).inserted {
                        orderedUUIDs.append(u)
                    }
                }
            }
            for uuid in orderedUUIDs {
                guard let ipv4 = SCDynamicStoreCopyValue(store, "State:/Network/Service/\(uuid)/IPv4" as CFString) as? [String: Any],
                      let iface = ipv4["InterfaceName"] as? String,
                      !iface.isEmpty,
                      !ignored.contains(where: { iface.hasPrefix($0) }),
                      let router = ipv4["Router"] as? String,
                      !router.isEmpty else {
                    continue
                }
                if let setup = SCDynamicStoreCopyValue(store, "Setup:/Network/Service/\(uuid)" as CFString) as? [String: Any],
                   let svcName = setup["UserDefinedName"] as? String,
                   !svcName.isEmpty {
                    return svcName
                }
            }
        }

        var iface: String?
        let netstat = runShell("/usr/sbin/netstat", ["-rn", "-f", "inet"])
        if netstat.code == 0 {
            for line in netstat.out.components(separatedBy: .newlines) {
                let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
                if parts.count >= 4, parts[0] == "default" {
                    let cand = String(parts[3])
                    if !cand.isEmpty && !ignored.contains(where: { cand.hasPrefix($0) }) {
                        iface = cand
                        break
                    }
                }
            }
        }
        if iface == nil {
            let routeRes = runShell("/sbin/route", ["-n", "get", "default"])
            for line in routeRes.out.components(separatedBy: .newlines) {
                let t = line.trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("interface:") {
                    let cand = t.dropFirst("interface:".count).trimmingCharacters(in: .whitespaces)
                    if !cand.isEmpty && !ignored.contains(where: { cand.hasPrefix($0) }) {
                        iface = cand
                        break
                    }
                }
            }
        }
        guard let iface, !iface.isEmpty else { return nil }
        let order = runShell("/usr/sbin/networksetup", ["-listnetworkserviceorder"])
        var lastService: String?
        for line in order.out.components(separatedBy: .newlines) {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("(") && !t.contains("Hardware Port:") {
                if let close = t.firstIndex(of: ")") {
                    lastService = String(t[t.index(after: close)...]).trimmingCharacters(in: .whitespaces)
                }
            } else if t.contains("Device: \(iface))") {
                return lastService
            }
        }
        return nil
    }

    // MARK: - Nodes & Preferences

    func importNode(input: String, customName: String = "") throws {
        let node = try NodeConfig.parseImport(input, customName: customName)
        config.nodes.append(node)
        config.activeID = node.id
        saveConfig()
        showToast("已导入「\(node.name)」")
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

    func copyToClipboard(_ text: String, toast: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        showToast(toast)
    }

    func showToast(_ message: String) {
        toastTask?.cancel()
        toastMessage = message
        toastTask = Task {
            try? await Task.sleep(for: .seconds(2.5))
            if !Task.isCancelled { toastMessage = nil }
        }
    }

    // MARK: - Window-Visibility-Aware Polling & On-Demand Logs

    func setMainWindowVisible(_ visible: Bool) {
        isMainWindowOpen = visible
        if visible {
            isMainWindowMiniaturized = false
            isAppHidden = false
        }
        updatePollingForWindowVisibility()
    }

    func refreshStatusOnce() {
        Task { await pollOnce() }
    }

    private func installWindowVisibilityObservers() {
        let nc = NotificationCenter.default
        let names: [Notification.Name] = [
            NSApplication.didHideNotification,
            NSApplication.didUnhideNotification,
            NSWindow.didMiniaturizeNotification,
            NSWindow.didDeminiaturizeNotification,
            NSWindow.didBecomeKeyNotification,
            NSWindow.willCloseNotification,
        ]
        for name in names {
            let obs = nc.addObserver(forName: name, object: nil, queue: .main) { [weak self] note in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    switch note.name {
                    case NSApplication.didHideNotification:
                        self.isAppHidden = true
                    case NSApplication.didUnhideNotification:
                        self.isAppHidden = false
                    case NSWindow.didMiniaturizeNotification:
                        if let w = note.object as? NSWindow, w.title == "Yamabiko" {
                            self.isMainWindowMiniaturized = true
                        }
                    case NSWindow.didDeminiaturizeNotification, NSWindow.didBecomeKeyNotification:
                        if let w = note.object as? NSWindow, w.title == "Yamabiko" {
                            self.isMainWindowOpen = true
                            self.isMainWindowMiniaturized = false
                            self.isAppHidden = false
                        }
                    case NSWindow.willCloseNotification:
                        if let w = note.object as? NSWindow, w.title == "Yamabiko" {
                            self.isMainWindowOpen = false
                            self.isMainWindowMiniaturized = false
                        }
                    default:
                        break
                    }
                    self.updatePollingForWindowVisibility()
                }
            }
            windowObservers.append(obs)
        }
    }

    private var shouldPollTelemetry: Bool {
        isMainWindowOpen && !isAppHidden && !isMainWindowMiniaturized
    }

    private func updatePollingForWindowVisibility() {
        if shouldPollTelemetry {
            if pollTask == nil {
                startPolling()
            }
        } else {
            pollTask?.cancel()
            pollTask = nil
        }
    }

    func refreshLogs() async {
        guard daemonOnline else { return }
        isLoadingLogs = true
        defer { isLoadingLogs = false }
        if let snap: LogsSnapshot = try? await getJSON(path: "/logs") {
            logs = snap.logs
            logCap = snap.logCap
        }
    }

    private func startPolling() {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.pollOnce()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    private func pollOnce() async {
        do {
            let status: DaemonStatusDTO = try await getJSON(path: "/status")
            consecutivePollFailures = 0
            daemonOnline = true
            applyDaemonStatus(status)
        } catch {
            consecutivePollFailures += 1
            if consecutivePollFailures >= 3 {
                daemonOnline = false
                if isConnected {
                    isConnected = false
                    resetMetricsBuffers()
                }
            }
        }
    }

    private func applyDaemonStatus(_ status: DaemonStatusDTO) {
        isConnected = status.running
        activeMode = MacRoutingMode(rawValue: status.mode) ?? .proxy
        utunName = status.utunName
        telemetry = status.telemetry
        logCap = status.telemetry.logCap
        if status.running && status.telemetry.running {
            ingestTelemetry(status.telemetry)
        } else {
            resetMetricsBuffers()
        }
    }

    private func ingestTelemetry(_ snap: TelemetrySnapshot) {
        let now = Date()
        let st = snap.stats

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
        scorecard = ScorecardSummary()
        scorecardSamples.removeAll()
        throughputHistory.removeAll()
        currentDownMbps = 0
        currentUpMbps = 0
        lastBytesDown = 0
        lastBytesUp = 0
        lastSampleDate = nil
    }

    // MARK: - HTTP Helpers (Authenticated Bearer Token)

    private func loadDaemonToken(forceReload: Bool = false) -> String? {
        if !forceReload, let cached = cachedDaemonToken, !cached.isEmpty {
            return cached
        }
        let candidates = [Self.rootDaemonTokenPath, localDaemonTokenURL.path]
        for path in candidates {
            if let raw = try? String(contentsOfFile: path, encoding: .utf8) {
                let tok = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                if !tok.isEmpty {
                    cachedDaemonToken = tok
                    return tok
                }
            }
        }
        cachedDaemonToken = nil
        return nil
    }

    private func performDaemonRequest(_ build: (String?) -> URLRequest) async throws -> (Data, HTTPURLResponse) {
        let firstToken = loadDaemonToken(forceReload: false)
        let (data, resp) = try await session.data(for: build(firstToken))
        guard let http = resp as? HTTPURLResponse else {
            throw NSError(domain: "Daemon", code: 1, userInfo: [NSLocalizedDescriptionKey: "后台服务响应异常"])
        }
        if http.statusCode == 401 {
            // Daemon may have restarted with a new per-boot token or updated console-user token ownership.
            if let refreshed = loadDaemonToken(forceReload: true), refreshed != firstToken {
                let (retryData, retryResp) = try await session.data(for: build(refreshed))
                if let retryHTTP = retryResp as? HTTPURLResponse {
                    return (retryData, retryHTTP)
                }
            }
        }
        return (data, http)
    }

    private func pingDaemon() async -> Bool {
        let url = Self.daemonControlURL.appendingPathComponent("status")
        guard let (_, http) = try? await performDaemonRequest({ tok in
            var req = URLRequest(url: url)
            req.timeoutInterval = 2.0
            if let tok { req.setValue("Bearer \(tok)", forHTTPHeaderField: "Authorization") }
            return req
        }) else { return false }
        return http.statusCode == 200
    }

    private func getJSON<T: Decodable>(path: String, timeout: TimeInterval = 5) async throws -> T {
        let clean = path.hasPrefix("/") ? String(path.dropFirst()) : path
        let url = Self.daemonControlURL.appendingPathComponent(clean)
        let (data, http) = try await performDaemonRequest { tok in
            var req = URLRequest(url: url)
            req.timeoutInterval = timeout
            if let tok { req.setValue("Bearer \(tok)", forHTTPHeaderField: "Authorization") }
            return req
        }
        guard http.statusCode == 200 else {
            throw NSError(domain: "Daemon", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "后台服务响应异常 (\(http.statusCode))"])
        }
        return try JSONDecoder().decode(T.self, from: data)
    }

    private func postJSON<B: Encodable, T: Decodable>(path: String, body: B) async throws -> T {
        let clean = path.hasPrefix("/") ? String(path.dropFirst()) : path
        let url = Self.daemonControlURL.appendingPathComponent(clean)
        let encoded = try JSONEncoder().encode(body)
        let (data, http) = try await performDaemonRequest { tok in
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            if let tok { req.setValue("Bearer \(tok)", forHTTPHeaderField: "Authorization") }
            req.httpBody = encoded
            return req
        }
        if http.statusCode != 200 {
            let errObj = try? JSONDecoder().decode(DaemonErrorDTO.self, from: data)
            throw NSError(domain: "Daemon", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: errObj?.error ?? "请求失败 (\(http.statusCode))"])
        }
        return try JSONDecoder().decode(T.self, from: data)
    }

    private func postRawJSON<B: Encodable>(path: String, body: B) async throws -> Data {
        let clean = path.hasPrefix("/") ? String(path.dropFirst()) : path
        let url = Self.daemonControlURL.appendingPathComponent(clean)
        let encoded = try JSONEncoder().encode(body)
        let (data, http) = try await performDaemonRequest { tok in
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            if let tok { req.setValue("Bearer \(tok)", forHTTPHeaderField: "Authorization") }
            req.httpBody = encoded
            return req
        }
        if http.statusCode != 200 {
            let errObj = try? JSONDecoder().decode(DaemonErrorDTO.self, from: data)
            throw NSError(domain: "Daemon", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: errObj?.error ?? "请求失败 (\(http.statusCode))"])
        }
        return data
    }

    private func postEmpty(path: String) async throws -> Data {
        let clean = path.hasPrefix("/") ? String(path.dropFirst()) : path
        let url = Self.daemonControlURL.appendingPathComponent(clean)
        let (data, _) = try await performDaemonRequest { tok in
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            if let tok { req.setValue("Bearer \(tok)", forHTTPHeaderField: "Authorization") }
            return req
        }
        return data
    }

    // MARK: - Persistence & Runtime Legacy TOML Import (Zero Hardcoded Nodes)

    private func loadConfigWithLegacyMigration() {
        if let raw = try? Data(contentsOf: configURL),
           var loaded = try? JSONDecoder().decode(AppConfig.self, from: raw) {
            if loaded.deviceTunAddr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                loaded.deviceTunAddr = AppConfig.generateDeviceTunAddr()
            }
            if loaded.nodes.isEmpty {
                loaded.activeID = ""
            } else if loaded.activeNode == nil {
                loaded.activeID = loaded.nodes[0].id
            }
            config = loaded
            // Ensure legacy config.json created by older versions is tightened to 0600.
            _ = Darwin.chmod(configURL.path, mode_t(0o600))
            return
        }

        // First launch on a machine that previously ran v1.0.x macOS yamabiko.toml:
        // smoothly import user's own local exits at runtime (zero nodes bundled in app/repo).
        var initial = AppConfig()
        let legacyPath = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config/yamabiko/yamabiko.toml")
        if let toml = try? String(contentsOf: legacyPath, encoding: .utf8) {
            let migrated = parseLegacyTOMLNodes(toml)
            if !migrated.isEmpty {
                initial.nodes = migrated
                initial.activeID = migrated[0].id
            }
        }
        config = initial
        saveConfig()
    }

    private func parseLegacyTOMLNodes(_ toml: String) -> [NodeConfig] {
        func scalar(_ key: String) -> String? {
            for raw in toml.components(separatedBy: .newlines) {
                let line = raw.trimmingCharacters(in: .whitespaces)
                if line.hasPrefix("[") { break }
                if line.hasPrefix("#") || line.isEmpty { continue }
                guard let eq = line.firstIndex(of: "=") else { continue }
                if line[..<eq].trimmingCharacters(in: .whitespaces) == key {
                    var v = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
                    if let hash = v.firstIndex(of: "#") { v = String(v[..<hash]).trimmingCharacters(in: .whitespaces) }
                    if (v.hasPrefix("\"") && v.hasSuffix("\"")) || (v.hasPrefix("'") && v.hasSuffix("'")) {
                        v = String(v.dropFirst().dropLast())
                    }
                    return v
                }
            }
            return nil
        }

        let pw = scalar("password") ?? ""
        let tp = scalar("transport") ?? "auto"
        let sni = scalar("tcp-sni") ?? ""
        let hop = scalar("port-hop") ?? "15000-15999"
        let paths = Int(scalar("paths") ?? "4") ?? 4
        let tunAddr = scalar("tun-addr") ?? ""

        var out: [NodeConfig] = []
        let pattern = #"(?m)^\s*exits\s*=\s*\[([\s\S]*?)\]"#
        if let regex = try? NSRegularExpression(pattern: pattern),
           let m = regex.firstMatch(in: toml, range: NSRange(toml.startIndex..., in: toml)),
           let r = Range(m.range(at: 1), in: toml) {
            let inside = String(toml[r])
            let strRe = try? NSRegularExpression(pattern: #""([^"]*)"|'([^']*)'"#)
            for sm in strRe?.matches(in: inside, range: NSRange(inside.startIndex..., in: inside)) ?? [] {
                let rr = sm.range(at: 1).location != NSNotFound ? sm.range(at: 1) : sm.range(at: 2)
                if let sr = Range(rr, in: inside) {
                    let entry = String(inside[sr])
                    if let eq = entry.firstIndex(of: "=") {
                        var n = NodeConfig.emptyTemplate()
                        n.id = "node-mig-\(out.count)-\(Int64(Date().timeIntervalSince1970))"
                        n.name = String(entry[..<eq]).trimmingCharacters(in: .whitespaces)
                        n.server = String(entry[entry.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
                        n.password = pw
                        n.transport = tp
                        n.tcpSNI = sni
                        n.portHop = hop
                        n.paths = max(1, min(8, paths))
                        n.tunAddr = tunAddr
                        if ServerEndpoint.parse(n.server) != nil {
                            out.append(n)
                        }
                    }
                }
            }
        }
        return out
    }

    private func saveConfig() {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let raw = try? enc.encode(config) {
            _ = Self.writeRestrictedFile(raw, to: configURL, mode: 0o600)
        }
    }

    @discardableResult
    private nonisolated static func writeRestrictedFile(_ data: Data, to url: URL, mode: mode_t) -> Bool {
        let tmpPath = "\(url.path).tmp.\(getpid()).\(UInt32.random(in: 1...UInt32.max))"
        let fd = Darwin.open(tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode)
        guard fd >= 0 else { return false }
        var ok = false
        defer {
            Darwin.close(fd)
            if !ok { _ = Darwin.unlink(tmpPath) }
        }
        guard Darwin.fchmod(fd, mode) == 0 else { return false }
        let wroteAll = data.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return true }
            var sent = 0
            while sent < raw.count {
                let n = Darwin.write(fd, base.advanced(by: sent), raw.count - sent)
                if n <= 0 {
                    if n < 0 && errno == EINTR { continue }
                    return false
                }
                sent += n
            }
            return true
        }
        guard wroteAll else { return false }
        guard Darwin.rename(tmpPath, url.path) == 0 else { return false }
        ok = true
        return true
    }

    private func loadPrefs() {
        if let raw = try? Data(contentsOf: prefsURL),
           let loaded = try? JSONDecoder().decode(MacPreferences.self, from: raw) {
            prefs = loaded
        }
    }

    func savePrefs() {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted]
        if let raw = try? enc.encode(prefs) {
            try? raw.write(to: prefsURL, options: [.atomic])
        }
    }
}

@discardableResult
private func runShell(_ path: String, _ args: [String]) -> (code: Int32, out: String, err: String) {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: path)
    proc.arguments = args
    let outPipe = Pipe()
    let errPipe = Pipe()
    proc.standardOutput = outPipe
    proc.standardError = errPipe
    do {
        try proc.run()
    } catch {
        return (-1, "", error.localizedDescription)
    }
    // Drain stdout and stderr concurrently BEFORE waitUntilExit() so outputs exceeding the
    // 64 KB macOS pipe buffer (e.g., `netstat -rn` with 4,500+ CN bypass routes) never deadlock.
    let outBox = OSAllocatedUnfairLock(initialState: Data())
    let group = DispatchGroup()
    group.enter()
    DispatchQueue.global(qos: .userInitiated).async {
        let data = outPipe.fileHandleForReading.readDataToEndOfFile()
        outBox.withLock { $0 = data }
        group.leave()
    }
    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
    group.wait()
    proc.waitUntilExit()
    let out = String(data: outBox.withLock { $0 }, encoding: .utf8) ?? ""
    let err = String(data: errData, encoding: .utf8) ?? ""
    return (proc.terminationStatus, out, err)
}
