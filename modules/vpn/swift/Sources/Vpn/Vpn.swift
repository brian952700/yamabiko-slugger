import Foundation
import NetworkExtension

func makeController() throws -> any Controller {
    #if os(iOS)
    return AppleVPNController()
    #else
    // On desktop preview (macOS without NE entitlement), signal unsupported cleanly
    // while keeping AppleVPNController type-checked by Swift at build time.
    _ = AppleVPNController.self
    throw NativeError.unsupported
    #endif
}

final class AppleVPNController: Controller {
    private var providerBundleID: String {
        let base = Bundle.main.bundleIdentifier ?? "com.afkinrl.yamabiko"
        return base + ".tunnel"
    }

    private func loadOrCreateManager() async throws -> NETunnelProviderManager {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        if let existing = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerBundleID
        }) {
            return existing
        }
        if let first = managers.first {
            return first
        }
        return NETunnelProviderManager()
    }

    private func findExistingManager() async throws -> NETunnelProviderManager? {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        if let existing = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerBundleID
        }) {
            return existing
        }
        return managers.first
    }

    func connect(configJSON: String) async throws {
        let manager = try await loadOrCreateManager()

        var serverAddr = ""
        var nodeName = "Yamabiko"
        if let data = configJSON.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            if let s = obj["server"] as? String, !s.isEmpty { serverAddr = s }
            if let n = obj["name"] as? String, !n.isEmpty { nodeName = "Yamabiko (\(n))" }
        }
        guard !serverAddr.isEmpty else {
            throw NSError(
                domain: "YamabikoVPN",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Missing server address"]
            )
        }

        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = providerBundleID
        proto.serverAddress = serverAddr
        proto.providerConfiguration = ["config": configJSON]

        manager.protocolConfiguration = proto
        manager.localizedDescription = nodeName
        manager.isEnabled = true

        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()

        guard let session = manager.connection as? NETunnelProviderSession else {
            throw NSError(
                domain: "YamabikoVPN",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "NETunnelProviderSession unavailable"]
            )
        }
        try session.startVPNTunnel(options: nil)
    }

    func disconnect() async throws {
        guard let manager = try await findExistingManager() else { return }
        manager.connection.stopVPNTunnel()
    }

    func query() async throws -> State {
        guard let manager = try await findExistingManager() else {
            return State(status: "disconnected", connectedDate: 0, telemetryJSON: "")
        }
        let st = statusString(manager.connection.status)
        let ts = Int64(manager.connection.connectedDate?.timeIntervalSince1970 ?? 0)

        var telemetry = ""
        if manager.connection.status == .connected || manager.connection.status == .connecting || manager.connection.status == .reasserting,
           let session = manager.connection as? NETunnelProviderSession {
            telemetry = await requestTelemetry(session: session)
        }
        return State(status: st, connectedDate: ts, telemetryJSON: telemetry)
    }

    private func requestTelemetry(session: NETunnelProviderSession) async -> String {
        await withCheckedContinuation { continuation in
            let req = Data("status".utf8)
            do {
                try session.sendProviderMessage(req) { responseData in
                    if let d = responseData, let s = String(data: d, encoding: .utf8) {
                        continuation.resume(returning: s)
                    } else {
                        continuation.resume(returning: "")
                    }
                }
            } catch {
                continuation.resume(returning: "")
            }
        }
    }

    private func statusString(_ s: NEVPNStatus) -> String {
        switch s {
        case .invalid: return "invalid"
        case .disconnected: return "disconnected"
        case .connecting: return "connecting"
        case .connected: return "connected"
        case .reasserting: return "reasserting"
        case .disconnecting: return "disconnecting"
        @unknown default: return "unknown"
        }
    }
}
