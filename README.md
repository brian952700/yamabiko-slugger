# Yamabiko iOS (`v2.0.0` Pure Swift)

Native iOS 17+ / iOS 26 Liquid Glass VPN client for the `tsubasa-stealth` protocol — **100% pure Swift**, zero Go runtime, zero WKWebView.

## Architecture

- **`Packages/TsubasaCore`**: Pure Swift `tsubasa-stealth` wire-protocol engine (100% wire-compatible with Go `tsubasa-stealth` servers):
  - Apple hardware-accelerated `CryptoKit` (1-RTT X25519 + PSK, HKDF-SHA256, AES-256-GCM, RFC 6479 8128-counter anti-replay window)
  - `CommonCrypto` AES-256-CTR obfuscator (`quic`, `dtls`, `tls`, `none`)
  - Pure Swift RFC 9106 Argon2id (64 MiB, 4 lanes — derived asynchronously in Main App only)
  - GF(256) Random Linear FEC + HARQ NACK + `FECDATAR` piggybacking + receive-side ReorderBuffer
  - Multi-path POSIX UDP (`DispatchSourceRead`) + zero-drop make-before-break port hopping
  - Native `Network.framework` (`NWConnection`) TCP/TLS stream fallback with strict SNI validation
- **`Extension/`**: Pure Swift `NEPacketTunnelProvider` (~6–10 MiB RSS, `defaultPath` Wi-Fi ↔ 5G handoff, `sleep()`/`wake()` battery hooks, split `status`/`logs` IPC).
- **`App/`**: Pure native SwiftUI + Swift Charts app following Apple iOS 26/27 Liquid Glass HIG, with 6 JR East Shinkansen themes and lossless `tsubasa://` node import/export.

## Verification

```bash
cd Packages/TsubasaCore
swift run -c release TsubasaVerify
```

Builds signed Ad Hoc and App Store (TestFlight) IPAs via XcodeGen + `xcodebuild` in `.github/workflows/build-ios.yml`.
