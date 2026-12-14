# Yamabiko (`v2.0.0` Pure Swift Monorepo)

Native **iOS (17+ / iOS 26–27 Liquid Glass)** & **macOS (14+ / macOS 26–27 Liquid Glass)** clients for the `tsubasa-stealth` wire protocol — **100% Pure Swift**, zero Go runtime, zero WKWebView, zero hardcoded nodes.

## Monorepo Layout

```text
yamabiko/
├── packages/
│   ├── TsubasaCore/        # Shared 100% Pure Swift tsubasa-stealth wire engine (iOS + macOS)
│   └── YamabikoShared/     # Shared NodeConfig, lossless tsubasa:// URI codec, Shinkansen themes, Scorecard
├── ios/                    # Pure SwiftUI iOS App + Pure Swift NEPacketTunnelProvider (~1.1 MB IPA)
├── macos/                  # Pure SwiftUI macOS App + MenuBarExtra + Pure Swift YamabikoDaemon (utun + Proxy/Global TUN)
├── docs/
│   └── server-setup-guide.md   # Self-hosted VPS tsubasa-stealth server deployment guide
├── third_party/tsubasa/    # Reference Go server used solely by CI TsubasaVerify Swift <-> Go interop tests
└── .github/workflows/
    ├── build-ios.yml       # Path-filtered iOS CI (Ad Hoc + App Store / TestFlight)
    └── build-macos.yml     # Path-filtered macOS CI (Yamabiko.app + YamabikoDaemon)
```

## Core Architecture

### `packages/TsubasaCore` (Shared Protocol Engine)
- **Apple hardware-accelerated `CryptoKit`**: 1-RTT X25519 + PSK handshake, HKDF-SHA256, AES-256-GCM, RFC 6479 8128-slot anti-replay window.
- **`CommonCrypto` AES-256-CTR Obfuscator**: `quic`, `dtls`, `tls`, `none`.
- **Pure Swift RFC 9106 Argon2id**: 64 MiB, 4 lanes — derived asynchronously off-MainActor in the UI process (never inside the 50 MiB iOS extension ceiling).
- **GF(256) Random Linear FEC + HARQ NACK**: `FECDATAR` piggybacking + adaptive repair rate + receive-side `ReorderBuffer`.
- **Multi-path POSIX UDP + Port Hopping**: Event-driven `DispatchSourceRead` + make-before-break port rotation.
- **Native `Network.framework` (`NWConnection`) TCP/TLS Fallback**: Strict SNI validation with automatic UDP recovery.

### `ios/` (iOS 17–27)
- Pure Swift `NEPacketTunnelProvider` (~6–10 MiB steady-state RSS, Wi-Fi ↔ 5G `defaultPath` handoff, `sleep()`/`wake()` hooks, split `status`/`logs` IPC).
- Native SwiftUI + Swift Charts Liquid Glass UI with 6 JR East Shinkansen themes.

### `macos/` (macOS 14–27)
- **`YamabikoDaemon`** (Pure Swift privileged network helper):
  - Native macOS `utun` (`PF_SYSTEM` / `com.apple.net.utun_control`) powered by Apple's XNU kernel TCP/IP stack.
  - **Proxy Mode (代理模式)**: Scoped `-ifscope utunX` route + local mixed SOCKS5/HTTP (`127.0.0.1:1080`) & HTTP (`127.0.0.1:1081`) proxy with outbound `IP_BOUND_IF -> utunX` and zero-leak RFC 1035 tunnel DNS.
  - **Global TUN Mode (全局 TUN)**: Instant live switch to split-default routes (`0.0.0.0/1` + `128.0.0.0/1`) with automatic physical gateway bypass for the VPS endpoint and LAN subnets, plus automatic DNS save/restore.
- **`Yamabiko.app`**: Native SwiftUI `NavigationSplitView` + `MenuBarExtra` + Swift Charts + one-click helper authorization & macOS System Proxy toggle.

## Local Build & Verification

### 1. Run Pure Swift Wire Verification & Live Swift ↔ Go Interop
```bash
cd packages/TsubasaCore
swift run -c release TsubasaVerify
```

### 2. Build Pure Swift macOS App
```bash
./macos/build.sh            # Produces macos/dist/Yamabiko.app & macos/dist/Yamabiko-macOS-2.0.0.zip
./macos/build.sh --install  # Also installs into /Applications/Yamabiko.app
```

### 3. Deploy Your Own Server Node
See [docs/server-setup-guide.md](docs/server-setup-guide.md) for a step-by-step VPS setup guide and `tsubasa://` share URI format.
