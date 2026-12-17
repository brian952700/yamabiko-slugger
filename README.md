# Yamabiko (`v2.2.0` Pure Native Monorepo)

Native **iOS (17+)**, **macOS (14+)**, **Windows (10/11/Server x64)**, and **Android (8.0+ / API 26–35)** clients for the `tsubasa-stealth` wire protocol (`v1.0.0-rc.2.1` Streams BBR + Tail-FEC + 0 Hz idle quiescence) — **100% Pure Swift (Apple) + 100% Pure Rust & GPUI (Windows) + 100% Pure Kotlin (Android)**, zero Go runtime, zero Electron / WebView, zero hardcoded nodes.

## Monorepo Layout

```text
yamabiko/
├── packages/
│   ├── TsubasaCore/        # Shared 100% Pure Swift tsubasa-stealth wire & Streams engine (iOS + macOS)
│   └── YamabikoShared/     # Shared NodeConfig, lossless tsubasa:// URI codec, Shinkansen themes, Scorecard
├── ios/                    # Pure SwiftUI iOS App + Pure Swift NEPacketTunnelProvider (~1.1 MB IPA)
├── macos/                  # Pure SwiftUI macOS App + MenuBarExtra + Pure Swift YamabikoDaemon (utun + Proxy/TUN)
├── windows/                # Pure Rust + GPUI Desktop App + YamabikoDaemon (Proxy + WinTun TUN + Service)
├── android/
│   ├── tsubasa-core/       # 100% Pure Kotlin/JVM tsubasa-stealth wire & Streams engine
│   └── app/                # Jetpack Compose Material 3 Android App + VpnService + Quick Settings Tile
├── scripts/
│   ├── install-node.sh     # One-click Linux VPS deployment script (v1.2.0-idle-quiesce + Streams + port-hop)
│   └── update-rules.py     # Weekly China IPv4/domain split-routing ruleset generator
├── docs/
│   └── server-setup-guide.md   # Self-hosted VPS tsubasa-stealth server deployment guide
├── third_party/tsubasa/    # Reference Go server (v1.2.0-yamabiko) for VPS deployment & CI interop tests
└── .github/workflows/
    ├── build-ios.yml       # Path-filtered iOS CI (Ad Hoc + App Store / TestFlight)
    ├── build-macos.yml     # Path-filtered macOS CI (Yamabiko.app + YamabikoDaemon)
    ├── build-windows.yml   # Path-filtered Windows x64 MSVC CI (Setup.exe + Portable.zip)
    ├── build-android.yml   # Path-filtered Android CI (TsubasaCore Kotlin tests + Release APK)
    └── release.yml         # Multi-platform GitHub Release workflow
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

### `android/` (Android 8.0+ / API 26–35)
- **`android/tsubasa-core`** (100% Pure Kotlin/JVM library, zero NDK/CGO):
  - Exact 1:1 port of `packages/TsubasaCore`: pure Kotlin RFC 9106 Argon2id + RFC 7748 X25519, hardware-accelerated `AES/GCM/NoPadding` & `AES/CTR/NoPadding`, GF(256) Random Linear FEC + HARQ NACK, `SizeWindowCalibrator`, mobile 5G-hardened multi-path UDP + port hopping, and strict-SNI TCP/TLS fallback.
- **`android/app`** (Jetpack Compose Material 3):
  - `YamabikoVpnService`: Standard Android `VpnService` (works on both non-rooted and rooted devices) with `protect()` + `addDisallowedApplication`, Android 13+ private LAN/VPS `excludeRoute`, Wi-Fi ↔ 5G `ConnectivityManager.NetworkCallback` seamless handoff, and Quick Settings Tile.
  - Optional Root helper (`su`): automatically detects root and supports silent `appops set ACTIVATE_VPN allow` so rooted devices start the tunnel with zero system dialog friction.
  - Native Material 3 Compose UI with the same 6 JR East Shinkansen themes, 60s FEC Scorecard, real-time Bezier Throughput Chart, Multi-Path Tracks, and cross-platform `tsubasa://` URI import/export & deep linking.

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

### 3. Test & Build Pure Kotlin Android APK
```bash
cd android
./gradlew :tsubasa-core:test          # Runs Go/Swift golden-vector unit tests on JVM
./gradlew :app:assembleRelease        # Produces app/build/outputs/apk/release/app-release.apk
```

### 4. Deploy Your Own Server Node
See [docs/server-setup-guide.md](docs/server-setup-guide.md) for a step-by-step VPS setup guide and `tsubasa://` share URI format.
