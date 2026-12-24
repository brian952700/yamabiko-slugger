# Yamabiko (`v3.2.0`)

> **Languages**: English | [简体中文](README.zh-CN.md)

Unofficial native multi-platform clients (**iOS**, **macOS**, **Android**, **Windows**) and deployment tooling for the **[`tsubasa`](https://github.com/AFK-in-RL/tsubasa) Wire Protocol v2 (`310.34-yamabiko`)** — built with **Swift + C NEON SIMD (Apple)**, **Kotlin/JVM (Android)**, and **Rust + GPUI (Windows)**, with no Go runtime on clients, no Electron/WebView, and no bundled nodes.

---

## Upstream Attribution & Disclaimer

This repository (`theslugger/yamabiko-slugger`) is an **independent, unofficial native multi-platform client** implementing the [`AFK-in-RL/tsubasa`](https://github.com/AFK-in-RL/tsubasa) transport protocol, inspired by [`AFK-in-RL/yamabiko`](https://github.com/AFK-in-RL/yamabiko). It is **not affiliated with, maintained by, or endorsed by `AFK-in-RL`**.

- **Protocol & reference Go server**: The core protocol design, wire format, congestion control, FEC/HARQ algorithms, and vendored Go server under `third_party/tsubasa/` are Copyright 2026 [AFK-in-RL](https://github.com/AFK-in-RL).
- **Native client protocol engines**: `packages/TsubasaCore/` (Swift + C SIMD), `android/tsubasa-core/` (Kotlin), and `windows/crates/tsubasa-core/` (Rust) are derivative ports of `AFK-in-RL/tsubasa`.
- **Reused icon & logo artwork**: The Apple icon/logo assets in `macos/Assets/{logo.png,logo-night.png,mark.png}` and `ios/Resources/Assets.xcassets/AppIcon.appiconset/AppIcon.png` are reused from [`AFK-in-RL/yamabiko`](https://github.com/AFK-in-RL/yamabiko) (Copyright 2026 AFK-in-RL) under the PolyForm Noncommercial License 1.0.0. Their inclusion does not imply affiliation with, sponsorship by, or endorsement from `AFK-in-RL`.

---

## License

This repository is **source-available** under the **[PolyForm Noncommercial License 1.0.0](LICENSE)** (`PolyForm-Noncommercial-1.0.0`) — **not** an OSI-approved open-source license.

- **Permitted**: Noncommercial use, modification, and redistribution (personal use, research, hobby projects, educational institutions, charities, public research organizations, and government entities as defined by the license).
- **Commercial use prohibited without a separate license**: Any commercial use (including internal business operations or paid VPN/proxy services) requires a separate commercial license from the upstream copyright holder via [AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa).
- **Mandatory notice**: All source and binary redistributions must preserve the [LICENSE](LICENSE) (or its URL) and the verbatim `Required Notice:` line in [NOTICE](NOTICE):
  > `Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)`

Third-party libraries, drivers (including WireGuard LLC's prebuilt `wintun.dll` under the Wintun Prebuilt Binaries License), and datasets (including `gaoyifan/china-operator-ip` under the MIT License) remain governed by their respective licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

## Protocol & Platform Matrix

> [!IMPORTANT]
> **Wire Protocol v2 required (`v3.1.0+`)**: All clients enforce **Wire Protocol v2 (`min=2, max=2`)** and refuse legacy Wire v1 servers (`v1.0.0-rc.*` / `1.2.x`). Deploy or upgrade your Linux node to **`310.34-yamabiko`** using [docs/server-setup.md](docs/server-setup.md) ([中文指南](docs/server-setup-guide.md)).

| Platform | Minimum OS / Arch | Implementation & Key Dependencies | Tunnel / Routing Modes | UI Language |
|---|---|---|---|---|
| **iOS** | iOS `17.0+` (`arm64`) | SwiftUI + Swift Charts + `NEPacketTunnelProvider` + `packages/TsubasaCore` (Swift + C99 constant-time FIPS 203 ML-KEM-768 & ARM64 NEON/EOR3 `CTsubasaGF` GF(256) SIMD + Chrome 158 `-look quic`/`-look tls` + `CryptoKit`/`CommonCrypto`/`Network.framework`) | System VPN (Rule Mode / Global Mode; sandboxed — uses Chrome 158 `-look quic`/`-look tls` + `CapPQ`) | Simplified Chinese (`zh_CN`)* |
| **macOS** | macOS `14.0+` (`arm64` / `x86_64`) | SwiftUI + `MenuBarExtra` + `YamabikoDaemon` (`utun`, authenticated loopback IPC with per-boot Bearer token, root-gated XNU Fake-TCP via `SOCK_RAW` + `/dev/bpf*` + ref-counted `pf` anchor) + `packages/TsubasaCore` | **Proxy Mode** (local SOCKS5/HTTP; opens native `TsubasaStream` directly when `-streams` is negotiated, `utun` fallback otherwise) & **TUN Mode** (`utun`, Rule/Global, optional root Fake-TCP) | Simplified Chinese (`zh_CN`)* |
| **Android** | Android `8.0+` (`API 26–35`, ABI-independent JVM/Kotlin) | Kotlin + Jetpack Compose Material 3 + `VpnService` + Quick Settings Tile + `android/tsubasa-core` (pure Kotlin/JVM FIPS 203 ML-KEM-768 + Chrome 158 `-look quic`/`-look tls`, zero NDK/CGO) + confirmation dialog on `tsubasa://` deep links + optional Root helper | System VPN (Rule Mode / Global Mode + per-app bypass; non-root — uses Chrome 158 `-look quic`/`-look tls` + `CapPQ`) | Simplified Chinese (`zh_CN`)* |
| **Windows** | Windows `10 / 11 / Server` (`x64`) | Rust + `gpui` (Apache-2.0 GPU-accelerated UI) + `yamabiko-daemon` (authenticated loopback IPC with per-boot Bearer token, optional dynamic FFI loader for user-supplied WinDivert 2.2+) + `tsubasa-core` (pure Rust FIPS 203 ML-KEM-768 + Chrome 158 mimicry + `rustls`/`ring`) + `smoltcp` fallback + `YamabikoService` (`%ProgramFiles%\Yamabiko\Service\`) + official WHQL-signed `wintun.dll` 0.14.1 (SHA-256 verified) | **Proxy Mode** (no admin required; native `TsubasaStream` directly when `-streams` is negotiated, `smoltcp` fallback) & **TUN Mode** (`wintun.dll` + Windows Service, Rule/Global, optional Fake-TCP with user-supplied WinDivert) | Simplified Chinese (`zh_CN`)* |
| **Linux Server** | Debian 12/13, Ubuntu 22.04/24.04, Rocky/Alma 9 (`amd64` / `arm64`) | Go `1.27.3+`, vendored `third_party/tsubasa/` (`310.34-yamabiko`, Wire Protocol v2), `nftables` (`inet tsubasa_hop`), `systemd`, `-control` Unix socket | UDP + TCP/TLS + optional Fake-TCP (`-faketcp-listen`) triple-stack + Chrome 158 `-look quic` zero-cert mimicry or `-obfs` + bounded HTTP masquerade + UDP port hopping | CLI (Chinese/English docs) |

\* *Client UI strings are currently in Simplified Chinese; localization PRs are welcome (see [CONTRIBUTING.md](CONTRIBUTING.md)).*

### Protocol Highlights (`tsubasa` Wire v2 / `310.34-yamabiko`)
- **Post-Quantum Hybrid Handshake (`CapPQ` / FIPS 203 ML-KEM-768)**: X25519 + ML-KEM-768 + Argon2id-derived PSK (64 MiB, 4 lanes; derived asynchronously in the UI process so mobile VPN extensions stay within strict memory caps), HKDF-SHA256, AES-256-GCM, and an 8,128-slot anti-replay window — supporting both two-step `TypeKEM (0x0E)` FEC upgrades and 1-RTT hybrid handshakes across all four native clients with zero new external dependencies.
- **Chrome 158 Browser Mimicry (`-look quic` & `-look tls`)**: Native RFC 9001 QUIC v1 Initial (`X25519MLKEM768`/ECH ClientHello) + asymmetric 9 B / 1 B `DataShaper` + `PathJoin`, alongside REALITY-style raw TCP Chrome TLS 1.3 fallback (`-look tls`) requiring **zero local VPS TLS certificates** (unauthenticated probes are relayed to `--look-site`, default `www.cloudflare.com:443`). Fully backward-compatible with legacy `-obfs` (`quic`, `dtls`, `tls`, `none`).
- **End-to-End BBR + Stripe-FEC Streams (`-streams` / `CapStream`)**: TCP traffic runs over end-to-end BBR reliable streams with Stripe-FEC, avoiding TCP-over-TCP congestion collapse; UDP/DNS datagrams use multi-path GF(256) Random Linear FEC + HARQ NACK recovery, with `SayAddrs` (`FieldAddrs4/6`) and seamless make-before-break `SayInPlaceOf` (`FieldPlace`) re-handshakes.
- **Multi-Path UDP, Port Hopping, TCP/TLS Fallback & Triple-Stack Fake-TCP**: Concurrent multi-path UDP sockets (default 4) with make-before-break port hopping (`inet tsubasa_hop`), automatic TCP/TLS fallback, and optional **Fake-TCP** (`-faketcp-listen`) on Linux Server + macOS Root TUN Daemon + Windows Admin Service (user-supplied WinDivert 2.2+).
- **Shinkansen-Inspired Themes & Telemetry**: Real-time throughput charts, Post-Quantum (`PQ`) status badge, multi-path health tracks, and 60-second FEC scorecards across clients.

---

## Quick Start: Deploy & Connect in 3 Minutes

### Step 1 — One-Command Linux VPS Server Deployment

Open these firewall / cloud security group ports on your Linux VPS (Debian 12/13, Ubuntu 22.04/24.04, Rocky/Alma 9, `amd64` or `arm64`):
- **`UDP 15000-15999`** (UDP port-hopping range)
- **`TCP 15300`** (TCP/TLS fallback listener)
- **`TCP 15301`** (optional — only when enabling Fake-TCP via `--faketcp-port 15301`)
- **`TCP 80`** (only needed when issuing a Let's Encrypt certificate via `--domain`)

Download and run the hardened installer (`310.34-yamabiko` / Wire Protocol v2):

```bash
curl -fsSL https://raw.githubusercontent.com/theslugger/yamabiko-slugger/main/scripts/install-node.sh -o yamabiko-node-install.sh

# Option A (Recommended for v3.2.0+): Zero-cert Chrome 158 QUIC/TLS 1.3 mimicry + ML-KEM-768 PQ
sudo bash yamabiko-node-install.sh --look quic --look-site www.cloudflare.com:443 --name MyNode

# Option A+ (Triple-stack): Chrome 158 mimicry + optional Fake-TCP listener (UDP + TLS + Fake-TCP on one TUN)
sudo bash yamabiko-node-install.sh --look quic --look-site www.cloudflare.com:443 --faketcp-port 15301 --name MyNode

# Option B (Traditional CA-verified TLS): Let's Encrypt cert + strict outer SNI verification + HTTP masquerade
sudo bash yamabiko-node-install.sh --domain vpn.example.com --name MyNode

# Option C (Default zero-flag install): UDP + self-signed TCP/TLS dual-stack + HTTP masquerade + UDP 15000-15999 hop
sudo bash yamabiko-node-install.sh
```

When installation completes, the script automatically prints your ready-to-import **`tsubasa://`** share URI. For advanced options, custom certificates, and Wire v1 → v2 upgrades, see [docs/server-setup.md](docs/server-setup.md) ([中文部署指南](docs/server-setup-guide.md)).

### Step 2 — Install Clients & Import `tsubasa://`

Download the latest release assets from **[GitHub Releases (`releases/latest`)](https://github.com/theslugger/yamabiko-slugger/releases/latest)**, then import the `tsubasa://` link printed in Step 1:

- **macOS (`macOS 14.0+`)**: Install `Yamabiko-macOS-vX.Y.Z-arm64.dmg` (drag `Yamabiko.app` into `/Applications`). If macOS Gatekeeper warns on an ad-hoc signed build, run:
  ```bash
  xattr -cr /Applications/Yamabiko.app
  ```
- **Windows (`Windows 10 / 11 / Server x64`)**: Run `Yamabiko-Windows-vX.Y.Z-x64-Setup.exe` (Admin Inno Setup installer) or extract `Yamabiko-Windows-vX.Y.Z-x64-Portable.zip`.
- **Android (`Android 8.0+ / API 26–35`)**: Install `Yamabiko-Android-vX.Y.Z.apk` (signed Release APK).
- **iOS (`iOS 17.0+`, Unsigned IPA — Self-Sign)**: Download `Yamabiko-iOS-vX.Y.Z-unsigned.ipa`:
  - **TrollStore**: Install directly — the IPA embeds `Network Extensions (packet-tunnel-provider)` entitlements so TrollStore preserves VPN tunnel capability out of the box.
  - **Paid Apple Developer Certificate (Feather / ESign / Sideloadly / Xcode)**: Sign both the main app (`<your.bundle.id>`) and `PlugIns/PacketTunnel.appex` (`<your.bundle.id>.tunnel`) with the **`Network Extensions (packet-tunnel-provider)`** entitlement (matching `App Groups` `group.<your.bundle.id>` is optional and supported; Yamabiko requires no hardcoded App Group and automatically derives `<your.bundle.id>.tunnel` from your signed Bundle ID at runtime without recompiling).
  - **Free 7-day Apple ID caveat**: Free personal Apple IDs cannot sign `NEPacketTunnelProvider` Network Extensions; use **TrollStore**, a **paid Apple Developer certificate** with Network Extensions enabled, or build locally in **Xcode** with a paid developer team.

### Step 3 — Common Node Maintenance

```bash
sudo bash yamabiko-node-install.sh --status      # Check service health, /v1/users, /v1/flows, hop counters & logs
sudo bash yamabiko-node-install.sh --show-link   # Reprint the tsubasa:// share URI
sudo bash yamabiko-node-install.sh --upgrade     # Lossless Wire v2 server upgrade (preserves PSK & config)
sudo bash yamabiko-node-install.sh --uninstall   # Cleanly remove service, nft/UFW rules, config & script-created swap/zram
```

---

## Monorepo Layout

```text
yamabiko-slugger/
├── packages/
│   ├── TsubasaCore/          # Swift + C ARM64 NEON (CTsubasaGF) Wire v2 engine (iOS + macOS)
│   └── YamabikoShared/       # Shared NodeConfig, tsubasa:// URI parser/exporter, Shinkansen-inspired themes, Scorecard
├── ios/                      # SwiftUI iOS App + NEPacketTunnelProvider (XcodeGen project.yml)
├── macos/                    # SwiftUI macOS App + MenuBarExtra + YamabikoDaemon + build.sh
├── android/
│   ├── tsubasa-core/         # Kotlin/JVM Wire v2 engine + live Go interop tests
│   └── app/                  # Jetpack Compose Material 3 Android App + VpnService + Quick Settings Tile
├── windows/
│   ├── crates/tsubasa-core/  # Rust Wire v2 engine (ring/rustls) + live Go interop tests
│   ├── crates/yamabiko-daemon/ # Windows Proxy/WinTun TUN daemon + Windows Service (--install-service)
│   ├── crates/yamabiko-app/  # Rust + GPUI native Windows desktop UI
│   └── installer/yamabiko.iss  # Inno Setup 6 x64 installer definition
├── third_party/tsubasa/      # Vendored AFK-in-RL/tsubasa (310.34-yamabiko) + Go interopserver
├── scripts/
│   ├── install-node.sh       # Hardened one-command Linux VPS deployment script (v310.34 / Wire v2)
│   └── update-rules.py       # China IPv4 split-routing generator (gaoyifan/china-operator-ip, MIT)
├── docs/
│   ├── server-setup.md       # Self-hosted Linux VPS deployment guide (English)
│   └── server-setup-guide.md # Self-hosted Linux VPS deployment guide (简体中文)
├── .github/
│   ├── workflows/
│   │   ├── ci.yml            # Public-safe PR & main CI on GitHub-hosted runners
│   │   ├── build-ios.yml     # iOS IPA build & optional TestFlight workflow
│   │   ├── build-macos.yml   # macOS DMG build workflow
│   │   ├── build-android.yml # Android APK build workflow
│   │   ├── build-windows.yml # Windows x64 Portable ZIP + Inno Setup workflow
│   │   ├── release.yml       # Multi-platform GitHub Release workflow
│   │   └── update-rules.yml  # Weekly MIT GeoIP baseline sync PR workflow
│   ├── ISSUE_TEMPLATE/
│   └── PULL_REQUEST_TEMPLATE.md
├── LICENSE                   # PolyForm Noncommercial License 1.0.0
├── NOTICE                    # Mandatory upstream Required Notice & attribution
├── THIRD_PARTY_NOTICES.md    # Third-party library, Wintun PBL & dataset notices
├── CHANGELOG.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── SECURITY.md
```

---

## Scope, Trade-offs & Known Limitations

We prefer transparent engineering trade-offs over marketing claims:

1. **Single-Node L3/Stream VPN Client (Not Clash / sing-box / Surge)**:
   - Yamabiko is a focused single-node client for `tsubasa`. It does **not** support multi-protocol backends (VMess/VLESS/Trojan/Shadowsocks), policy groups, proxy chaining, or arbitrary user-scripted rule engines.
2. **China IPv4 Split-Routing Baseline & Mobile Route Ceilings**:
   - Embedded baseline generated from [`gaoyifan/china-operator-ip`](https://github.com/gaoyifan/china-operator-ip) (`china.txt`, **MIT License**, `2026-12-24` snapshot): **4,111** collapsed IPv4 CIDRs covering **285,107,711** IPv4 addresses.
   - Because mobile OS VPN APIs enforce practical routing-table limits, Rule Mode bypass coverage differs by platform:
     - **macOS TUN & Windows WinTun (`<= /32`)**: **4,111 / 4,111 CIDRs (100%)** bypassed at the OS routing table.
     - **iOS (`<= /18`)**: **1,102 / 4,111 CIDRs (26.8%)**, covering **279,871,488 IPs (98.16%)** directly; the remaining 3,009 smaller `/19`–`/24` prefixes (1.84%) still traverse the TUN interface.
     - **Android 13+ / API 33+ (`<= /19`)**: **1,355 / 4,111 CIDRs (33.0%)**, covering **281,944,064 IPs (98.89%)** via `excludeRoute`; the remaining 2,756 prefixes (1.11%) traverse TUN (mitigated for bypassed apps via `addDisallowedApplication`).
     - **Android 8–12 / API 26–32 (`<= /17` complement)**: **932 / 4,111 CIDRs (22.7%)**, covering **277,086,208 IPs (97.19%)**; the remaining 3,179 prefixes (2.81%) traverse TUN.
   - Runtime auto-updates fetch `china.txt` from `gaoyifan/china-operator-ip` (MIT) and enforce prefix bounds (rejecting prefixes `< /8`, default routes, and RFC 1918/loopback/link-local/CGNAT ranges).
3. **Stateful User-Space TCP Bridge & DNS Caches**:
   - Clients are **stateful**, not zero-memory forwarders: `LocalTCPBridge` terminates TUN TCP flows into native `TsubasaStream`s (capped at 512 concurrent flows on iOS/Android and 1,024 on macOS/Windows), alongside `PacketDNSInterceptor` (512-entry DNS cache), macOS `TunnelDNSResolver` (1,024-entry cache), and `smoltcp` on Windows when `-streams` is off. Memory usage scales with active concurrent flows.
4. **Unified `AAAA` / `SVCB` / `HTTPS` Suppression on IPv4-Only Tunnels**:
   - All four clients consistently synthesize empty `NOERROR` responses for **`AAAA` (28)**, **`SVCB` (64)**, and **`HTTPS` (65)** DNS queries by default (`suppressHTTPSSVCB = true`). This prevents IPv6 connection stalls (`ipv6hint`) and keeps HTTP traffic on end-to-end BBR `TsubasaStream` (TCP) instead of shifting to HTTP/3 (QUIC over UDP/FEC). Trade-off: ECH and `alpn=h3` discovery via HTTPS records are suppressed while enabled.
5. **Rule Mode DNS Privacy, LAN/Intranet & TCP:53 Behavior**:
   - **Fast-path lists**: **261 direct China domain suffixes** resolve via domestic DNS (`223.5.5.5` / `119.29.29.29`), while **61 curated proxy fast-path domain suffixes** bypass domestic DNS entirely and resolve exclusively through the encrypted tunnel (`1.1.1.1` / server-side stream `OPEN`).
   - **Unlisted domains & Strict Privacy DNS**: By default in Rule Mode, unknown `A` domains not in either list race domestic UDP:53 against encrypted tunnel DNS for split-routing classification. If you require zero domestic DNS queries for unlisted overseas domains, enable **Strict Privacy DNS** (only the 261 direct suffixes query domestic DNS; all unknown domains go exclusively through the encrypted tunnel) or use **Global Mode**.
   - **LAN / Corporate Intranet caveat**: TUN Rule Mode uses hardcoded public domestic resolvers (`223.5.5.5`/`119.29.29.29`) and rejects RFC 1918 replies in `isDirectPublicIPv4`, so private dotted intranet domains (e.g. `*.corp.internal`) will not resolve via your router's DHCP DNS in TUN Rule Mode (Proxy Mode falls back to OS resolution for `.local`, `.lan`, and single-label names).
   - **TCP:53**: `PacketDNSInterceptor` intercepts UDP:53 only (never caching truncated `TC=1` replies); TCP:53 queries to `virtualDNSIP` are forwarded by `LocalTCPBridge` directly to remote tunnel DNS.
6. **Chrome 158 Mimicry vs. Outer TLS SNI / Self-Signed Certificates**:
   - In **`--look quic`** mode (`v3.2.0+`), no local TLS certificate is required: both UDP (`-look quic`) and TCP fallback (`-look tls`) authenticate peers cryptographically with X25519 + ML-KEM-768 inside Chrome 158 ClientHello frames while forwarding unauthenticated active probes to `--look-site` (default `www.cloudflare.com:443`).
   - In traditional **`-obfs`** mode, when `sni` is set (deployed with `--domain` or a CA-signed certificate), all clients enforce strict outer TLS certificate chain and hostname verification (`&insecure=1` never overrides `sni`). When `sni` is empty (the default self-signed certificate mode of `scripts/install-node.sh`), outer TLS skips CA verification and may fall back to plaintext outer TCP; inner confidentiality and authentication still rely on X25519 + ML-KEM-768 + PSK, but outer TLS is not protected against active MITM. Prefer `--look quic` or `--domain` in production.
7. **IPv4-Only Exit (`Refuser6`)**:
   - Tunnels intentionally operate IPv4-only and immediately refuse IPv6 packets via `Refuser6` so dual-stack applications fall back to IPv4 without Happy Eyeballs timeouts.
8. **Protocol Coverage, Fake-TCP Platform Limits & Remaining Unported Upstream Features**:
   - **`CapPQ` (FIPS 203 ML-KEM-768)**, **`-look quic`**, and **`-look tls`** Chrome 158 mimicry are **fully implemented natively across all four clients** (iOS, macOS, Android, Windows) with zero new external dependencies.
   - **`Fake-TCP`** is supported on **Linux Server** (`-faketcp-listen`), **macOS Root TUN Daemon** (`SOCK_RAW` + `/dev/bpf*` + ref-counted `pf` anchor), and **Windows Admin Service** (requires user-supplied official WHQL-signed **WinDivert 2.2+** `WinDivert.dll` + `WinDivert64.sys` placed next to `yamabiko-daemon.exe` before installing `YamabikoService` — **never bundled** in this repository or release archives due to LGPLv3/GPLv2 licensing).
   - **iOS (`NEPacketTunnelProvider` sandbox)** and **non-root Android (`VpnService`)** cannot open raw sockets due to OS kernel limits; Fake-TCP links automatically fall back to UDP / TCP-TLS while retaining full Chrome 158 `-look quic` / `-look tls` + `CapPQ` support.
   - **Remaining upstream `AFK-in-RL/tsubasa` features not yet ported**: multi-hop relay chains (`CapCarry` / `CapHops`, `via=`), HTTP/base64 subscription auto-fetch, and IPv6 exit TUN.
9. **`tsubasa://` URI Scope**:
   - Share URIs exchange core connection parameters (`user`/PSK, `host:port`, `look`, `obfs`, `hop`, `sni`/`look_name`, `transport` [`auto`/`udp`/`tcp`/`faketcp`/`faketcp-auto`], `faketcp`, `pq`, plus `tun`/`ip` and `paths` on import). Advanced per-node tuning parameters (`tunMTU`, `portHopInterval`, `fec*`, `reorder`, `keepalive`, `dns`) are intentionally kept client-local rather than serialized into share links.

---

## Build from Source

Clone the repository first:

```bash
git clone https://github.com/theslugger/yamabiko-slugger.git
cd yamabiko-slugger
```

### 1. Linux Server (`third_party/tsubasa` — Go `1.27.3+`)

```bash
cd third_party/tsubasa
go test -count=1 ./...

# Cross-compile Linux amd64 server binary (use GOARCH=arm64 for ARM64 VPS)
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local \
  go build -trimpath -ldflags "-s -w" -o tsubasa-tun ./cmd/tsubasa-tun
```

For full VPS deployment (systemd, dual-stack UDP + TCP/TLS, `inet tsubasa_hop`, UFW/nftables, and Wire v2 upgrade steps), see [docs/server-setup.md](docs/server-setup.md) ([中文部署指南](docs/server-setup-guide.md)).

### 2. macOS (`macos/` — macOS `14.0+`, Swift `5.10+`, Go `1.27.3+` for live interop tests)

```bash
# Run Swift wire verification & live Swift <-> Go interop suite
(cd packages/TsubasaCore && swift run -c release TsubasaVerify)

# Build Yamabiko.app, YamabikoDaemon, and macos/dist/Yamabiko-macOS-v3.2.0-<arch>.dmg
./macos/build.sh

# Optional: also copy Yamabiko.app into /Applications/
./macos/build.sh --install
```

### 3. iOS (`ios/` — macOS + Xcode `16+` + XcodeGen)

```bash
brew install xcodegen

# Run TsubasaCore verification & live Go interop suite
(cd packages/TsubasaCore && swift run -c release TsubasaVerify)

# Generate ios/Yamabiko.xcodeproj (create ios/Local.xcconfig to override Bundle ID / Team ID for signing)
(cd ios && xcodegen generate --spec project.yml)
open ios/Yamabiko.xcodeproj
```

For automated Ad-Hoc or TestFlight builds using your own Apple Developer account secrets, see [.github/workflows/build-ios.yml](.github/workflows/build-ios.yml).

### 4. Android (`android/` — JDK `17` + Android SDK `API 35` + Go `1.27.3+` for live interop tests)

```bash
cd android
./gradlew :tsubasa-core:test          # Runs Kotlin unit tests & live Kotlin <-> Go interop tests
./gradlew :app:assembleDebug          # Builds local debug APK (no release keystore needed)

# Signed release APK (CI sets ANDROID_REQUIRE_RELEASE_SIGNING=true to fail-closed if keystore is missing):
ANDROID_KEYSTORE_PATH=/path/to/release.jks \
ANDROID_KEYSTORE_PASSWORD=... \
ANDROID_KEY_ALIAS=... \
ANDROID_KEY_PASSWORD=... \
./gradlew :app:assembleRelease
```

### 5. Windows (`windows/` — Windows `10/11 x64`, Rust stable MSVC, Go `1.27.3+` for live interop tests)

```powershell
cd windows
cargo test --locked -p tsubasa-core
cargo test --locked -p yamabiko-daemon
cargo build --release --workspace
```

Place the official WHQL-signed `wintun.dll` (0.14.1 `amd64`) and `WINTUN-LICENSE.txt` (renamed from `wintun/LICENSE.txt` in `wintun-0.14.1.zip` from [wintun.net](https://www.wintun.net/)), along with root `LICENSE`, `NOTICE`, and `THIRD_PARTY_NOTICES.md`, next to `Yamabiko.exe` and `yamabiko-daemon.exe` for portable use, or compile `windows/installer/yamabiko.iss` with Inno Setup 6 (see [.github/workflows/build-windows.yml](.github/workflows/build-windows.yml) for the exact SHA-256-verified packaging steps). To optionally enable **Fake-TCP** in Windows Admin Service mode, place user-supplied official WHQL-signed **WinDivert 2.2+** (`WinDivert.dll` + `WinDivert64.sys`, obtained directly from upstream — never bundled in this repo or releases) alongside `yamabiko-daemon.exe` before installing `YamabikoService`.

---

## Security & Contributing

- **Security disclosures**: Please review [SECURITY.md](SECURITY.md) before reporting vulnerabilities.
- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Core transport protocol changes belong upstream at [AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa).
- **Release history**: See [CHANGELOG.md](CHANGELOG.md).
