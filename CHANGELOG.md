# Changelog

All notable changes to **Yamabiko (`theslugger/yamabiko-slugger`)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses semantic versioning for client releases alongside vendored `tsubasa` wire-protocol generation versions.

---

## [Unreleased]

---

## [3.3.0] - 2026-12-25

### Upstream `v312.25` Protocol Core (`Cap312`, `CapBack` & Wire Interop Fixes)
- **`Cap312` (`1<<15`) Wire Efficiency, Multi-Path Striping & Brief Interactive Stripes**: Implemented `tsubasa v312.25` compact wire formats natively across Swift (`packages/TsubasaCore`), Kotlin (`android/tsubasa-core`), and Rust (`windows/crates/tsubasa-core`):
  - 8-byte `ShortHeader` (24 B AEAD overhead with 24-bit `nearest()` reconstruction), zero-overhead plain / 5 B TLS `obfs.Short` (automatically withholding `Cap312` when legacy `obfs=quic`/`dtls` is active so `v312.25` servers fall back seamlessly), `DataShaper.Short()` / `RecordShaper.Short()`, and short tunnel frames (`0x13`–`0x16` with SplitMix64 FEC seed).
  - Fake-TCP `Cap312` `PSH`-elision on interior TLS-record segments and receive-side TLS record uncoalescing.
  - Stream v312 frames (`0x10`–`0x1F`), multi-path `lane` stream striping with shared-bottleneck detection, dedicated **brief** interactive/datagram stripes (`briefSpan=8ms`) with `haste` post-idle burst pacing, passive length-drop detection (`PROBE` round 0), BBR `mood`/spell-loss resilience & `thirds`/`giveWay` fairness, hole-aware `kept()` window credit, `creditStep=32`, ordered `Stream.Cut()` RST draining, and `maxStreams` raised to `4096` on desktop (keeping Jetsam-safe mobile bridge caps).
- **`CapBack` (`1<<12`) QUIC Browser Lifecycle & 0-RTT Resume**: Added 29 s idle flow retirement (`27 s` keepalive while active, 24 h session retention), `0xd0` 0-RTT early-data resume behind fake `pre_shared_key` + `early_data` extensions, `fieldPath(Back=1)` / `fieldHere` reply handling, per-flow CIDs, and 15 min default session hop under `-look` (`0` disables).
- **Critical Protocol Fixes (`SynToken`, PR #26, PR #27, PR #30)**:
  - **Always-signed Fake-TCP `SynToken`**: Removed the `!lookEnabled` random ISN fallback in Swift (`SynToken.swift`) and Rust (`syntoken.rs`) so Fake-TCP clients with `-obfs` are never rejected as strangers by `v312.25` `-look-site` servers.
  - **Upstream PR #26 / #27 / #30**: Fixed stream connection-window leak on trailing data after local `Close` (PR #26), cleared stale BBR `qProbe` at `beginCycle` (PR #27), and handled Careful Resume `cr.sent == 0` retreat in `crJudge` (PR #30) across Swift, Kotlin, and Rust.

### Linux Server (`312.25-yamabiko`, Go `1.27.5`) & Installer
- Upgraded vendored `third_party/tsubasa/` and `scripts/install-node.sh` to upstream **`AFK-in-RL/tsubasa v312.25`** (`e70cc8c`, **Go `1.27.5`**), gaining **server auto-disguise** (serving plain, `-obfs`, `-look quic`, and Fake-TCP TLS clients simultaneously on one port with dynamic SNI mirroring), Linux Fake-TCP TSO (`AF_PACKET`/`PACKET_VNET_HDR`) + `sendmmsg` batching + `nf_conntrack` `BE_LIBERAL` + IPv6/multi-path Fake-TCP, automatic cgroup/RAM `GOMEMLIMIT=75%` memory shedding, and systemd `CAP_NET_BIND_SERVICE` + `ExecReload=/bin/kill -HUP $MAINPID`.
- **Preserved Triple-Stack TCP/TLS Overlay**: Vanilla upstream `v312.25` removed TCP/TLS stream transport (`-tcp-listen`); Yamabiko carries forward a clean `streamconn` + `relay/stream.go` + `relay/masquerade.go` (`RunTripleTunServer`) overlay wired into `v312.25`'s shared `tunHub` and `ListenWire("auto")` so sandboxed iOS (`NEPacketTunnelProvider`) and non-root Android (`VpnService`) retain UDP-blocked TCP/TLS fallback alongside bounded HTTP masquerade.
- Fixed `scripts/install-node.sh` so `--upgrade` honors explicit CLI flag overrides (`--look`, `--look-site`, `--faketcp-port`, `--tcp-port`) and `--binary /usr/local/bin/tsubasa-tun` skips redundant same-file `install` copies.

### Cross-Platform Client Upgrades (iOS, macOS, Android, Windows)
- **`fec.min = 0` Default**: Changed default `fecMin` from `1` to `0` across all four platforms and removed Swift/Kotlin `<= 0 -> 1` clamps, eliminating wasted repair bytes on 0%-loss links.
- **Active HTTP/3 Refusal (`noHTTP3`)**: Ported stateless RFC 9000 QUIC Version Negotiation (`0x1a2a3a4a`) responder on outbound UDP:443 QUIC Initials across all four TUN dataplanes when streams are enabled (catching cached `Alt-Svc: h3`, DoH browsers, and Global Mode), with an optional **"Allow HTTP/3"** toggle in Settings.
- **Layer-3 `linkOnly` Multicast & Broadcast Filter**: Dropped outbound IPv4 multicast (`224.0.0.0/4`) and TUN subnet broadcast packets at Layer 3 in all four TUN loops to prevent idle chatter and improve mobile battery life.
- **`tsubasa://` `ip=.0/24` Subnet Auto-Pick & `also=` Multi-Address**: Auto-pick a valid host IP when `-multi -link` emits a masked network CIDR (`ip=10.9.0.0/24`), and parse/preserve comma-separated `also=` extra server addresses (`CarryFew=0x40`) across all four clients.
- **Nodes Batch UDP RTT Probe**: Added one-click non-root-safe UDP reachability probing and RTT badges in Nodes UI across all four clients (never loading WinDivert or arming PF for probes; marking unanswered Fake-TCP nodes cleanly rather than dead).
- **Hidden-Window Telemetry Polling Pause**: Paused 1 Hz status/telemetry polling when windows are closed, minimized to tray, or backgrounded on macOS, Windows, and Android (matching iOS background suspension).

### Platform-Specific Improvements & CI
- **iOS (TrollStore Unsigned IPA IPC Entitlements & Disconnect Reporting)**:
  - Fixed `.github/workflows/build-ios.yml` and `.github/workflows/release.yml` unsigned IPA ad-hoc signing to stamp `application-identifier` (`TROLLTROLL.<bundleId>` / `TROLLTROLL.<extBundleId>`) and `com.apple.developer.team-identifier` (`TROLLTROLL`) into temporary entitlements plists (verified via `codesign -d --entitlements - --xml`, while keeping committed `ios/{App,Extension}/*.entitlements` clean for App Store / Ad-Hoc builds) so TrollStore installations can establish `NETunnelProviderSession.sendProviderMessage` IPC between App and PacketTunnel Extension.
  - Added mid-session `.connected -> .disconnected` disconnect error surfacing, explicit `NEVPNConnectionError.pluginFailed` Jetsam OOM explanation, and an "extension silent / IPC unresponsive" diagnostic banner.
- **macOS (PF Anti-Flush Hardening & Fake-TCP Resilience)**:
  - Hardened XNU Fake-TCP with PF anchor anti-flush watchdog & post-TUN re-arm burst (protecting against third-party firewall/VPN tools flushing PF anchors), peer-RST `FakeTCPDisconnectGate` reconnect & watchdog, and `v312.25` `AutoWire` (`faketcp-auto`) sustained-download trial + TCP/TLS fallback.
- **Windows (Priority Boost, WinDivert Batching, IPv6 Fake-TCP, Memory Trim & Anti-Cheat Notice)**:
  - Raised `yamabiko-daemon` from `NORMAL_PRIORITY_CLASS` to `ABOVE_NORMAL_PRIORITY_CLASS` on startup (preserving custom priorities; slashing p90 TUN latency under CPU load).
  - Upgraded optional user-supplied WinDivert FFI loader (`faketcp_win.rs`, never bundled) to batched `WinDivertRecvEx` (up to 255 packets/call) + queue tuning + IPv6 Fake-TCP, added `SetProcessWorkingSetSizeEx(-1, -1)` working-set trim on tray hide and 15 s post-connect settle, upgraded `AutoWire` to `v312.25`, and added a kernel anti-cheat warning in the Windows node editor.
- **Versioning**: Bumped client releases to **`3.3.0`** (`3.3.0-swift`, `3.3.0-kotlin`, `3.3.0-rust`) and server baseline to **`312.25-yamabiko`**.

---

## [3.2.0] - 2026-12-24

### Post-Quantum Hybrid Handshake (`CapPQ` / FIPS 203 ML-KEM-768)
- Implemented clean-room FIPS 203 final **ML-KEM-768** + FIPS 202 **Keccak / SHA3 / SHAKE** natively across all four clients with **zero new external dependencies**:
  - **iOS 17+ & macOS 14+ (`packages/TsubasaCore`)**: Constant-time C99 implementation in `CTsubasaGF/{keccak.c,mlkem768.c,include/CTsubasaPQ.h}` with Swift wrapper `MLKEM768.swift` and `memset_s` secret zeroization.
  - **Android (`android/tsubasa-core`)**: Pure Kotlin/JVM implementation (`Keccak.kt`, `MLKEM768.kt`), zero NDK/CGO and zero new Gradle dependencies.
  - **Windows (`windows/crates/tsubasa-core`)**: Pure Rust implementation (`crypto/{keccak.rs,mlkem768.rs}`), heap-boxed for Windows 1 MiB stack safety and volatile-zeroized on `Drop`, zero new Cargo crates.
- Verified byte-exact against Go `1.27.4` FIPS 140-3 CAST vectors (including `ByteDecode_12` `< 3329` modulus rejection and constant-time implicit reject).
- Added full **`CapPQ` (`1<<7`)** dual-phase AEAD upgrade support across all four clients: both two-step **`TypeKEM (0x0E)`** FEC-coded upgrades on `-obfs` UDP / lossless `14+13+confirm` TCP-TLS links and **1-RTT `HybridInitiator`** ML-KEM-768 + X25519 hybrid handshakes under `-look quic` / `-look tls`, with automatic phase-0 classical fallback when `CapPQ` is disabled (`Config.DisablePQ` / `pq=0`).

### Chrome 158 Browser Mimicry (`-look quic` & `-look tls`)
- Implemented native Chrome 158 QUIC v1 & TLS 1.3 mimicry across all four clients (`packages/TsubasaCore/Sources/TsubasaCore/Mimic/`, `android/tsubasa-core/.../mimic/`, `windows/crates/tsubasa-core/src/mimic/`) and `scripts/install-node.sh` (`--look quic --look-site www.cloudflare.com:443`).
- Embedded exact Chrome 158 `X25519MLKEM768`/ECH ClientHello templates (`quic_clienthello_158.hex` 1,913 B and `tls_clienthello_158.hex` 1,912 B), RFC 9001 QUIC v1 Initial protection, coalesced RX & loss recovery (`Resend`, 64 B `helloTail` recovery, `FlightRepeat`), asymmetric 9 B C→S / 1 B S→C `MimicDataShaper` (AES-128-ECB), and parallel `PathJoin` across extra UDP paths and port hops.
- Added REALITY-style raw TCP Chrome TLS 1.3 mimicry (`-look tls` / `-tcp-listen` under `-look quic`) with AES-256-CTR record framing requiring **zero local VPS TLS certificates** (unauthenticated probes are forwarded to `--look-site`, default `www.cloudflare.com:443`).

### Fake-TCP Transport (Linux Server & Desktop Clients)
- **Linux Server (`third_party/tsubasa/` & `scripts/install-node.sh`)**: Added triple-stack **`-faketcp-listen`** (`RunTripleTunServer` serving UDP + TCP/TLS + Fake-TCP simultaneously over a single shared `tunHub`, preserving `synGate` + gVisor `sitestack` active-probe forwarding under `-look quic`, plus distinct-port `RunDualUDPFakeTCPServer`) and `scripts/install-node.sh --faketcp-port <port|first-last>` (strictly validated `<= 64` ports, non-overlapping with `--port`/`--tcp-port`, firewall rules, dual share links, and `--upgrade` support).
- **Portable Fake-TCP Core**: Implemented IPv4+TCP framing/checksums, Windows-desktop stack look, RFC 5961 RST resistance, `SynToken`/`SynGate` (±2 m skew + cross-IP protection), `TLSSegments` (1,400 B segments + 5 B `RecordShaper`), and `AutoWire` (`faketcp-auto`) in Swift (`TsubasaCore/FakeTCP/`) and Rust (`tsubasa-core/src/faketcp/`).
- **macOS Root TUN Daemon (`YamabikoDaemon/FakeTCPTransport.swift`)**: Added XNU privileged backend strictly gated on `geteuid() == 0` (`SOCK_RAW` + `IP_HDRINCL` TX, kernel-filtered `/dev/bpf*` + `BIOCSETF` RX, and ref-counted `pfctl -E`/`-X` anchor RST drop that never flushes the main `pf` ruleset and cleans up on disconnect/`SIGINT`/`SIGTERM`).
- **Windows Admin Service (`yamabiko-daemon/src/faketcp_win.rs` & `service_win.rs`)**: Added dynamic `LoadLibraryExW` FFI loader for optional user-supplied official WHQL-signed **WinDivert 2.2+** (`WinDivert.dll` + `WinDivert64.sys`) staged alongside `yamabiko-daemon.exe` inside Admin-only `%ProgramFiles%\Yamabiko\Service\` (symlink/reparse rejected, zero `PATH` fallback; **never bundled** in PolyForm releases due to LGPLv3/GPLv2 licensing).
- **Graceful Fallback**: Non-root macOS Proxy Mode, non-elevated/WinDivert-absent Windows, sandboxed iOS (`NEPacketTunnelProvider`), and non-root Android (`VpnService`) gracefully fall back to UDP / TCP-TLS while retaining full Chrome 158 `-look quic` / `-look tls` + `CapPQ` support.

### Wire v2 Parity, `tsubasa://` URIs, Interop & Release Versioning
- Wired **`SayAddrs`** (`FieldAddrs4`/`FieldAddrs6`) on connect and seamless make-before-break **`SayInPlaceOf`** (`FieldPlace`) on re-handshake across Swift, Kotlin, and Rust.
- Updated `tsubasa://` URI import/export and all four native client UIs to support upstream `-link` parameters (`look=quic|tls`, `sni=`/`look_name=`, `ip=` alias for `tun=`, `faketcp=`, `pq=`, `transport=faketcp|faketcp-auto`), while preserving full backward compatibility with `obfs=quic|dtls|tls|none`.
- Expanded `third_party/tsubasa/tools/interopserver/` with 5 live v3.2.0 test endpoints (`no_pq_port`, `look_quic_port`, `look_quic_lossy_port`, `look_quic_v1_reject_port`, `look_tls_port`) verified across Swift, Kotlin, and Rust live interop suites.
- Bumped client versions to **`3.2.0`** (build **`34`** on iOS/macOS/Android) and native engine versions to `3.2.0-swift`, `3.2.0-kotlin`, and `3.2.0-rust`.

---

## [3.1.1] - 2026-12-24

### Public Release (`theslugger/yamabiko-slugger`), Unsigned iOS IPA & Quick Start Docs
- Published the repository under **`theslugger/yamabiko-slugger`** (`https://github.com/theslugger/yamabiko-slugger`) and bumped client release versions across iOS, macOS, Android, and Windows to **`3.1.1`**.
- Added **`Yamabiko-iOS-v3.1.1-unsigned.ipa`** to `.github/workflows/release.yml` (and updated `.github/workflows/build-ios.yml`) with bundled PolyForm `LICENSE`, `NOTICE`, and `THIRD_PARTY_NOTICES.md`, plus ad-hoc-embedded `Network Extensions (packet-tunnel-provider)` entitlements for direct TrollStore installation and clean re-signing with paid Apple Developer certificates (Feather / ESign / Sideloadly / Xcode).
- Made iOS bundle/extension runtime identifiers (`VPNManager.swift` & `PacketTunnelProvider.swift`) derive dynamically from `Bundle.main.bundleIdentifier` with zero hardcoded App Group dependency so self-signing across arbitrary `<your.bundle.id>` + `<your.bundle.id>.tunnel` (with or without `group.<your.bundle.id>`) works out-of-the-box without recompiling.
- Added prominent bilingual **"Quick Start: Deploy & Connect in 3 Minutes"** / **"快速开始：3 分钟自建部署与使用"** sections to `README.md` and `README.zh-CN.md`, and direct `curl` installer download commands to `docs/server-setup.md` and `docs/server-setup-guide.md`.

### Legal, Attribution & Community Health
- Added root [LICENSE](LICENSE) (**PolyForm Noncommercial License 1.0.0**, verbatim copy of `third_party/tsubasa/LICENSE`), [NOTICE](NOTICE) preserving verbatim `Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)` and transparently attributing reused `AFK-in-RL/yamabiko` icon assets alongside the unofficial-client non-endorsement disclaimer, and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (covering `AFK-in-RL/tsubasa`, `AFK-in-RL/yamabiko`, WireGuard LLC Wintun Prebuilt Binaries License, `gaoyifan/china-operator-ip` MIT, Rust crates, Go modules, and Android dependencies).
- Added [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) (Contributor Covenant 2.1), [CHANGELOG.md](CHANGELOG.md), and GitHub issue/PR templates.
- Bundled `LICENSE`, `NOTICE`, and `THIRD_PARTY_NOTICES.md` (plus Wintun `LICENSE.txt` on Windows) into macOS `.app`/`.dmg`, Windows Portable ZIP & Inno Setup installer, Android APK assets, and `/usr/local/share/doc/tsubasa/` on Linux servers, and added in-app License & Attribution sections across all four client UIs.
- Added `SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0` headers across native core libraries, `third_party/tsubasa/tools/interopserver/`, and `scripts/`.

### GeoIP Dataset Migration (`MIT License`)
- Migrated `scripts/update-rules.py`, embedded `SplitRuleData.{swift,kt,rs}`, and runtime Rule Mode updaters across Apple, Android, and Windows from `Loyalsoldier/geoip` (`CC-BY-SA-4.0`) to **`gaoyifan/china-operator-ip`** (`MIT License`, `ip-lists/china.txt`: 4,111 collapsed IPv4 CIDRs covering 285,107,711 IPv4 addresses; mobile bypass coverage `98.16%` on iOS `<= /18`, `98.89%` on Android 13+ `<= /19`, `97.19%` on Android 8–12 `<= /17`).
- Added prefix security guards rejecting prefixes `< /8`, default routes, and RFC 1918 / loopback / link-local / CGNAT / multicast ranges in both `scripts/update-rules.py` and client runtime auto-updaters.

### Server & Node Installer (`310.34-yamabiko`)
- Upgraded vendored `third_party/tsubasa/` and `scripts/install-node.sh` from `310.29-yamabiko` to **`310.34-yamabiko`** (wire-compatible Wire Protocol v2).
- Hardened `relay/masquerade.go` with bounded reverse-proxy concurrency semaphore and read/write deadlines.
- Hardened `scripts/install-node.sh`: pinned upstream `v310.34` commit SHA, Go tarball SHA-256 verification against `go.dev/dl/?mode=json`, `GOTOOLCHAIN=local`, strict CLI input validation, `mktemp -d` (`0700`) temp handling, `umask 077` secret file creation, UFW `tsub0` route allow rules, and full `--uninstall` zram/swap cleanup.

### Security Hardening (Desktop, Mobile & Repo Hygiene)
- **macOS & Windows Control API (`127.0.0.1:19301`)**: Required 256-bit cryptographically random `Authorization: Bearer` tokens stored in restricted files, strict `Host` validation, rejection of `Origin`/`Sec-Fetch-Site` headers (blocking browser CSRF & DNS rebinding), bounded HTTP body parsing (fixing negative `Content-Length` crash on macOS), and strict validation of `tunAddr`/`dns`/`server` inputs.
- **Windows Service & Driver Security**: Eliminated `cmd.exe /C` service installation injection and user-writable SYSTEM binary LPE by installing `YamabikoService` under Admin-only `%ProgramFiles%\Yamabiko\Service\` via Win32 SCM APIs, verifying `wintun.dll` SHA-256 without PATH fallback, resolving explicit `%SystemRoot%\System32\netsh.exe`, and switching Inno Setup to `PrivilegesRequired=admin`.
- **macOS Helper & Storage**: Added SHA-256 verification before privileged helper installation, graceful `launchctl bootout`, `0600` permissions on `config.json`, secret redaction in `CustomDebugStringConvertible`, and `.private` unified log redaction.
- **Android**: Added interactive Material 3 confirmation dialog before importing/activating `tsubasa://` deep links, validated `packageName` regex in `RootHelper`, redacted secrets in `NodeConfig`/`TsubasaConfig` `toString()`, and enabled fail-closed CI release signing.
- **Repo Hygiene**: Expanded `.gitignore` with certificate/key/binary/IDE/Xcode/environment patterns (`*.pem`, `*.p8`, `*.pfx`, `*.crt`, `*.ipa`, `*.dmg`, `*.exe`, `*.msi`, `*.dll`, `*.xcarchive`, `*.dSYM`, `*.xcuserstate`, `xcuserdata/`, `DerivedData/`, `.swiftpm/`, `.env`, `.env.*`, `*.log`, `Local.xcconfig`, `.vscode/`, `.idea/`, `Thumbs.db`).

### Cross-Platform Routing, DNS Privacy & Parity
- Added a canonical 61-domain overseas proxy fast-path and optional **Strict Privacy DNS** mode across Apple, Android, and Windows so common overseas domains bypass plaintext domestic DNS queries with zero probe latency.
- Unified `AAAA` (28) / `SVCB` (64) / `HTTPS` (65) suppression and truncated (`TC=1`) UDP DNS cache skipping across all three native engines.
- Fixed Windows `tsubasa://` URI parity (`hop=off|none`, `tun=`, blocking `&insecure=1` override when `sni=` is set), WinTun RFC 1918 / link-local / CGNAT bypass routes, 60 ms remote DNS buffer timer + `extract_min_ttl`, live Rule↔Global `LocalTCPBridge` DNS sync, and intermittent Rust ↔ Go interop EOF race.
- Fixed Android blocking `InetAddress.getByName` in `YamabikoVpnService` and API <33 Global Mode LAN excludes.

### CI & Documentation
- Added public-safe GitHub-hosted `.github/workflows/ci.yml` covering Go, Apple Swift, Android Kotlin, Windows Rust, script linting, and license/notice compliance checks.
- Hardened build/release/rule-update workflows (GitHub-hosted defaults, minimal `permissions`, dynamic versioning, PR-based rule updates, dynamic `CHANGELOG.md` release notes).
- Rewrote bilingual `README.md` / `README.zh-CN.md` and `docs/server-setup-guide.md` / `docs/server-setup.md` for `v3.1.0` / Wire Protocol v2 / `310.34-yamabiko`.

---

## [3.1.0] — 2026-12-23

> **Breaking Change — Wire Protocol v2**: All `v3.1.0` clients require **Wire Protocol v2** (`min=2, max=2`) and refuse connections to older Wire v1 (`v3.0.x` / `v2.x` / `v1.0.0-rc.*`) servers. Existing nodes must be upgraded with `scripts/install-node.sh --upgrade --allow-protocol-upgrade`.

### Added
- Upgraded full stack (Apple Swift, Android Kotlin, Windows Rust, vendored `third_party/tsubasa`, and `scripts/install-node.sh`) to **`tsubasa v310.29` (Wire Protocol v2)**.
- Stabilized steady stream path selection under multi-path load and added Careful Resume transfer-rate stabilization on the server.
- Tuned low-memory VPS (`<= 600 MiB` RAM) setup in `scripts/install-node.sh` with capped LZ4 zram (`128M` / `96M` `mem_limit`) and `GOMEMLIMIT=140MiB GOGC=50`.
- Added `PYTHONUTF8=1` handling for `install-node.sh --status` on non-UTF-8 VPS locales.

---

## [3.0.1] — 2026-12-20

### Changed
- Aligned full stack strictly to upstream `tsubasa 1.0.0-rc.3` rebuilt (`a17fa40`), including `v300.04`–`v301.01` `stripeCount` reap fixes, zero-allocation frame parsing, zero-copy FEC encoding, and XCTest alignment.

---

## [3.0.0] — 2026-12-20

### Added
- Upgraded full stack to `tsubasa 1.0.0-rc.3` **stripe-streams** with 4-path sharding across Swift, Kotlin, and Rust.
- Added C ARM64 NEON / EOR3 SIMD GF(256) acceleration kernel (`packages/TsubasaCore/Sources/CTsubasaGF/gf256_neon.c`) for Apple Silicon / iOS.
- Fixed Windows stripe unit test timer granularity and stamped `3.0.0` in Windows Inno Setup packaging.

---

## [2.2.8] — 2026-12-19

### Performance & Fixes
- Restored 110+ Mbps sustained throughput via 4-path sharded Streams, `utun` batch caps, TCP SACK/Timestamps in `LocalTCPBridge`, and high-loss UDP fallback fixes.
- Fixed Swift `StreamBBR` spurious-loss rollback scaling by fold bucket.

---

## [2.2.7] — 2026-12-18

### Performance
- Boosted UDP + Streams throughput to 120+ Mbps via BBRv3 fast ramp, BDP fate folding, and iOS bridge packet batching.

---

## [2.2.6] — 2026-12-18

### Fixed
- Resolved TCP/TLS speedtest disconnects, iOS NetworkExtension Jetsam memory leak, and BBR 5G cellular stall conditions.

---

## [2.2.5] — 2026-12-18

### Changed
- Upgraded full stack (Apple, Android, Windows, and vendored server) to `tsubasa v1.0.0-rc.2.5`.

---

## [2.2.0] — 2026-12-17

### Added
- Upgraded full stack to `tsubasa v1.0.0-rc.2.1` **Streams** (BBR + Tail-FEC), `LocalTCPBridge`, SplitMix64 FEC, and full-stack idle quiescence / 0 Hz adaptive timers for mobile battery life.
- Added one-click Linux server deployment script (`scripts/install-node.sh`) and initial server setup documentation.
- Added instant ICMPv6 unreachable handling (`Refuser6`) on IPv4-only tunnels and fixed `10.0.0.0/8` overlap and `StreamConn` deadlocks.

---

## [2.1.1] & [2.1.0] — 2026-12-15

### Added
- Added **Rule Mode** split routing across all clients with automated weekly rule updates, seamless handoff, and one-tap node switching.
- Added automated macOS system proxy management in Proxy Mode, `.dmg` packaging, and unified GitHub Actions release workflow.
- Added Windows native desktop client (**Rust + GPUI + `yamabiko-daemon` + WinTun**).

---

## [2.0.0] — 2026-12-15

### Added
- Rebuilt iOS and macOS around the native Swift `TsubasaCore` engine and shared `YamabikoShared` UI package (replacing the initial `v1.0.5`–`v1.0.6` iOS MyGo prototype).
- Added native Kotlin `tsubasa-core` + Jetpack Compose Material 3 Android client.
- Added multi-path cellular failover, `SHAPECFG` + Calibrator tuning, O(1) path estimator rings, and high-throughput packet batching.
