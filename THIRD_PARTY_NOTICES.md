# Third-Party Notices & Attributions

This document lists third-party upstream works, libraries, drivers, and datasets
used or redistributed by **Yamabiko (`theslugger/yamabiko-slugger`)**, along with their
applicable licenses and required notices.

> **Disclaimer**: `theslugger/yamabiko-slugger` is an independent, unofficial multi-platform
> native client (Swift / Kotlin / Rust) for the `tsubasa` transport protocol. It is
> **not** affiliated with, maintained by, or endorsed by **AFK-in-RL**, **WireGuard LLC**,
> or any other upstream author listed below.

---

## 1. Upstream Protocol, Reference Server & Icon Assets (`AFK-in-RL`)

### 1.1 `AFK-in-RL/tsubasa`
- **Source**: <https://github.com/AFK-in-RL/tsubasa>
- **License**: **PolyForm Noncommercial License 1.0.0** (`PolyForm-Noncommercial-1.0.0`, <https://polyformproject.org/licenses/noncommercial/1.0.0>)
- **Required Notice** (verbatim):
  ```text
  Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)
  ```
- **Scope in this repository**:
  - Vendored Go server & protocol reference under `third_party/tsubasa/` (synced to `v312.25`, commit `e70cc8cae3f5331a33a66655921a1a15265d5053`, version string `312.25-yamabiko`).
  - Derivative native protocol ports in `packages/TsubasaCore/` (Swift + C99 constant-time FIPS 202/203 ML-KEM-768 & ARM64 NEON GF(256) SIMD), `android/tsubasa-core/` (pure Kotlin/JVM, including ML-KEM-768, Chrome 158 mimicry, `Cap312`, and `CapBack`), and `windows/crates/tsubasa-core/` (pure Rust, including ML-KEM-768, Chrome 158 mimicry, `Cap312`, `CapBack`, and portable Fake-TCP core) — zero new external third-party dependencies.
  - Full license text is located in [LICENSE](LICENSE) and `third_party/tsubasa/LICENSE`.
- **Local modifications in `third_party/tsubasa/`** (on top of upstream `AFK-in-RL/tsubasa` `v312.25`):
  - `streamconn/streamconn.go`, `relay/stream.go`, `relay/masquerade.go`, & `relay/stealth_test.go`: Preserved Yamabiko's TCP/TLS stream listener with hot-reloading `ServerTLSConfigFiles` and bounded HTTP reverse-proxy masquerade handler (concurrency semaphore and read/write deadlines for unauthenticated probes) as a clean overlay on top of `v312.25` (upstream `v312.25` removed TCP/TLS stream transport, whereas sandboxed iOS `NEPacketTunnelProvider` and non-root Android `VpnService` require TCP/TLS fallback on UDP-blocked networks).
  - `relay/config.go`, `relay/faketcp_wire.go`, `relay/relay.go`, & `relay/dual_test.go`: Wired `RunTripleTunServer` serving `v312.25` `ListenWire("auto")` (UDP + Fake-TCP with server auto-disguise, TSO/`sendmmsg`, and `synGate` + gVisor `sitestack`) alongside the preserved TCP/TLS stream + masquerade listener (`Config.TCPMasquerade`) over a single shared `tunHub`, plus exported `Config.DisablePQ` / `Without` support for interop testing.
  - `internal/obfs/obfs.go` & `relay/obfswire.go`: Preserved non-`Cap312` legacy `obfs-prefix` (`quic`/`dtls`) compatibility so `v310.34` clients remain wire-compatible against `312.25-yamabiko` servers.
  - `cmd/tsubasa-tun/main.go`, `cmd/tsubasa-tun/modeflags.go`, & `cmd/tsubasa-tun/faketcp_flags_test.go`: Wired `-tcp-listen`, `-tcp-cert`, `-tcp-key`, `-tcp-masquerade`, and `-faketcp-listen` (single port or `<= 64`-port range, validated against `-tcp-listen` overlap) into `RunTripleTunServer` alongside `v312.25`'s native auto-disguise, `memory.go`, and `room.go` (dropping superseded `steadyLocked` and `GOMEMLIMIT` patches).
  - `version/version.go`: Tagged local build version string as `312.25-yamabiko` to distinguish patched builds from unmodified upstream releases.
  - Local Go interop test harness (`interopserver`) covering `Cap312`, `CapBack`, `CapPQ`, `no_cap312_port`, `no_pq_port`, `-look quic` (normal, 25% lossy, v1 reject), `-look tls`, TCP/TLS fallback, and legacy `-obfs` endpoints used by Swift, Kotlin, and Rust CI tests.

### 1.2 `AFK-in-RL/yamabiko` (Protocol/UX Reference & Reused Apple Icon/Logo Assets)
- **Source**: <https://github.com/AFK-in-RL/yamabiko> (baseline synced to `v312.25`, commit `f1d997df287856a0b1fd35ba2fb879c212d7e290`)
- **Copyright**: Copyright 2026 AFK-in-RL (<https://github.com/AFK-in-RL>)
- **License**: **PolyForm Noncommercial License 1.0.0** (`PolyForm-Noncommercial-1.0.0`)
- **Required Notice** (verbatim):
  ```text
  Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)
  ```
- **Reused files** (unchanged in upstream `v312.25`):
  - `macos/Assets/logo.png`
  - `macos/Assets/logo-night.png`
  - `macos/Assets/mark.png`
  - `ios/Resources/Assets.xcassets/AppIcon.appiconset/AppIcon.png`
- **Ported client helpers**: Stateless `noHTTP3` QUIC Version Negotiation, `linkOnly` multicast/broadcast filtering, `AutoWire` updates, and TrollStore unsigned IPA entitlements packaging logic adapted from upstream `AFK-in-RL/yamabiko` `v312.25` under `PolyForm-Noncommercial-1.0.0` (upstream funding/donation notices and cover images are intentionally not copied into this unofficial fork).
- **Non-endorsement notice**: These artwork assets and adapted client behaviors are used under the upstream PolyForm Noncommercial License 1.0.0 and remain the copyright of AFK-in-RL. This repository is an unofficial, independent native client project and is not affiliated with or endorsed by AFK-in-RL.

---

## 2. Windows Drivers — Bundled Wintun (`wintun.dll` 0.14.1) & Optional Unbundled WinDivert 2.2+

### 2.1 Bundled Driver — Wintun (`wintun.dll` 0.14.1, amd64)

- **Project**: Wintun — Layer 3 TUN Driver for Windows (<https://www.wintun.net/>)
- **Copyright**: Copyright © 2018-2021 WireGuard LLC. All Rights Reserved.
- **License**: **WireGuard LLC Prebuilt Binaries License (PBL)**
- **Redistribution note**: The Wintun driver source code is licensed under GPLv2. Yamabiko does **not** compile or modify Wintun source code; Windows binary releases (`Portable.zip` and `Setup.exe`) redistribute only the unmodified official WHQL-signed prebuilt `wintun.dll` (`v0.14.1`, `amd64`) downloaded from <https://www.wintun.net/builds/wintun-0.14.1.zip> and accessed exclusively via the `wintun.h` Permitted API. WireGuard LLC, the WireGuard project, and the Wintun project do not endorse or sponsor Yamabiko.

### 2.2 Optional User-Supplied Driver (NOT Bundled) — WinDivert 2.2+

- **Project**: WinDivert — Windows Packet Divert (<https://reqrypt.org/windivert.html>)
- **Upstream License**: Dual-licensed under **LGPLv3 / GPLv2**
- **Non-bundling policy**: **WinDivert binaries (`WinDivert.dll`, `WinDivert64.sys`) and source code are NEVER bundled, statically linked, or redistributed in this repository or in any Yamabiko release archive** (avoiding LGPLv3/GPLv2 copyleft incompatibility with PolyForm Noncommercial releases).
- **Optional runtime integration**: `windows/crates/yamabiko-daemon/src/faketcp_win.rs` contains only an optional dynamic `LoadLibraryExW` FFI loader (supporting `WinDivertRecvEx` batching and IPv4/IPv6 Fake-TCP) restricted exclusively to `current_exe().parent()` (Admin-only `%ProgramFiles%\Yamabiko\Service\` in service mode, rejecting symlinks/reparse points with zero `PATH` fallback). Users who wish to enable Windows Fake-TCP must independently download official WHQL-signed WinDivert 2.2+ (`WinDivert.dll` + `WinDivert64.sys`) directly from upstream under WinDivert's own license and place both files alongside `yamabiko-daemon.exe` prior to installing `YamabikoService` (note: loading the `WinDivert64.sys` kernel driver may trigger kernel-level game anti-cheat software). When WinDivert is absent, Yamabiko gracefully falls back to UDP / TCP-TLS.

### Verbatim Wintun Prebuilt Binaries License (`LICENSE.txt`)

```text
Prebuilt Binaries License
-------------------------

1. DEFINITIONS. "Software" means the precise contents of the "wintun.dll"
   files that are included in the .zip file that contains this document as
   downloaded from wintun.net/builds.

2. LICENSE GRANT. WireGuard LLC grants to you a non-exclusive and
   non-transferable right to use Software for lawful purposes under certain
   obligations and limited rights as set forth in this agreement.

3. RESTRICTIONS. Software is owned and copyrighted by WireGuard LLC. It is
   licensed, not sold. Title to Software and all associated intellectual
   property rights are retained by WireGuard. You must not:
   a. reverse engineer, decompile, disassemble, extract from, or otherwise
      modify the Software;
   b. modify or create derivative work based upon Software in whole or in
      parts, except insofar as only the API interfaces of the "wintun.h" file
      distributed alongside the Software (the "Permitted API") are used;
   c. remove any proprietary notices, labels, or copyrights from the Software;
   d. resell, redistribute, lease, rent, transfer, sublicense, or otherwise
      transfer rights of the Software without the prior written consent of
      WireGuard LLC, except insofar as the Software is distributed alongside
      other software that uses the Software only via the Permitted API;
   e. use the name of WireGuard LLC, the WireGuard project, the Wintun
      project, or the names of its contributors to endorse or promote products
      derived from the Software without specific prior written consent.

4. LIMITED WARRANTY. THE SOFTWARE IS PROVIDED "AS IS" AND WITHOUT WARRANTY OF
   ANY KIND. WIREGUARD LLC HEREBY EXCLUDES AND DISCLAIMS ALL IMPLIED OR
   STATUTORY WARRANTIES, INCLUDING ANY WARRANTIES OF MERCHANTABILITY, FITNESS
   FOR A PARTICULAR PURPOSE, QUALITY, NON-INFRINGEMENT, TITLE, RESULTS,
   EFFORTS, OR QUIET ENJOYMENT. THERE IS NO WARRANTY THAT THE PRODUCT WILL BE
   ERROR-FREE OR WILL FUNCTION WITHOUT INTERRUPTION. YOU ASSUME THE ENTIRE
   RISK FOR THE RESULTS OBTAINED USING THE PRODUCT. TO THE EXTENT THAT
   WIREGUARD LLC MAY NOT DISCLAIM ANY WARRANTY AS A MATTER OF APPLICABLE LAW,
   THE SCOPE AND DURATION OF SUCH WARRANTY WILL BE THE MINIMUM PERMITTED UNDER
   SUCH LAW. ALL EXPRESS OR IMPLIED CONDITIONS, REPRESENTATIONS AND
   WARRANTIES, INCLUDING ANY IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR
   A PARTICULAR PURPOSE OR NON-INFRINGEMENT ARE DISCLAIMED, EXCEPT TO THE
   EXTENT THAT THESE DISCLAIMERS ARE HELD TO BE LEGALLY INVALID.

5. LIMITATION OF LIABILITY. To the extent not prohibited by law, in no event
   WireGuard LLC or any third-party-developer will be liable for any lost
   revenue, profit or data or for special, indirect, consequential, incidental
   or punitive damages, however caused regardless of the theory of liability,
   arising out of or related to the use of or inability to use Software, even
   if WireGuard LLC has been advised of the possibility of such damages.
   Solely you are responsible for determining the appropriateness of using
   Software and accept full responsibility for all risks associated with its
   exercise of rights under this agreement, including but not limited to the
   risks and costs of program errors, compliance with applicable laws, damage
   to or loss of data, programs or equipment, and unavailability or
   interruption of operations. The foregoing limitations will apply even if
   the above stated warranty fails of its essential purpose. You acknowledge,
   that it is in the nature of software that software is complex and not
   completely free of errors. In no event shall WireGuard LLC or any
   third-party-developer be liable to you under any theory for any damages
   suffered by you or any user of Software or for any special, incidental,
   indirect, consequential or similar damages (including without limitation
   damages for loss of business profits, business interruption, loss of
   business information or any other pecuniary loss) arising out of the use or
   inability to use Software, even if WireGuard LLC has been advised of the
   possibility of such damages and regardless of the legal or quitable theory
   (contract, tort, or otherwise) upon which the claim is based.

6. TERMINATION. This agreement is affected until terminated. You may
   terminate this agreement at any time. This agreement will terminate
   immediately without notice from WireGuard LLC if you fail to comply with
   the terms and conditions of this agreement. Upon termination, you must
   delete Software and all copies of Software and cease all forms of
   distribution of Software.

7. SEVERABILITY. If any provision of this agreement is held to be
   unenforceable, this agreement will remain in effect with the provision
   omitted, unless omission would frustrate the intent of the parties, in
   which case this agreement will immediately terminate.

8. RESERVATION OF RIGHTS. All rights not expressly granted in this agreement
   are reserved by WireGuard LLC. For example, WireGuard LLC reserves the
   right at any time to cease development of Software, to alter distribution
   details, features, specifications, capabilities, functions, licensing
   terms, release dates, APIs, ABIs, general availability, or other
   characteristics of the Software.
```

---

## 3. China IPv4 Split-Routing Dataset — `gaoyifan/china-operator-ip`

- **Source**: <https://github.com/gaoyifan/china-operator-ip> (`ip-lists/china.txt`)
- **Usage**: Used by `scripts/update-rules.py` to generate embedded IPv4 CIDR tables (`SplitRuleData.swift`, `SplitRuleData.kt`, `split_rule_data.rs`) and fetched by runtime Rule Mode updaters.
- **License**: **MIT License**

```text
MIT License

Copyright (c) 2017 Yifan Gao

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 4. Rust Crates (`windows/`)

The Windows desktop client (`yamabiko-app`), daemon (`yamabiko-daemon`), and core library (`tsubasa-core`) link the following direct and notable transitive Rust crates (exact locked versions in `windows/Cargo.lock`; zero GPL/AGPL crates are linked):

| Crate(s) | Version | License | Copyright / Project |
|---|---|---|---|
| `gpui`, `gpui_platform`, `gpui-*`, `gpui_*` | `0.3.0` | `Apache-2.0` | Zed Industries, Inc. (<https://www.gpui.rs/>) |
| `smoltcp` | `0.12.0` | `0BSD` | smoltcp contributors (<https://github.com/smoltcp-rs/smoltcp>) |
| `wintun` (Rust bindings) | `0.5.1` | `MIT` | wintun-rs contributors (<https://github.com/nulldev23/wintun>) |
| `single-instance` | `0.3.3` | `MIT` | single-instance contributors |
| `ring` | `0.17.14` | `Apache-2.0 AND ISC` | Brian Smith; BoringSSL & OpenSSL contributors |
| `webpki-roots` | `0.26.11` / `1.0.12` | `CDLA-Permissive-2.0` | Rustls / Mozilla CA Certificate Store |
| `rustls`, `rustls-pki-types`, `tokio-rustls` | `0.23.49` / `1.16.0` / `0.26.6` | `Apache-2.0 OR ISC OR MIT` | Rustls contributors |
| `tokio` | `1.54.2` | `MIT` | Tokio contributors |
| `reqwest` | `0.12.28` | `MIT OR Apache-2.0` | Sean McArthur & contributors |
| `serde`, `serde_json` | `1.0.230` / `1.0.157` | `MIT OR Apache-2.0` | Erick Tryzelaar & David Tolnay |
| `windows`, `windows-service` | `0.62.2` / `0.8.1` | `MIT OR Apache-2.0` | Microsoft Corporation / Mullvad VPN AB |
| `tray-icon` | `0.28.0` | `MIT OR Apache-2.0` | Tauri Programme within The Commons Conservancy |
| `x25519-dalek` | `2.0.1` | `BSD-3-Clause` | dalek-cryptography contributors |
| `aes`, `aes-gcm`, `argon2`, `ctr`, `hkdf`, `hmac`, `sha2` | `0.8`–`0.12` | `MIT OR Apache-2.0` | RustCrypto Developers |
| `parking_lot`, `base64`, `chrono`, `rand`, `thiserror`, `url`, `unicode-segmentation` | locked in `Cargo.lock` | `MIT OR Apache-2.0` | Respective crate authors |

> **Windows Installer Tooling**: Windows Setup executables are packaged with **Inno Setup 6** (<https://jrsoftware.org/isinfo.php>, Copyright © 1997–2026 Jordan Russell; permissive Inno Setup License permitting redistribution of generated installers).

---

## 5. Go Dependencies (`third_party/tsubasa/`)

The vendored `third_party/tsubasa/` server module (`go.mod`) uses:

| Module | Version | License | Copyright / Project |
|---|---|---|---|
| Go standard library & toolchain | `go 1.27.5+` | `BSD-3-Clause` (+ Go PATENTS grant) | The Go Authors (<https://go.dev/LICENSE>) |
| `golang.org/x/crypto` | `v0.58.0` | `BSD-3-Clause` (+ Go PATENTS grant) | The Go Authors |
| `golang.org/x/net` | `v0.60.0` | `BSD-3-Clause` (+ Go PATENTS grant) | The Go Authors |
| `golang.org/x/sys` | `v0.50.0` | `BSD-3-Clause` (+ Go PATENTS grant) | The Go Authors |
| `golang.org/x/time` | `v0.16.0` | `BSD-3-Clause` (+ Go PATENTS grant) | The Go Authors |
| `github.com/sagernet/gvisor` | `v0.0.0-20250811.0-sing-box-mod.1` | `Apache-2.0` | The gVisor Authors / SagerNet contributors |
| `github.com/google/btree` | `v1.1.3` | `Apache-2.0` | Google LLC |

---

## 6. Android Dependencies (`android/`)

| Component | Version | License | Notes |
|---|---|---|---|
| Kotlin Standard Library & Compiler Plugins | `2.0.21` | `Apache-2.0` | JetBrains s.r.o. |
| `org.jetbrains.kotlinx:kotlinx-serialization-json` | `1.7.3` | `Apache-2.0` | JetBrains s.r.o. |
| `org.jetbrains.kotlinx:kotlinx-coroutines-android` | `1.9.0` | `Apache-2.0` | JetBrains s.r.o. |
| AndroidX (`core-ktx`, `activity-compose`, `lifecycle-runtime-*`) | `1.15.0` / `1.9.3` / `2.8.7` | `Apache-2.0` | The Android Open Source Project |
| Jetpack Compose BOM (`ui`, `material3`, `material-icons-extended`) | `2024.12.01` | `Apache-2.0` | The Android Open Source Project |
| Android Gradle Plugin (`com.android.application`) | `8.7.3` | `Apache-2.0` | Google LLC (build-time) |
| Gradle Wrapper (`android/gradle/wrapper/gradle-wrapper.jar`) | `8.11.1` | `Apache-2.0` | Gradle, Inc. (build-time) |
| TweetNaCl Curve25519 algorithm (`X25519.kt`) | — | `Public Domain` | Daniel J. Bernstein, Bernard van Gastel, Wesley Janssen, Tanja Lange, Peter Schwabe, Sjaak Smetsers |
| `org.junit.jupiter:junit-jupiter` | `5.11.3` | `EPL-2.0` | JUnit Team (**test-only**, not bundled in APKs) |

> **APK Packaging Note**: Because `android/app/build.gradle.kts` excludes duplicate `/META-INF/{AL2.0,LGPL2.1}` files during APK packaging, the full Apache License 2.0 text is preserved below and bundled directly into APK assets alongside `LICENSE` and `NOTICE`.

---

## 7. Apple Platforms (`packages/`, `ios/`, `macos/`)

`packages/TsubasaCore`, `packages/YamabikoShared`, `ios/`, and `macos/` have **zero external Swift Package Manager dependencies** and link only Apple system frameworks (`Foundation`, `CryptoKit`, `CommonCrypto`, `Network`, `NetworkExtension`, `SwiftUI`, `Charts`, `Cocoa`).

---

## 8. Full License Texts

### 8.1 Apache License, Version 2.0

```text
                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated into the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) were submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Work; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Work, in at least one of the
          following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices are normally displayed. The
          contents of the NOTICE file are for informational purposes
          only and do not modify the License. You may add Your own
          Additional notices within Derivative Works that You distribute,
          alongside or as an addendum to the NOTICE file from the Work,
          provided that such Additional notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise comply with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, or indemnity
      obligations and/or other liability obligations and/or rights
      consistent with this License. However, in accepting such obligations,
      You may act only on Your own behalf and on Your own sole responsibility,
      and not on behalf of any other Contributor, and only if You agree to
      indemnify, defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS
```

### 8.2 MIT License

```text
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### 8.3 BSD 3-Clause License (Go, `golang.org/x/*`, `x25519-dalek`)

```text
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written consent.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### 8.4 BSD Zero Clause License (`0BSD` — `smoltcp`)

```text
Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

### 8.5 ISC License (`ring` / BoringSSL-derived components)

```text
Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

### 8.6 Additional Reference Licenses
- **Community Data License Agreement – Permissive, Version 2.0 (`CDLA-Permissive-2.0`)**: Used by `webpki-roots` — full text at <https://cdla.dev/permissive-2-0/>.
- **Eclipse Public License 2.0 (`EPL-2.0`)**: Used by `junit-jupiter` (Android unit tests only; not distributed in application builds) — full text at <https://www.eclipse.org/legal/epl-2.0/>.
