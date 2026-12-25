# Contributing to Yamabiko (`theslugger/yamabiko-slugger`)

Thank you for your interest in contributing to **Yamabiko**, an independent, unofficial multi-platform native client (iOS, macOS, Android, Windows) for the [`tsubasa`](https://github.com/AFK-in-RL/tsubasa) transport protocol.

---

## 1. License & Upstream Scope (Read Before Submitting a PR)

### Licensing of Contributions
This repository is **source-available (noncommercial)** under the **[PolyForm Noncommercial License 1.0.0](LICENSE)** (`PolyForm-Noncommercial-1.0.0`) — **not** an OSI-approved open-source license.

By submitting a pull request, patch, or other contribution to `theslugger/yamabiko-slugger`, you agree that:
1. Your contribution is licensed under the **[PolyForm Noncommercial License 1.0.0](LICENSE)**, matching the governing license of this repository.
2. You have the right to submit the contribution under these terms, and it does not introduce third-party code, assets, or datasets under incompatible licenses (such as **GPL**, **AGPL**, or **CC-BY-SA**, which conflict with PolyForm Noncommercial 1.0.0).
3. All redistributions and new source files preserve the required upstream attribution and notices in [LICENSE](LICENSE) and [NOTICE](NOTICE), including the verbatim line:
   ```text
   Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)
   ```
4. New source files under `packages/TsubasaCore/`, `android/tsubasa-core/`, `windows/crates/tsubasa-core/`, `third_party/tsubasa/`, and `scripts/` include the SPDX header:
   ```text
   SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
   ```

### Where Your Change Belongs (Upstream vs. This Repo)
- **Core protocol & upstream server changes → [`AFK-in-RL/tsubasa`](https://github.com/AFK-in-RL/tsubasa)**:
  Wire protocol design, handshake/cryptography specifications, congestion control (BBR), FEC/HARQ wire formats, and core Go server improvements belong upstream at `AFK-in-RL/tsubasa` under its contributor terms. Keep `third_party/tsubasa/` aligned with upstream releases; avoid diverging from the Wire Protocol v2 specification.
- **Native client ports, platform integration, UI, packaging & docs → `theslugger/yamabiko-slugger`**:
  Bug fixes, security hardening, cross-platform parity across Swift (`packages/TsubasaCore`, `ios/`, `macos/`), Kotlin (`android/`), and Rust (`windows/`), localization (including English UI translations), Rule Mode routing improvements, CI, and documentation are welcome here.

---

## 2. Development Setup & Local Verification

Run the relevant verification suite(s) before opening a pull request:

### Go Server (`third_party/tsubasa/`)
Requires Go `1.27.5+` (matching `third_party/tsubasa/go.mod`):
```bash
cd third_party/tsubasa
go test -count=1 ./...
```

### Apple Core & macOS (`packages/TsubasaCore/`, `macos/`, `ios/`)
Requires macOS with Swift 5.10+ / Xcode Command Line Tools (or full Xcode + `xcodegen` for iOS):
```bash
# Core protocol, crypto, FEC & live Go interop suite (release mode checks SIMD perf gate)
cd packages/TsubasaCore
swift run -c release TsubasaVerify

# macOS SwiftUI app + privileged daemon build
cd ../../macos
swift build
```
For iOS local signing, create an untracked `Local.xcconfig` (ignored by `.gitignore`) to override your development team / bundle identifier rather than committing personal signing settings into `ios/project.yml`.

### Windows / Rust (`windows/`)
Requires Rust stable (`cargo`) and Go `1.27.5+` (for live Rust ↔ Go interop tests):
```bash
cd windows
cargo fmt --check
cargo test --locked -p tsubasa-core
cargo test --locked -p yamabiko-daemon
cargo check --workspace
```

### Android (`android/`)
Requires JDK 17+ (and Go `1.27.5+` for live Kotlin ↔ Go interop tests):
```bash
cd android
./gradlew :tsubasa-core:test :app:compileDebugKotlin
```

### Scripts & Rule Generator (`scripts/`)
```bash
bash -n scripts/install-node.sh
python3 -m py_compile scripts/update-rules.py
```

---

## 3. Security, Privacy & Hygiene Rules

- **Never commit secrets or signing material**: Do not commit `.p12`, `.pem`, `.key`, `.p8`, `.pfx`, `.cer`, `.crt`, `.jks`, `.keystore`, `.mobileprovision`, `.env`, `Local.xcconfig`, real VPS IP addresses, or PSKs.
- **Redacted logging**: Never print `password`, `psk`, `pskHex`, or Bearer tokens in `Debug`, `toString()`, `CustomDebugStringConvertible`, or system logs.
- **Cross-platform parity**: When changing shared routing, URI parsing (`tsubasa://`), DNS interception, or Wire Protocol v2 behavior, update Swift, Kotlin, and Rust together (or explicitly link follow-up issues).
- **Security vulnerabilities**: Report security issues privately per [SECURITY.md](SECURITY.md) rather than opening a public issue or PR.

---

## 4. Pull Request Checklist

1. Rebase onto the latest `main` branch and keep commits focused and atomic.
2. Explain **what** changed, **why**, and which platforms were tested in the PR description.
3. Update relevant documentation (`README.md`, `README.zh-CN.md`, `docs/`, `CHANGELOG.md`) if user-facing behavior or CLI flags changed.
4. Confirm CI checks pass (Go, Apple, Android, Windows/Rust, and license/notice hygiene).
5. Follow the [Code of Conduct](CODE_OF_CONDUCT.md) in all discussions and reviews.
