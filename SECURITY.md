# Security Policy

## Supported Versions

Only the current **Wire Protocol v2** release series (`v3.3.x` / `v3.1.0+` paired with server `312.25-yamabiko` / `310.29+`) receives security fixes. Older Wire Protocol v1 releases (`v3.0.x`, `v2.x`, `v1.x`) are end-of-life and unsupported.

| Version / Component | Wire Protocol | Supported |
|---|---|---|
| `v3.3.x` (iOS, macOS, Android, Windows) | v2 (`min=2, max=2`) | Yes |
| `third_party/tsubasa` (`312.25-yamabiko`) & `scripts/install-node.sh` | v2 | Yes |
| `v3.0.x` / `v2.x` / `v1.x` | v1 | No (upgrade to `v3.3.x` + Wire v2) |

---

## Reporting a Vulnerability

**Please do NOT report unpatched security vulnerabilities via public GitHub issues, pull requests, or discussions.**

Instead, use GitHub's private vulnerability reporting channel:

- **GitHub Security Advisories**: <https://github.com/theslugger/yamabiko-slugger/security/advisories/new>

If the vulnerability originates in the upstream **`tsubasa`** wire protocol, cryptography, or unmodified server code, please also review the upstream repository (<https://github.com/AFK-in-RL/tsubasa>) so upstream maintainers can coordinate a fix.

### What to Include in a Report
- Affected platform(s) and version/commit hash (iOS, macOS, Android, Windows, or Linux server/installer).
- Clear reproduction steps, proof of concept, or packet/config trigger.
- Expected vs. actual security impact (e.g., privilege escalation, authentication bypass, cryptographic flaw, traffic/DNS leak, RCE/injection).
- Any suggested mitigations or patches, if known.

### Response Timeline
- **Acknowledgement**: Within **72 hours** of receipt.
- **Initial triage & severity assessment**: Within **7 calendar days**.
- **Remediation & coordinated disclosure**: We aim to ship fixes for Critical/High issues as quickly as possible and coordinate public disclosure once users have an upgrade path.

---

## Security Architecture & Known Threat-Model Boundaries

To help researchers separate novel vulnerabilities from documented design trade-offs:

### In Scope
- **Local privilege escalation & control-plane bypass**: Vulnerabilities in the privileged macOS LaunchDaemon (`YamabikoDaemon`), Windows Service (`YamabikoService`), local HTTP control server (`127.0.0.1:19301` Bearer token / `Host` / `Origin` / `Sec-Fetch-Site` enforcement), WinTun SHA-256 verification, or installer scripts (`scripts/install-node.sh`, `windows/installer/yamabiko.iss`).
- **Cryptographic & protocol implementation flaws**: Weaknesses in the native Swift (`packages/TsubasaCore`), Kotlin (`android/tsubasa-core`), or Rust (`windows/crates/tsubasa-core`) implementations of X25519, Argon2id/HKDF, AES-GCM, handshake verification, replay protection, or FEC/stream framing.
- **Client input validation & injection**: Malicious `tsubasa://` deep links, route/DNS parameter injection, or Rule Mode CIDR feed poisoning (`< /8` or private/reserved prefix injection).
- **Secrets handling & memory safety**: Accidental PSK/credential exposure in logs/crash dumps, unsafe FFI/C NEON memory corruption, or CI/supply-chain flaws.

### Documented Design Trade-Offs (Out of Scope Unless Behavior Deviates From Spec)
- **Outer TLS with self-signed certificates when `--domain` / SNI is unset**: When a node is deployed without a real domain/CA-signed certificate (empty `sni`), outer TLS obfuscation is certificate-agnostic; end-to-end authentication and confidentiality of tunnel traffic are still enforced by the inner Wire Protocol v2 X25519 + PSK handshake. Configure `--domain` with a valid certificate + `sni=` for strict outer TLS verification.
- **Rule Mode split-routing DNS trade-offs**: In default Rule Mode, known domestic suffixes and unknown domains outside the 61-domain overseas proxy fast-path may be resolved against domestic DNS (`223.5.5.5` / `119.29.29.29`) to detect China-routed IPs. Users requiring zero plaintext domestic DNS queries for unknown domains should enable **Strict Privacy DNS** or use **Global Mode**.
- **Mobile OS CIDR route limits**: iOS (`NEPacketTunnelProvider`, `<= /18`) and Android (`VpnService`, `<= /19` on API 33+, `<= /17` on API 26–32) cap OS bypass route counts; the remaining ~1–3% of small China IPv4 prefixes intentionally fail-safe **through** the encrypted tunnel rather than bypassing it.
- **Physical / root-level compromise of the local device**: Once an attacker already holds root/Administrator/SYSTEM privileges on the host, local VPN client boundaries cannot prevent host-level inspection.
