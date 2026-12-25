# Yamabiko / Tsubasa Self-Hosted Server Setup Guide

> [中文版 (docs/server-setup-guide.md)](server-setup-guide.md)
>
> **Target audience**: Users running **Yamabiko `v3.2.0+`** (or `v3.1.0+`, unofficial native iOS / macOS / Android / Windows clients) who want to deploy their own Linux VPS server running **`tsubasa` `v310.34` (`310.34-yamabiko` / Wire Protocol v2)** with Post-Quantum `CapPQ` (ML-KEM-768), Chrome 158 `-look quic` / `-look tls` mimicry, and optional triple-stack Fake-TCP.
>
> **Upstream Attribution & Noncommercial License Notice**: The server binary is built from [AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa) and is governed by the **PolyForm Noncommercial License 1.0.0** (source-available, **not** an OSI-approved open-source license; commercial use requires a separate license from `AFK-in-RL`). This repository is an independent, unofficial client project and is not affiliated with or endorsed by `AFK-in-RL`. During installation, `scripts/install-node.sh` installs the upstream `LICENSE` and `NOTICE` files to `/usr/local/share/doc/tsubasa/{LICENSE,NOTICE}`.

---

## Breaking Protocol Notice: Wire Protocol v2

> [!IMPORTANT]
> **All Yamabiko `v3.1.0+` clients strictly enforce Wire Protocol v2 (`min=2, max=2`) and refuse connections to legacy Wire Protocol v1 servers (`v1.0.0-rc.*`, `1.2.x`, `30x`).**
>
> - **Fresh installs**: Running `install-node.sh` installs `310.34-yamabiko` (Wire Protocol v2) directly.
> - **Upgrading an existing Wire v1 server**: `install-node.sh --upgrade` includes a built-in safety guardrail that aborts cross-generation `v1 -> v2` upgrades so legacy clients are not disconnected unexpectedly. Once you are ready to upgrade all clients to **Yamabiko `v3.1.0+`**, explicitly opt in:
>   ```bash
>   sudo bash yamabiko-node-install.sh --upgrade --allow-protocol-upgrade
>   ```
> - **Upgrading an existing Wire v2 server** (e.g., `310.29-yamabiko` -> `310.34-yamabiko`): Run `sudo bash yamabiko-node-install.sh --upgrade` for a lossless in-place upgrade.

### What `310.34-yamabiko` Enables
- **Upstream `AFK-in-RL/tsubasa v310.34` Wire v2 engine**: Post-Quantum **`CapPQ` (FIPS 203 ML-KEM-768)** hybrid key exchange, in-band TLV control plane (`SayAddrs`/`SayInPlaceOf`), unified per-path BBR + Careful Resume, `-streams` end-to-end BBR + Stripe-FEC reliable streams (avoiding TCP-over-TCP meltdown), paused-stream anti-starvation, `-conn-window` memory bounding, and Linux `recvmmsg`/`sendmmsg` + UDP GSO batching.
- **Zero-Cert Chrome 158 Mimicry (`--look quic --look-site www.cloudflare.com:443`)**: Optional `v3.2.0+` mode mimicking Chrome 158 QUIC v1 Initial (`X25519MLKEM768`/ECH) over UDP and REALITY-style raw TCP Chrome TLS 1.3 over `-tcp-listen` with **zero local VPS TLS certificates** — unauthenticated active probes are relayed to `--look-site`.
- **Traditional UDP + TCP/TLS dual-stack + bounded HTTP masquerade (default when `--look none`)**: Listens on both UDP and TCP/TLS, with `quic`/`dtls`/`tls`/`none` UDP obfuscation prefixes and a concurrency-capped, deadline-bounded HTTP/1.1 reverse-proxy masquerade (`-tcp-masquerade`, default `https://news.ycombinator.com/`) for non-tsubasa probes.
- **Optional Triple-Stack Fake-TCP (`--faketcp-port` / `-faketcp-listen`)**: Serves UDP + TCP/TLS + Fake-TCP simultaneously over one shared `tsub0` TUN device (`RunTripleTunServer`). Under `--look quic`, Fake-TCP also enables `synGate` (SYN-ISN tokens), Chrome TLS segmentation, and gVisor `sitestack` active-probe forwarding to `--look-site`.
- **Persistent dual-stack UDP port hopping**: Configures `nftables` table `inet tsubasa_hop` (falling back to `ip`/`ip6` on older kernels) to redirect `UDP 15000-15999` to `:15300`.
- **Local Unix domain control socket**: Automatically enables `-control unix:/run/tsubasa/control.sock` (`/v1/users` and `/v1/flows` endpoints, surfaced via `--status`).
- **Low-RAM VPS safeguards**: On hosts with `<= 600 MiB` RAM, automatically configures `-conn-window 16M`, `GOMEMLIMIT=140MiB`, `GOGC=50`, a capped `128 MiB` LZ4 `zram` device (`96 MiB` physical limit), and a low-priority `1 GiB` disk `/swapfile`.

---

## 1. Prerequisites

1. **A Linux VPS**
   - Supported distros: Debian 12/13, Ubuntu 22.04/24.04, Rocky / AlmaLinux 9 (`amd64` or `arm64`, with `systemd` and `/dev/net/tun`).
   - Resources: 1 vCPU and 512 MiB–1 GiB RAM is sufficient.
   - Cloud security group / external firewall ports to allow:
     - **UDP `15000-15999`** (port-hopping range; if using `--no-hop`, open only the primary UDP port `15300`)
     - **TCP `15300`** (TCP/TLS fallback listener; defaults to the same port as UDP)
     - **TCP `15301`** (optional — only when enabling Fake-TCP via `--faketcp-port 15301` or a custom port/range up to 64 ports, distinct from `--port`/`--tcp-port`)
     - **TCP `80`** (only temporarily needed when issuing a Let's Encrypt certificate via `--domain`)
2. **Choosing a Disguise / TLS Mode**
   - **Zero-Cert Chrome 158 Mimicry (`--look quic --look-site www.cloudflare.com:443`, recommended for `v3.2.0+`)**: Requires **no domain and no local TLS certificate** (skips self-signed/Certbot cert generation and omits `-obfs`/`-tcp-cert`/`-tcp-key`/`-tcp-masquerade`). UDP mimics Chrome 158 QUIC v1 Initial (`X25519MLKEM768`/ECH) and `-tcp-listen` mimics raw Chrome TLS 1.3; unauthenticated active probes are relayed to `--look-site`. The exported URI includes `look=quic&sni=<look-site-host>&hop=<hop>`. (Requires Yamabiko `v3.2.0+` clients.)
   - **CA-Verified Traditional TLS (`--domain <YOUR_DOMAIN>` or `--cert`/`--key`)**: Uses a CA-trusted certificate (Let's Encrypt via Certbot standalone or your existing cert/key) with `-obfs -obfs-prefix quic` and `-tcp-masquerade`. The exported URI includes `obfs=quic&hop=<hop>&sni=<YOUR_DOMAIN>`, enforcing strict outer TLS certificate and hostname verification on all clients. Renewed certificates are automatically hot-reloaded by `ServerTLSConfigFiles` (and via `/etc/letsencrypt/renewal-hooks/deploy/restart-tsubasa.sh`).
   - **Default Self-Signed Mode (no flags)**: Generates a self-signed ECDSA P-256 certificate at `/etc/tsubasa/tls/server.{crt,key}` so UDP + TCP/TLS dual-stack works out of the box with `-obfs quic`. The exported URI leaves `sni` empty (clients skip outer CA verification on TCP/TLS fallback; inner X25519 + ML-KEM-768 + PSK still authenticates the tunnel, but outer TLS is not protected against active MITM).

---

## 2. One-Command Deployment (Recommended)

Download [scripts/install-node.sh](../scripts/install-node.sh) directly onto your VPS (or use `yamabiko-node-install.sh` from a GitHub Release) and run as `root`:

```bash
# Download the installer script directly from main
curl -fsSL https://raw.githubusercontent.com/brian952700/yamabiko-slugger/main/scripts/install-node.sh -o yamabiko-node-install.sh

# 1. Recommended (v3.2.0+): Zero-cert Chrome 158 QUIC/TLS 1.3 mimicry + ML-KEM-768 PQ
sudo bash yamabiko-node-install.sh \
  --look quic \
  --look-site www.cloudflare.com:443 \
  --name Tokyo-Node

# 2. Triple-stack (UDP + Chrome TLS + Fake-TCP sharing one TUN): add --faketcp-port (single port or <=64-port range)
sudo bash yamabiko-node-install.sh \
  --look quic \
  --look-site www.cloudflare.com:443 \
  --faketcp-port 15301 \
  --name Tokyo-Triple

# 3. Traditional CA-verified TLS: Let's Encrypt certificate + strict SNI verification + HTTP masquerade
sudo bash yamabiko-node-install.sh --domain vpn.example.com --name Tokyo-TLS

# 4. Default zero-flag install (UDP + self-signed TCP/TLS dual-stack + bounded masquerade + UDP 15000-15999 hop)
sudo bash yamabiko-node-install.sh

# 5. Reuse an existing TLS certificate with custom port, hop range, masquerade target, and optional Fake-TCP
sudo bash yamabiko-node-install.sh \
  --cert /path/to/fullchain.pem \
  --key /path/to/privkey.pem \
  --port 25300 \
  --hop 25000-25999 \
  --faketcp-port 25301 \
  --masquerade https://example.org/ \
  --name Custom-Node

# 6. Disable UDP port hopping (single UDP/TCP port only)
sudo bash yamabiko-node-install.sh --no-hop --port 15300
```

> **`--look`, `--look-site`, and `--faketcp-port` rules**:
> - `--look <none|quic>` (default `none`): Setting `--look quic` replaces `-obfs`/`-obfs-prefix`/`-tcp-cert`/`-tcp-key`/`-tcp-masquerade` with Chrome 158 QUIC/TLS 1.3 mimicry and requires no local certificates.
> - `--look-site <host:port>` (default `www.cloudflare.com:443` when `--look quic`): Must match a strict `domain:port` allowlist (IPv4 literals and shell metacharacters are rejected). The host portion is emitted as `sni=` in the share URI.
> - `--faketcp-port <port|first-last>`: Accepts a single IPv4 TCP port (e.g. `15301`) or range up to **64 ports** (e.g. `15400-15463`), must not overlap `--port` or `--tcp-port`, opens the TCP port(s) in UFW/firewalld/iptables, persists `YAMABIKO_FAKETCP_PORT`, and prints both the primary URI (with `&faketcp=`) and a dedicated Fake-TCP direct URI. You can also enable or change it on an existing Wire v2 node via `sudo bash yamabiko-node-install.sh --upgrade --faketcp-port 15301`.
> - `--upgrade` preserves `-look quic` settings and guards against injecting `-tcp-cert` or rewriting `-obfs-prefix` on `-look` nodes.

> **Security hardening built into `install-node.sh`**:
> - Strict regex validation of CLI arguments (rejecting whitespace, newlines, shell metacharacters, and `..` path traversal).
> - Pinned upstream `AFK-in-RL/tsubasa` `v310.34` commit SHA verification, Go tarball SHA-256 verification against `go.dev/dl/?mode=json`, and `GOTOOLCHAIN=local`.
> - `mktemp -d` (`0700`) temporary directories with `EXIT` cleanup; `umask 077` + `0700` `/etc/tsubasa` and `/etc/tsubasa/tls` before generating keys or writing `/etc/tsubasa/tun.env` (`0600`).
> - When **UFW** is active, opens UDP/TCP inbound ports **and** installs the forwarding rule `ufw route allow in on tsub0 out on <WAN_IF>` (preventing silent blackholing when UFW's default `FORWARD` policy is `DROP`).
> - Installs `/usr/local/share/doc/tsubasa/LICENSE` and `/usr/local/share/doc/tsubasa/NOTICE`.

### Day-2 Management Commands

```bash
sudo bash yamabiko-node-install.sh --status      # Service status, /v1/users & /v1/flows stats, tsub0, nft hop counters, logs
sudo bash yamabiko-node-install.sh --show-link   # Reprint the tsubasa:// share URI
sudo bash yamabiko-node-install.sh --upgrade     # Lossless Wire v2 binary upgrade (preserves PSK & config)
sudo bash yamabiko-node-install.sh --upgrade --allow-protocol-upgrade  # Confirm Wire v1 -> Wire v2 upgrade
sudo bash yamabiko-node-install.sh --uninstall   # Clean removal of services, nft/UFW rules, config, and script-created zram/swap
```

---

## 3. Building from Source / Cross-Compiling (Advanced)

This repository vendors the patched `310.34-yamabiko` server source under `third_party/tsubasa/` (requires **Go `1.27.3+`** per `third_party/tsubasa/go.mod`; `install-node.sh` installs `go1.27.5` automatically if needed).

### 3.1 Cross-Compile Locally & Install via `--binary`

```bash
git clone https://github.com/brian952700/yamabiko-slugger.git
cd yamabiko-slugger/third_party/tsubasa

go version   # Requires Go 1.27.3+
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local \
  go build -trimpath -ldflags "-s -w" -o tsubasa-tun ./cmd/tsubasa-tun
```

Upload `tsubasa-tun` to your VPS and let `install-node.sh` configure sysctl, TLS, systemd, nftables, and firewall rules without compiling on the VPS:

```bash
sudo bash yamabiko-node-install.sh --binary ./tsubasa-tun --domain vpn.example.com --name My-Node
```

### 3.2 Manual Configuration Summary

If you configure `systemd` and `nftables` manually:
1. Install `tsubasa-tun` to `/usr/local/bin/tsubasa-tun` (`0755`) and copy `third_party/tsubasa/{LICENSE,NOTICE}` to `/usr/local/share/doc/tsubasa/`.
2. Enable IPv4 forwarding, `fq`, `bbr`, and 64 MiB socket buffers in `/etc/sysctl.d/99-tsubasa.conf`.
3. Create `/etc/tsubasa` (`0700`) and `/etc/tsubasa/tun.env` (`0600`) with `TSUBASA_PASSWORD=<32-char-random-key>`.
4. Launch `tsubasa-tun` with either **Chrome 158 zero-cert mimicry + triple-stack Fake-TCP**:
   ```text
   /usr/local/bin/tsubasa-tun \
     -mode server \
     -listen :15300 \
     -tcp-listen :15300 \
     -faketcp-listen :15301 \
     -look quic \
     -look-site www.cloudflare.com:443 \
     -tun-addr 10.9.0.1/24 \
     -gateway -multi -streams -fec \
     -control unix:/run/tsubasa/control.sock
   ```
   or **traditional CA-verified `-obfs` + HTTP masquerade**:
   ```text
   /usr/local/bin/tsubasa-tun \
     -mode server \
     -listen :15300 \
     -tcp-listen :15300 \
     -tcp-cert /etc/letsencrypt/live/<YOUR_DOMAIN>/fullchain.pem \
     -tcp-key /etc/letsencrypt/live/<YOUR_DOMAIN>/privkey.pem \
     -tcp-masquerade https://news.ycombinator.com/ \
     -tun-addr 10.9.0.1/24 \
     -gateway -multi -streams -fec -obfs -obfs-prefix quic \
     -control unix:/run/tsubasa/control.sock
   ```
   - `-faketcp-listen` (optional, single port or `<= 64`-port range distinct from `-tcp-listen`) runs UDP + TCP/TLS + Fake-TCP simultaneously over one TUN via `RunTripleTunServer` (or UDP + Fake-TCP via `RunDualUDPFakeTCPServer` if `-tcp-listen` is omitted).
   - `-gateway` manages a per-subnet nftables NAT table named `tsubasa_gw_<subnet>` (for `10.9.0.1/24`, `ip tsubasa_gw_10_9_0_0_24`).
   - If UFW is active with default `DROP` forwarding, run `ufw route allow in on tsub0 out on <WAN_IF>`.
5. For dual-stack UDP port hopping, load `/etc/tsubasa/porthop.nft`:
   ```nft
   table inet tsubasa_hop {
       chain prerouting {
           type nat hook prerouting priority dstnat; policy accept;
           iifname "<WAN_IF>" udp dport 15000-15999 counter redirect to :15300
       }
   }
   ```

---

## 4. Verification & Control Socket Inspection

```bash
# 1. Confirm version and Wire Protocol v2
/usr/local/bin/tsubasa-tun -version

# 2. Full status report (services, -look / Fake-TCP mode, /v1/users, /v1/flows, hop counters, recent logs)
sudo bash yamabiko-node-install.sh --status

# 3. Verify TUN interface, listeners, gateway NAT table, and port-hop table
ip addr show dev tsub0
ss -ulnp | grep tsubasa-tun
ss -tlnp | grep tsubasa-tun
nft list table ip tsubasa_gw_10_9_0_0_24
nft list table inet tsubasa_hop

# 4. Query the local Unix control socket directly
curl --unix-socket /run/tsubasa/control.sock http://localhost/v1/users
curl --unix-socket /run/tsubasa/control.sock http://localhost/v1/flows

# 5. Confirm PolyForm LICENSE and NOTICE are installed
ls -l /usr/local/share/doc/tsubasa/
```

---

## 5. `tsubasa://` Share URI Reference

All four native clients (iOS, macOS, Android, Windows) share the same `tsubasa://` URI format (including upstream `-link` parameters):

```text
# 1. Recommended (v3.2.0+): Chrome 158 QUIC/TLS 1.3 mimicry (zero VPS cert)
tsubasa://<PSK>@<VPS_IP>:15300?look=quic&sni=www.cloudflare.com&hop=15000-15999#My-Node

# 2. Triple-stack (Chrome 158 mimicry + Fake-TCP port hint for desktop clients)
tsubasa://<PSK>@<VPS_IP>:15300?look=quic&sni=www.cloudflare.com&hop=15000-15999&faketcp=15301#My-Node

# 3. Dedicated Fake-TCP direct link (macOS Root TUN Daemon / Windows Admin Service + WinDivert)
tsubasa://<PSK>@<VPS_IP>:15301?transport=faketcp&look=quic&sni=www.cloudflare.com#My-Node-FakeTCP

# 4. Traditional CA-verified TLS with strict SNI validation
tsubasa://<PSK>@<VPS_IP>:15300?obfs=quic&hop=15000-15999&sni=<YOUR_DOMAIN>#My-Node

# 5. Default self-signed TLS mode (empty SNI; UDP + cert-agnostic TCP/TLS fallback)
tsubasa://<PSK>@<VPS_IP>:15300?obfs=quic&hop=15000-15999#My-Node

# 6. Without port hopping
tsubasa://<PSK>@<VPS_IP>:15300?obfs=quic&hop=off&sni=<YOUR_DOMAIN>#My-Node
```

### Supported URI Fields (Export vs. Import Scope)

| Component / Query Param | Description | Emitted on Export | Parsed on Import |
|---|---|---|---|
| `<PSK>` (`user`) | Shared secret (Argon2id-derived to 32-byte PSK) | Yes | Yes |
| `<HOST>:<PORT>` | Server IP/domain and port (use `[ipv6]:port` for IPv6) | Yes | Yes |
| `look` | Chrome 158 browser mimicry: `quic` or `tls` (replaces `obfs`; requires cover domain in `sni=`) | Yes (when set) | Yes |
| `obfs` | Legacy obfuscation prefix: `quic`, `dtls`, `tls`, or `none` (default `quic`; ignored when `look=` is set) | Yes (when `look` is empty and enabled) | Yes |
| `hop` | UDP port-hopping range (e.g. `15000-15999`); `off` or `none` disables hopping | Yes (when set) | Yes |
| `sni` (`look_name` alias on Apple/Android import) | Cover domain matching server `--look-site` when `look=` is set; otherwise outer TLS SNI hostname enforcing strict CA + hostname verification (cannot be bypassed by `insecure`) | Yes (when set) | Yes |
| `transport` | `auto` (default: UDP with automatic TCP/TLS fallback), `udp`, `tcp`, `faketcp`, or `faketcp-auto` | Only when not `auto` | Yes |
| `faketcp` | Optional Fake-TCP port on triple-stack servers (e.g. `15301`, or first port of a `--faketcp-port` range) | Yes (when set) | Yes |
| `pq` | Post-Quantum ML-KEM-768 (`CapPQ`): enabled by default (`1`); set `pq=0` to disable on non-mimic links | Only when `0` | Yes |
| `tun` / `ip` | Optional fixed client TUN CIDR (e.g. `10.9.0.42/24`; `ip=` matches upstream `-link` URIs; omit for automatic per-device allocation) | No (local setting; Android emits if non-empty) | Yes |
| `paths` | Concurrent UDP paths (`1`–`8`, default `4`) | No (local setting; Android emits if != 4) | Yes |
| `#<NAME>` (`fragment`) | Display name (Android `tsubasa://` deep links show an explicit confirmation dialog displaying host, port, and SNI before importing) | Yes | Yes |

> **Fake-TCP client note**: Fake-TCP runs on **macOS Root TUN Daemon** (`SOCK_RAW` + `/dev/bpf*` + ref-counted `pf` anchor) and **Windows Admin Service** (requires user-supplied official WHQL-signed **WinDivert 2.2+** `WinDivert.dll` + `WinDivert64.sys` placed next to `yamabiko-daemon.exe` before installing `YamabikoService` — never bundled due to LGPLv3/GPLv2 licensing). Sandboxed **iOS** (`NEPacketTunnelProvider`) and non-root **Android** (`VpnService`) cannot open raw sockets and automatically fall back to UDP / TCP-TLS (`-look quic` / `-look tls` + `CapPQ`).
>
> **Scope note**: `tsubasa://` URIs intentionally exchange only core connection parameters. Advanced client-local tuning options (`tunMTU`, `portHopInterval`, `fec*`, `reorder`, `keepalive`, `dns`) are not serialized into `tsubasa://` links and retain client defaults unless adjusted in each client's Advanced Network settings.

---

## 6. Troubleshooting

1. **Handshake failure or protocol mismatch**
   - Run `/usr/local/bin/tsubasa-tun -version` and confirm `wire protocol 2` (`310.34-yamabiko`). Wire v1 servers cannot talk to Yamabiko `v3.1.0+` clients.
   - Verify the client password matches `TSUBASA_PASSWORD` in `/etc/tsubasa/tun.env`.
2. **Connected, but no internet egress**
   - Verify `sysctl net.ipv4.ip_forward` equals `1`.
   - If using UFW, run `ufw status verbose` and confirm a forward rule allows traffic `in on tsub0 out on <WAN_IF>` (add via `ufw route allow in on tsub0 out on <WAN_IF>` if missing).
   - Run `nft list tables` and verify a `tsubasa_gw_*` table exists for your TUN subnet.
3. **Stuck on "Connecting" with zero server logs**
   - Confirm your cloud provider security group allows **UDP `15000-15999`** (or your custom hop range) and **TCP `15300`**.
   - Check that `iifname` in `nft list table inet tsubasa_hop` matches the interface returned by `ip -4 route show default` (override with `--wan-if <iface>` if needed).
   - Tail live logs with `journalctl -u tsubasa-tun -f`.
4. **Per-user credentials and revocation**
   - Single-PSK mode allocates unique TUN IPs per device automatically. For multi-user isolation and individual revocation, configure `-peers /etc/tsubasa/peers.toml` (per-user `password` and `ips`), assign each client's `tun` address accordingly, and monitor per-user traffic via `--status` (`/v1/users`).
5. **Checking active transport & security mode**
   - **`UDP+BBR`**: Wire v2 `-streams` negotiated (TCP uses end-to-end BBR + Stripe-FEC streams; UDP uses multi-path FEC, with either Chrome 158 `-look quic` or legacy `-obfs`).
   - **`UDP`**: Classic multi-path FEC tunnel (fallback if `-streams` is disabled on the server).
   - **`TCP/TLS`**: UDP blocked or severely degraded; tunnel automatically fell back to TCP/TLS (or raw TCP Chrome TLS 1.3 mimicry when `-look quic`/`-look tls` is enabled).
   - **`Fake-TCP`**: Active on macOS Root TUN Daemon or Windows Admin Service (with user-supplied WinDivert 2.2+); falls back gracefully to UDP / TCP-TLS on non-privileged desktop runs, iOS, and non-root Android.
   - **`PQ` badge**: Confirms FIPS 203 ML-KEM-768 (`CapPQ`) post-quantum hybrid key exchange completed on the active session.
