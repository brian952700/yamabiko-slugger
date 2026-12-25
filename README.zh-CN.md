# Yamabiko (`v3.3.0`)

> **语言 / Languages**: [English](README.md) | 简体中文

面向 **[`tsubasa`](https://github.com/AFK-in-RL/tsubasa) Wire Protocol v2（`312.25-yamabiko`）** 的非官方独立多平台原生客户端（**iOS**、**macOS**、**Android**、**Windows**）与服务端部署工具集 —— 分别采用 **Swift + C NEON SIMD（Apple）**、**Kotlin/JVM（Android）** 与 **Rust + GPUI（Windows）** 构建，客户端零 Go 运行时、零 Electron / WebView、零内置节点。

---

## 上游致谢与免责声明

本仓库（`brian952700/yamabiko-slugger`）是实现 [`AFK-in-RL/tsubasa`](https://github.com/AFK-in-RL/tsubasa) 传输协议的**独立、非官方多平台原生客户端**，灵感来自 [`AFK-in-RL/yamabiko`](https://github.com/AFK-in-RL/yamabiko)。本项目**与 `AFK-in-RL` 无任何隶属、维护或背书关系**。

- **核心协议与参考 Go 服务端**：核心协议设计、线协议格式、拥塞控制、FEC/HARQ 算法及 `third_party/tsubasa/` 下的参考 Go 服务端，版权均归 [AFK-in-RL](https://github.com/AFK-in-RL)（Copyright 2026）所有。
- **原生客户端协议引擎**：`packages/TsubasaCore/`（Swift + C SIMD）、`android/tsubasa-core/`（Kotlin）与 `windows/crates/tsubasa-core/`（Rust）均为 `AFK-in-RL/tsubasa` 的衍生移植实现。
- **复用图标与标志素材**：`macos/Assets/{logo.png,logo-night.png,mark.png}` 及 `ios/Resources/Assets.xcassets/AppIcon.appiconset/AppIcon.png` 复用了 [`AFK-in-RL/yamabiko`](https://github.com/AFK-in-RL/yamabiko) 的图标素材（Copyright 2026 AFK-in-RL，基于 PolyForm Noncommercial License 1.0.0），其收录仅基于上游许可条款，不代表获得 `AFK-in-RL` 的背书或赞助。

---

## 许可证（非商业源码可用）

本仓库采用 **[PolyForm Noncommercial License 1.0.0](LICENSE)**（`PolyForm-Noncommercial-1.0.0`）发布 —— 这是**源码可用（source-available）非商业许可**，**并非** OSI 认证的开源（Open Source）许可证。

- **允许范围**：任何非商业用途的使用、修改与再分发（包括个人学习、研究、业余项目以及许可证界定的教育机构、慈善机构、公共研究机构与政府机构）。
- **商业用途需另行授权**：任何商业用途（包括企业内部商用或收费 VPN/代理服务）均须向原版权方 [AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa) 单独申请商业授权。
- **强制保留声明**：所有源码与二进制再分发均必须保留 [LICENSE](LICENSE)（或其 URL）以及 [NOTICE](NOTICE) 中的逐字声明：
  > `Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)`

第三方库、驱动（含 WireGuard LLC 基于 Wintun Prebuilt Binaries License 发布的官方预编译 `wintun.dll`）与路由数据集（含 MIT 许可的 `gaoyifan/china-operator-ip`）仍受其各自许可证约束，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

---

## 协议版本与平台支持矩阵

> [!IMPORTANT]
> **`v3.1.0+` 强制要求 Wire Protocol v2**：所有客户端均严格校验 **Wire Protocol v2（`min=2, max=2`）**，拒绝连接旧版 Wire v1 服务端（`v1.0.0-rc.*` / `1.2.x`）。请参考 [docs/server-setup-guide.md](docs/server-setup-guide.md)（[English Guide](docs/server-setup.md)）部署或升级至 **`312.25-yamabiko`**。

| 平台 | 最低系统 / 架构 | 技术栈与关键依赖 | 隧道 / 路由模式 | 界面语言 |
|---|---|---|---|---|
| **iOS** | iOS `17.0+`（`arm64`） | SwiftUI + Swift Charts + `NEPacketTunnelProvider` + `packages/TsubasaCore`（Swift + C99 恒定时间 FIPS 203 ML-KEM-768 与 ARM64 NEON/EOR3 `CTsubasaGF` GF(256) 向量加速 + `Cap312`/`CapBack` + Chrome 158 `-look quic`/`-look tls` + `noHTTP3` + `CryptoKit`/`CommonCrypto`/`Network.framework`） | 系统 VPN（规则分流 / 全局模式；受沙盒限制不开放原始套接字，自动使用 Chrome 158 `-look quic`/`-look tls` + `CapPQ`/`Cap312`/`CapBack`） | 简体中文（`zh_CN`）* |
| **macOS** | macOS `14.0+`（`arm64` / `x86_64`） | SwiftUI + `MenuBarExtra` + `YamabikoDaemon`（`utun` + 启动随机 Bearer Token 鉴权的本地 IPC + Root 权限门控的 XNU Fake-TCP：`SOCK_RAW` + `/dev/bpf*` + 防冲刷引用计数 `pf` 锚点）+ `packages/TsubasaCore` | **代理模式**（本地 SOCKS5/HTTP；协商 `-streams` 后直连原生 `TsubasaStream`，否则回落 `utun`）与 **TUN 模式**（`utun`，规则/全局，支持 Root Fake-TCP） | 简体中文（`zh_CN`）* |
| **Android** | Android `8.0+`（`API 26–35`，架构无关 JVM/Kotlin） | Kotlin + Jetpack Compose Material 3 + `VpnService` + 快捷开关磁贴 + `android/tsubasa-core`（纯 Kotlin/JVM FIPS 203 ML-KEM-768 + `Cap312`/`CapBack` + Chrome 158 `-look quic`/`-look tls` + `noHTTP3`，零 NDK/CGO）+ `tsubasa://` 深度链接导入确认弹窗 + 可选 Root 辅助 | 系统 VPN（规则分流 / 全局模式 + 分应用绕过；非 Root 自动使用 Chrome 158 `-look quic`/`-look tls` + `CapPQ`/`Cap312`/`CapBack`） | 简体中文（`zh_CN`）* |
| **Windows** | Windows `10 / 11 / Server`（`x64`） | Rust + `gpui`（Apache-2.0 GPU 加速原生界面）+ `yamabiko-daemon`（`ABOVE_NORMAL_PRIORITY_CLASS` 进程提权 + 启动随机 Bearer Token 鉴权的本地 IPC + 可选动态加载用户自备 WinDivert 2.2+ `WinDivertRecvEx` IPv4/IPv6 批量收包）+ `tsubasa-core`（纯 Rust FIPS 203 ML-KEM-768 + `Cap312`/`CapBack` + Chrome 158 拟态 + `noHTTP3` + `rustls`/`ring`）+ `smoltcp` 回落 + `YamabikoService`（`%ProgramFiles%\Yamabiko\Service\`）+ 官方 WHQL 签名 `wintun.dll` 0.14.1（SHA-256 校验） | **代理模式**（免管理员权限；协商 `-streams` 后直连 `TsubasaStream`，否则回落 `smoltcp`）与 **TUN 模式**（`wintun.dll` + 系统服务，规则/全局，放入自备 WinDivert 后支持 Fake-TCP —— *可能触发游戏反作弊*） | 简体中文（`zh_CN`）* |
| **Linux 服务端** | Debian 12/13、Ubuntu 22.04/24.04、Rocky/Alma 9（`amd64` / `arm64`） | Go `1.27.5+`，内置 `third_party/tsubasa/`（`312.25-yamabiko` / Wire Protocol v2），`nftables`（`inet tsubasa_hop`）、`systemd`（`CAP_NET_BIND_SERVICE` + `ExecReload`）、`-control` Unix Socket | **服务端自动识别伪装**（单端口同时服务明文 / `-obfs` / `-look quic` / Fake-TCP TLS）+ Linux Fake-TCP TSO/`sendmmsg` + 保留 TCP/TLS 三栈叠加层（`-tcp-listen` + 有界 HTTP 伪装）+ UDP 端口跳跃 | 命令行（中英双语文档） |

\* *当前四端客户端界面均为简体中文；欢迎提交多语言本地化 PR（见 [CONTRIBUTING.md](CONTRIBUTING.md)）。*

### 核心协议特性（`tsubasa` Wire v2 / `312.25-yamabiko`）
- **`Cap312` 紧凑帧头、多路径流条带化与 Brief 交互条带**：8 字节 `ShortHeader`（仅 24 B AEAD 开销）、零开销明文 / 5 B TLS `obfs.Short`（使用传统 `obfs=quic`/`dtls` 时自动回落以保持兼容）、短隧道帧（`0x13`–`0x16`）、Fake-TCP `PSH` 省略与 TLS 记录拆包、多路径 `lane` 流条带化与共享瓶颈检测、面向交互请求与数据报的专用 **brief** 条带（`briefSpan=8ms`）与 `haste` 突发平滑、被动长度黑洞探测（`PROBE` round 0），以及默认 `fec.min=0`（零丢包链路不再浪费纠错带宽）。
- **`CapBack` QUIC 浏览器生命周期与 0-RTT 恢复**：`-look quic` 空闲流在 29 秒后静默退休（活跃期 27 秒保活、会话保留 24 小时），重新发包时通过 `0xd0` 早数据帧与 Chrome 158 `pre_shared_key` + `early_data` 扩展瞬间 0-RTT 恢复，大幅提升 DPI 隐蔽性与移动端续航。
- **后量子混合握手（`CapPQ` / FIPS 203 ML-KEM-768）**：X25519 + ML-KEM-768 + Argon2id 派生 PSK（64 MiB / 4 并发道，在 UI 进程异步派生，确保移动端 VPN 扩展不触发内存上限）、HKDF-SHA256、AES-256-GCM 与 8,128 槽位抗重放窗口 —— 四端零新增第三方依赖，同时支持两阶段 `TypeKEM (0x0E)` FEC 升级与 1-RTT 混合握手。
- **服务端自动识别伪装 vs. 三栈 TCP/TLS 回落**：`312.25-yamabiko` 服务端可在同一端口自动识别客户端伪装（明文、`-obfs`、`-look quic`、Fake-TCP TLS）并为 QUIC 拟态客户端动态镜像 SNI。**与上游原版差异说明**：上游原版 `AFK-in-RL/tsubasa v312.25` 已移除 TCP/TLS 流传输（`-tcp-listen`），而本项目的 `scripts/install-node.sh` 与 `third_party/tsubasa/` **刻意保留了 TCP/TLS + 有界 HTTP 伪装三栈叠加层**，确保受沙盒/非 Root 限制无法使用 Fake-TCP 原始套接字的 iOS 与 Android 客户端在 UDP 受阻网络下依然可用。
- **Chrome 158 浏览器拟态、主动 `noHTTP3` 拒绝与批量 UDP 测速**：四端原生实现 RFC 9001 QUIC v1 Initial（`X25519MLKEM768` / ECH ClientHello）+ REALITY 风格裸 TCP Chrome TLS 1.3 回落（**免本地证书**，探测流量转发至 `--look-site`），新增无状态 RFC 9000 `noHTTP3` QUIC 版本协商（`0x1a2a3a4a`）、L3 `linkOnly` 组播/广播过滤、节点列表一键免 Root/免 WinDivert UDP RTT 批量测速，以及隐藏/后台窗口自动暂停 1 Hz 遥测轮询。
- **新干线风格主题与实时诊断**：内置新干线灵感配色方案、实时吞吐曲线、后量子（`PQ`）状态标识、多路径健康轨道与 60 秒 FEC 评分卡。

---

## 快速开始：3 分钟自建部署与使用

### 第 1 步 — Linux VPS 一键部署服务端

在 Linux VPS（Debian 12/13、Ubuntu 22.04/24.04、Rocky/Alma 9，`amd64` 或 `arm64`）的云安全组 / 防火墙中放行以下端口：
- **`UDP 15000-15999`**（UDP 端口跳跃区间）
- **`TCP 15300`**（TCP/TLS 自动回落端口）
- **`TCP 15301`**（可选 —— 仅在使用 `--faketcp-port 15301` 开启 Fake-TCP 时需要）
- **`TCP 80`**（仅在使用 `--domain` 申请 Let's Encrypt 证书时临时需要）

下载并运行加固版一键部署脚本（`312.25-yamabiko` / Wire Protocol v2 —— 支持服务端自动识别伪装，并保留面向 iOS/Android 的 TCP/TLS 回落）：

```bash
curl -fsSL https://raw.githubusercontent.com/brian952700/yamabiko-slugger/main/scripts/install-node.sh -o yamabiko-node-install.sh

# 方案 A（v3.3.0+ 推荐）：免证书 Chrome 158 QUIC/TLS 1.3 拟态 + Cap312/CapBack/CapPQ + TCP/TLS 回落
sudo bash yamabiko-node-install.sh --look quic --look-site www.cloudflare.com:443 --name MyNode

# 方案 A+（三栈同服）：Chrome 158 拟态 + Fake-TCP（TSO/sendmmsg）+ 保留 TCP/TLS 回落共享同一 TUN
sudo bash yamabiko-node-install.sh --look quic --look-site www.cloudflare.com:443 --faketcp-port 15301 --name MyNode

# 方案 B（传统自有域名 CA 证书）：Let's Encrypt 证书 + 严格外层 SNI 校验 + 有界 HTTP 伪装
sudo bash yamabiko-node-install.sh --domain vpn.example.com --name MyNode

# 方案 C（默认零参数安装）：服务端自动识别伪装 UDP + 保留 TCP/TLS 回落 + HTTP 伪装 + UDP 15000-15999 端口跳跃
sudo bash yamabiko-node-install.sh
```

安装完成后，脚本会自动打印可直接导入的 **`tsubasa://`** 分享链接。更多高级参数、自有证书与 Wire v1 → v2 跨代升级详见 [docs/server-setup-guide.md](docs/server-setup-guide.md)（[English Guide](docs/server-setup.md)）。

### 第 2 步 — 安装客户端并导入 `tsubasa://` 链接

前往 **[GitHub Releases（`releases/latest`）](https://github.com/brian952700/yamabiko-slugger/releases/latest)** 下载对应平台安装包，导入第 1 步生成的 `tsubasa://` 链接即可一键连接：

- **macOS（`macOS 14.0+`）**：安装 `Yamabiko-macOS-vX.Y.Z-arm64.dmg`（拖入 `/Applications`）。若 Ad-Hoc 签名触发系统 Gatekeeper 提示，请执行：
  ```bash
  xattr -cr /Applications/Yamabiko.app
  ```
- **Windows（`Windows 10 / 11 / Server x64`）**：运行 `Yamabiko-Windows-vX.Y.Z-x64-Setup.exe`（管理员安装包）或解压 `Yamabiko-Windows-vX.Y.Z-x64-Portable.zip`（便携版）。
- **Android（`Android 8.0+ / API 26–35`）**：直接安装 `Yamabiko-Android-vX.Y.Z.apk`（正式签名 Release APK）。
- **iOS（`iOS 17.0+`，未签名 IPA — 自签安装）**：下载 `Yamabiko-iOS-vX.Y.Z-unsigned.ipa`：
  - **TrollStore（巨魔商店）**：直接导入安装即可——打包流程已同时为主应用 `Yamabiko.app` 与扩展 `PlugIns/PacketTunnel.appex` 写入 `Network Extensions (packet-tunnel-provider)` 及 TrollStore IPC 所需的 `application-identifier`（`TROLLTROLL.<bundleId>` / `TROLLTROLL.<extBundleId>`）与 `com.apple.developer.team-identifier`（`TROLLTROLL`）权限，不仅可直接运行 VPN 隧道，还能正常建立 `NETunnelProviderSession.sendProviderMessage` 进程间通信（实时速率、日志与状态回传）。
  - **付费 Apple 开发者证书（Feather / ESign / Sideloadly / Xcode）**：使用你自己的证书同时签名主应用（`<your.bundle.id>`）和扩展 `PlugIns/PacketTunnel.appex`（`<your.bundle.id>.tunnel`），并启用 **`Network Extensions (packet-tunnel-provider)`** 权限（若证书配置了 `App Groups` `group.<your.bundle.id>` 同样兼容，但非必需；仓库内提交的 `ios/{App,Extension}/*.entitlements` 保持纯净，Yamabiko 无硬编码 App Group，运行期自动根据已签名的 Bundle ID 动态推导 `<your.bundle.id>.tunnel`，无需重新编译）。
  - **免费 7 天个人 Apple ID 说明**：免费个人 Apple ID 无法签发 `NEPacketTunnelProvider` 网络扩展权限；请使用 **TrollStore**、带网络扩展权限的**付费开发者证书**，或在 **Xcode** 中配合付费开发者账号本地编译。

### 第 3 步 — 常用节点运维命令

```bash
sudo bash yamabiko-node-install.sh --status      # 查看服务状态、/v1/users 与 /v1/flows 统计、端口跳跃计数与日志
sudo bash yamabiko-node-install.sh --show-link   # 重新打印 tsubasa:// 分享链接
sudo bash yamabiko-node-install.sh --upgrade     # 同代 Wire v2 无损升级（保留密钥与配置）
sudo bash yamabiko-node-install.sh --uninstall   # 完整卸载服务、nft/UFW 规则、配置文件与脚本创建的 zram/swap
```

---

## 仓库目录结构

```text
yamabiko-slugger/
├── packages/
│   ├── TsubasaCore/          # Swift + C ARM64 NEON (CTsubasaGF) Wire v2 引擎（iOS + macOS）
│   └── YamabikoShared/       # 共享 NodeConfig、tsubasa:// URI 解析/导出、新干线灵感配色与评分卡
├── ios/                      # SwiftUI iOS App + NEPacketTunnelProvider（XcodeGen project.yml）
├── macos/                    # SwiftUI macOS App + MenuBarExtra + YamabikoDaemon + build.sh
├── android/
│   ├── tsubasa-core/         # Kotlin/JVM Wire v2 引擎与 Go 实测互通测试
│   └── app/                  # Jetpack Compose Material 3 Android App + VpnService + 快捷磁贴
├── windows/
│   ├── crates/tsubasa-core/  # Rust Wire v2 引擎（ring/rustls）与 Go 实测互通测试
│   ├── crates/yamabiko-daemon/ # Windows 代理 / WinTun TUN 守护进程与系统服务
│   ├── crates/yamabiko-app/  # Rust + GPUI 原生桌面端界面
│   └── installer/yamabiko.iss  # Inno Setup 6 x64 安装包脚本
├── third_party/tsubasa/      # 附带的 AFK-in-RL/tsubasa（312.25-yamabiko）与 Go interopserver
├── scripts/
│   ├── install-node.sh       # 加固版一键 Linux VPS 部署脚本（v312.25 / Wire v2）
│   └── update-rules.py       # 中国 IPv4 分流基线生成脚本（gaoyifan/china-operator-ip, MIT）
├── docs/
│   ├── server-setup-guide.md # 自建 Linux VPS 服务端部署指南（简体中文）
│   └── server-setup.md       # 自建 Linux VPS 服务端部署指南（English）
├── .github/
│   ├── workflows/
│   │   ├── ci.yml            # 仅运行于 GitHub 托管 Runner 的公开 PR/主干 CI
│   │   ├── build-ios.yml     # iOS IPA 构建与可选 TestFlight 工作流
│   │   ├── build-macos.yml   # macOS DMG 构建工作流
│   │   ├── build-android.yml # Android APK 构建工作流
│   │   ├── build-windows.yml # Windows x64 便携包 + Inno Setup 安装包工作流
│   │   ├── release.yml       # 多平台 GitHub Release 发布工作流
│   │   └── update-rules.yml  # 每周同步 MIT GeoIP 基线并自动提 PR 的工作流
│   ├── ISSUE_TEMPLATE/
│   └── PULL_REQUEST_TEMPLATE.md
├── LICENSE                   # PolyForm Noncommercial License 1.0.0
├── NOTICE                    # 上游强制声明与归属说明
├── THIRD_PARTY_NOTICES.md    # 第三方库、Wintun PBL 与数据集许可声明
├── CHANGELOG.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── SECURITY.md
```

---

## 定位边界、工程权衡与已知限制

以下内容如实说明本项目的架构边界与权衡：

1. **单节点 L3/Stream VPN 客户端（非 Clash / sing-box / Surge）**：
   - Yamabiko 定位为轻量级 `tsubasa` 专用单节点原生客户端，**不支持**多协议后端（VMess/VLESS/Trojan/Shadowsocks）、策略组、链式代理或用户自定义规则脚本引擎。
2. **中国 IPv4 分流基线与移动端路由表上限**：
   - 内置分流基线取自 [`gaoyifan/china-operator-ip`](https://github.com/gaoyifan/china-operator-ip)（`china.txt`，**MIT 许可**，`2026-12-24` 快照），共 **4,111** 条聚合 IPv4 CIDR，覆盖 **285,107,711** 个 IPv4 地址。
   - 受移动端系统 VPN 路由表容量限制，各端规则模式的内核直连绕过比例不同：
     - **macOS TUN 与 Windows WinTun（`<= /32`）**：**4,111 / 4,111 条 CIDR（100%）** 全部在系统路由表层直连绕过。
     - **iOS（`<= /18`）**：**1,102 / 4,111 条 CIDR（26.8%）**，覆盖 **279,871,488 个 IP（98.16%）** 直连绕过；其余 3,009 条 `/19`–`/24` 细碎网段（1.84%）仍会进入 TUN。
     - **Android 13+ / API 33+（`<= /19`）**：**1,355 / 4,111 条 CIDR（33.0%）**，覆盖 **281,944,064 个 IP（98.89%）** 通过 `excludeRoute` 绕过；其余 2,756 条网段（1.11%）进入 TUN（配合分应用 `addDisallowedApplication` 进一步缓解）。
     - **Android 8–12 / API 26–32（`<= /17` 补集）**：**932 / 4,111 条 CIDR（22.7%）**，覆盖 **277,086,208 个 IP（97.19%）**；其余 3,179 条网段（2.81%）进入 TUN。
   - 运行期自动更新同样拉取 `gaoyifan/china-operator-ip`（MIT）的 `china.txt`，并强制校验前缀长度（拒绝 `< /8`、默认路由及 RFC 1918/回环/链路本地/CGNAT 网段）。
3. **有状态用户态 TCP 桥接与 DNS 缓存**：
   - 客户端并非无状态包转发器：各端维护有状态的 `LocalTCPBridge`（iOS/Android 保持 Jetsam 安全的移动端并发流上限，macOS/Windows 在 `v3.3.0` 提升至最高 4,096 并发流）、`PacketDNSInterceptor`（512 条 DNS 缓存）、macOS `TunnelDNSResolver`（1,024 条缓存）以及 Windows 非流回落下的 `smoltcp`。运行内存会随活跃 TCP 并发流数动态变化。
4. **统一抑制 `AAAA` / `SVCB` / `HTTPS` 记录与主动 `noHTTP3` 拒绝**：
   - 四端默认统一对 **`AAAA`（28）**、**`SVCB`（64）** 与 **`HTTPS`（65）** DNS 查询返回合成空 `NOERROR`（`suppressHTTPSSVCB = true`），**并**在开启 `-streams` 时于 TUN 数据面直接对出站 UDP:443 QUIC Initial 包回复无状态 RFC 9000 QUIC 版本协商包（`0x1a2a3a4a`，`noHTTP3`），全面拦截缓存的 `Alt-Svc: h3`、浏览器 DoH 与全局模式下的 HTTP/3，确保网页流量稳定走端到端 BBR `TsubasaStream`（TCP）以获得更低延迟与更高吞吐。权衡：默认期间会抑制 HTTP/3（QUIC）与基于 HTTPS 记录的 `alpn=h3`/ECH 发现；如确需浏览器走 UDP HTTP/3，可在设置中开启 **“允许 HTTP/3”**。
5. **规则模式 DNS 隐私、局域网/内网域名与 TCP:53 说明**：
   - **快速通道列表**：**261 个中国直连域名后缀**直发国内 DNS（`223.5.5.5` / `119.29.29.29`）；**61 个精选海外代理快通后缀**完全跳过国内 DNS 探测，直走加密隧道 DNS（`1.1.1.1` / 服务端流 `OPEN`）。
   - **未命中域名与严格隐私 DNS**：规则模式默认下，未命中上述两张后缀表的未知 `A` 域名会并行竞速国内明文 UDP:53 与隧道 DNS 以实现自动分流。如希望未知海外域名**零国内 DNS 暴露**，请开启**严格隐私 DNS（Strict Privacy DNS）**（仅 261 个直连后缀查国内 DNS，其余未知域名全部走加密隧道）或切换至**全局模式**。
   - **企业内网 / 局域网域名限制**：TUN 规则模式使用固定公共国内 DNS（`223.5.5.5`/`119.29.29.29`），且 `isDirectPublicIPv4` 会过滤 RFC 1918 私网地址，因此多级企业内网域名（如 `*.corp.internal`）在 TUN 规则模式下不会由本地路由器 DHCP DNS 解析（桌面代理模式对 `.local`、`.lan` 与单标签主机名仍回退系统解析）。
   - **TCP:53**：`PacketDNSInterceptor` 仅拦截 UDP:53（且不缓存截断标志 `TC=1` 的应答）；发往 `virtualDNSIP` 的 TCP:53 查询会经由 `LocalTCPBridge` 直接转发至隧道远端 DNS。
6. **服务端自动识别伪装、上游原版 `v312.25` 与三栈 TCP/TLS 差异及自签证书行为**：
   - **`312.25-yamabiko` 服务端自动识别伪装**：通过 `scripts/install-node.sh` 部署的服务端可在同一端口同时兼容明文、`-obfs`、`-look quic` 与 Fake-TCP TLS 客户端，并为 QUIC 拟态客户端动态镜像 SNI。在 **`--look quic`** 模式下，服务端无需任何本地 TLS 证书：UDP（`-look quic`）与 TCP 回落（`-look tls`）均在 Chrome 158 ClientHello 帧内完成 X25519 + ML-KEM-768 加密鉴权，非认证探测流量自动转发至 `--look-site`（默认 `www.cloudflare.com:443`）。
   - **上游原版 `AFK-in-RL/tsubasa v312.25` 与 Yamabiko 三栈服务端差异**：上游原版 `v312.25` 已删除 TCP/TLS 流传输（`-tcp-listen` / `transport=tcp`），仅保留 UDP 与 Fake-TCP；而本仓库的 `scripts/install-node.sh` 与 `third_party/tsubasa/` 刻意保留了 TCP/TLS + 有界 HTTP 伪装三栈叠加层，以保障 iOS 与非 Root Android 客户端在 UDP 受阻网络下的连通性。若直连上游原版 `v312.25` 服务端，请使用 UDP 或 Fake-TCP（`transport=udp` / `faketcp` / `faketcp-auto`）。
   - 在传统 **`-obfs`** 模式下，配置 `sni`（使用 `--domain` 或 CA 签名证书部署）时，所有客户端均严格校验外层 TLS 证书链与主机名（且 `&insecure=1` 不会覆盖 `sni`）；`sni` 为空（`scripts/install-node.sh` 默认自签证书模式）时，外层 TCP/TLS 会跳过 CA 证书校验，并在外层 TLS 失败时可能回退至外层明文 TCP（内层仍由 X25519 + ML-KEM-768 + PSK 保护，但外层无法防御主动 TLS 中间人）。生产环境推荐使用 `--look quic` 或 `--domain`。
7. **仅 IPv4 出口（`Refuser6`）与三层 `linkOnly` 过滤**：
   - 隧道刻意采用 IPv4 单栈出口，通过 `Refuser6` 主动拒绝 IPv6 包以让双栈应用瞬间回退到 IPv4（避免 Happy Eyeballs 卡顿），并在 L3 TUN 环路主动丢弃出站 IPv4 组播（`224.0.0.0/4`）与 TUN 子网广播包（`linkOnly`），防止空闲局域网噪音唤醒隧道。
8. **协议覆盖范围、Fake-TCP 平台限制、Windows 反作弊提示与尚未移植特性**：
   - **`CapPQ`（FIPS 203 ML-KEM-768）**、**`Cap312`**、**`CapBack`**、**`-look quic`** 与 **`-look tls`** Chrome 158 浏览器拟态已**在四端原生客户端（iOS / macOS / Android / Windows）完整实现**，且零新增第三方依赖。
   - **`Fake-TCP`** 支持 **Linux 服务端**（`-faketcp-listen` / `ListenWire("auto")`，支持 TSO 与 `sendmmsg`）、**macOS Root TUN 守护进程**（`SOCK_RAW` + `/dev/bpf*` + 防冲刷引用计数 `pf` 锚点）与 **Windows 管理员服务**（需用户自行从上游获取官方 WHQL 签名 **WinDivert 2.2+** 的 `WinDivert.dll` + `WinDivert64.sys`，并在安装 `YamabikoService` 前放入 `yamabiko-daemon.exe` 同目录 —— 因 LGPLv3/GPLv2 许可限制，本仓库与发行包**永不内置** WinDivert 二进制）。
   - **Windows WinDivert 游戏反作弊警示**：启用 Windows Fake-TCP 时加载的用户自备 `WinDivert64.sys` 内核数据包拦截驱动，可能触发或冲突于内核级游戏反作弊系统（如 Vanguard、BattlEye、Easy Anti-Cheat、ACE 等）。游玩受内核反作弊保护的游戏时，请关闭 Fake-TCP 并切换为 UDP（`-look quic`）或 TCP/TLS 模式（该模式不会加载 WinDivert）。
   - **iOS（`NEPacketTunnelProvider` 沙盒）** 与 **非 Root Android（`VpnService`）** 受操作系统内核限制无法打开原始套接字，导入 Fake-TCP 链接时会自动回落至 UDP / TCP-TLS，并完整保留 Chrome 158 `-look quic` / `-look tls` + `CapPQ` / `Cap312` / `CapBack` 能力。
   - **其余尚未移植的上游 `AFK-in-RL/tsubasa` 特性**：多跳中继链（`CapCarry` / `CapHops`，`via=`）、HTTP/Base64 订阅自动拉取与 IPv6 出口 TUN。
9. **`tsubasa://` 链接字段范围**：
   - 分享链接用于交换核心连接字段（密钥、主机端口、逗号分隔的额外服务器地址 `also=`、`look`、`obfs`、`hop`、`sni`/`look_name`、`transport` [`auto`/`udp`/`tcp`/`faketcp`/`faketcp-auto`]、`faketcp`、`pq`，导入时额外识别 `tun`/`ip` —— 对 `-multi -link` 生成的 `.0/24` 网段自动挑选可用主机 IP —— 与 `paths`），不包含 `tunMTU`、`portHopInterval`、`fec*`、`reorder`、`keepalive`、`dns`、`allowHTTP3` 等高级本地调优项。

---

## 从源码构建

首先克隆本仓库：

```bash
git clone https://github.com/brian952700/yamabiko-slugger.git
cd yamabiko-slugger
```

### 1. Linux 服务端（`third_party/tsubasa` — 需要 Go `1.27.5+`）

```bash
cd third_party/tsubasa
go test -count=1 ./...

# 交叉编译 Linux amd64 服务端（ARM64 服务器改为 GOARCH=arm64）
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local \
  go build -trimpath -ldflags "-s -w" -o tsubasa-tun ./cmd/tsubasa-tun
```

完整 VPS 部署流程（systemd、UDP+Fake-TCP+TCP/TLS 三栈、`inet tsubasa_hop`、UFW/nftables 与 Wire v2 升级门禁）详见 [docs/server-setup-guide.md](docs/server-setup-guide.md)（[English Guide](docs/server-setup.md)）。

### 2. macOS（`macos/` — macOS `14.0+`、Swift `5.10+`，互通测试需 Go `1.27.5+`）

```bash
# 运行 Swift 线协议校验与 Swift <-> Go 实测互通套件
(cd packages/TsubasaCore && swift run -c release TsubasaVerify)

# 构建 Yamabiko.app、YamabikoDaemon 与 macos/dist/Yamabiko-macOS-v3.3.0-<arch>.dmg
./macos/build.sh

# 可选：同时安装至 /Applications/Yamabiko.app
./macos/build.sh --install
```

### 3. iOS（`ios/` — macOS + Xcode `16+` + XcodeGen）

```bash
brew install xcodegen

# 运行 TsubasaCore 校验与 Go 实测互通套件
(cd packages/TsubasaCore && swift run -c release TsubasaVerify)

# 生成 ios/Yamabiko.xcodeproj（可新建 ios/Local.xcconfig 覆盖个人 Bundle ID 与 Team ID）
(cd ios && xcodegen generate --spec project.yml)
open ios/Yamabiko.xcodeproj
```

如需通过 GitHub Actions 使用自己的 Apple 开发者凭据自动打包 Ad-Hoc 或上传 TestFlight，请参考 [.github/workflows/build-ios.yml](.github/workflows/build-ios.yml)。

### 4. Android（`android/` — JDK `17` + Android SDK `API 35` + Go `1.27.5+`）

```bash
cd android
./gradlew :tsubasa-core:test          # 运行 Kotlin 单元测试与 Kotlin <-> Go 实测互通测试
./gradlew :app:assembleDebug          # 本地构建 Debug APK（无需正式签名密钥）

# 正式 Release 签名构建（CI 会设置 ANDROID_REQUIRE_RELEASE_SIGNING=true 防止静默回退 Debug 签名）：
ANDROID_KEYSTORE_PATH=/path/to/release.jks \
ANDROID_KEYSTORE_PASSWORD=... \
ANDROID_KEY_ALIAS=... \
ANDROID_KEY_PASSWORD=... \
./gradlew :app:assembleRelease
```

### 5. Windows（`windows/` — Windows `10/11 x64`、Rust stable MSVC、Go `1.27.5+`）

```powershell
cd windows
cargo test --locked -p tsubasa-core
cargo test --locked -p yamabiko-daemon
cargo build --release --workspace
```

便携运行时，请从 [wintun.net](https://www.wintun.net/) 获取官方 WHQL 签名 `wintun.dll`（0.14.1 `amd64`）与 `WINTUN-LICENSE.txt`（由 `wintun-0.14.1.zip` 中的 `wintun/LICENSE.txt` 重命名），并与仓库根目录的 `LICENSE`、`NOTICE`、`THIRD_PARTY_NOTICES.md` 一同放置于 `Yamabiko.exe` / `yamabiko-daemon.exe` 同目录；安装包构建请使用 Inno Setup 6 编译 `windows/installer/yamabiko.iss`（完整 SHA-256 校验打包步骤见 [.github/workflows/build-windows.yml](.github/workflows/build-windows.yml)）。如需在 Windows 管理员服务模式下启用 **Fake-TCP**，请自行从上游获取官方 WHQL 签名 **WinDivert 2.2+**（`WinDivert.dll` + `WinDivert64.sys`，本仓库与发行包永不内置），并在安装 `YamabikoService` 前放入 `yamabiko-daemon.exe` 同目录（**反作弊提示**：加载 `WinDivert64.sys` 可能触发内核级游戏反作弊系统，游玩受反作弊保护的游戏时请关闭 Fake-TCP）。

---

## 安全报告与参与贡献

- **安全漏洞披露**：请勿公开提交安全漏洞 Issue，详见 [SECURITY.md](SECURITY.md)。
- **参与贡献**：请阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。核心传输协议相关改动请提交至上游 [AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa)。
- **版本变更记录**：见 [CHANGELOG.md](CHANGELOG.md)。
