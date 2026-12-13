# Yamabiko iOS（MyGo + NEPacketTunnelProvider）

基于 [egoist/mygo](https://github.com/egoist/mygo) 与 `tsubasa-stealth` 构建的原生 iOS 系统级 VPN 客户端。

## 内置特性

- **零预置节点**：首次启动为空节点列表，支持粘贴 `tsubasa://` 分享链接一键导入或手动填写服务端配置。
- **全套抗丢包与隐蔽协议**：
  - UDP 主力：RFC 9000 **QUIC 1-RTT 短包头**伪装 + 1-RTT X25519 + 256-bit PSK 握手 + 多路径端口跳跃 + FEC/HARQ 纠错；
  - TCP 回落：UDP 受阻时自动回落至带 TLS SNI 校验的 TCP 隧道。
- **专为 iOS 50MB 扩展内存红线优化**：
  - 在 **MyGo 主 App** 内预派生 Argon2id（64 MiB）32 字节 PSK，只传 32 字节密钥给 `PacketTunnel.appex`；
  - 扩展内设置 `debug.SetMemoryLimit(18 MiB)` + `GCPercent=60`、4 KiB 复用读包缓冲池与 CGO `autoreleasepool`，避免高速测速触发 iOS Jetsam。

---

## 零 Xcode 云端构建 `.ipa` 与 TestFlight 上传（GitHub Actions）

本仓库为 **100% 独立自包含仓库**（内嵌 `third_party/tsubasa`），无需本机安装 Xcode：

### 第 1 步：在 Apple Developer Portal 准备两个 App ID（只需一次）
登录 [developer.apple.com](https://developer.apple.com/account/resources/identifiers/list)：
1. 注册主 App ID，例如 `com.<你的前缀>.yamabiko`，勾选 **Network Extensions**；
2. 注册扩展 App ID，**必须**为 `<主AppID>.tunnel`（例如 `com.<你的前缀>.yamabiko.tunnel`），同样勾选 **Network Extensions**；
3. 为上述两个 App ID 分别创建对应的 **Provisioning Profile**（`Ad Hoc` 用于本机 USB 安装，`App Store Connect` 用于 TestFlight 分发）。

### 第 2 步：配置 GitHub Actions Secrets
在仓库 **Settings → Secrets and variables → Actions** 中配置：
- 通用签名 Secrets：
  - `IOS_BUNDLE_ID`：主 App Bundle ID
  - `APPLE_TEAM_ID`：10 位开发者团队 ID
  - `IOS_CERT_P12`：`.p12` 分发证书的 base64
  - `IOS_CERT_PASSWORD`：`.p12` 导出密码
- Ad Hoc 描述文件：
  - `IOS_APP_PROFILE`：主 App Ad Hoc `.mobileprovision` 的 base64
  - `IOS_EXT_PROFILE`：扩展 Ad Hoc `.mobileprovision` 的 base64
- TestFlight (`app-store`) 描述文件：
  - `IOS_APPSTORE_APP_PROFILE`：主 App App Store Connect `.mobileprovision` 的 base64
  - `IOS_APPSTORE_EXT_PROFILE`：扩展 App Store Connect `.mobileprovision` 的 base64
- 自动上传 TestFlight（可选，未配置时仍会产出可交给 Mac Transporter 的已签名 `.ipa`）：
  - `ASC_KEY_ID`：App Store Connect API Key ID
  - `ASC_ISSUER_ID`：App Store Connect Issuer ID
  - `ASC_API_KEY_P8`：API Key `.p8` 文件内容的 base64

### 第 3 步：触发构建
在 GitHub Actions 页面点击 **Run workflow**：
- 选择 `ad-hoc`：产出可直接 USB 安装的 `.ipa`；
- 选择 `app-store`：产出符合 App Store Connect 校验标准的 `.ipa`，并在配置了 API Key Secrets 时自动校验并上传至 TestFlight。
