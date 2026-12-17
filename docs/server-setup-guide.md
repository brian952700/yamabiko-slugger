# Yamabiko / Tsubasa 自建节点部署指南

> **适用对象**：安装了 **Yamabiko**（iOS / macOS / Android / Windows 全平台客户端）后，希望在自己的 Linux VPS 上搭建专属 Tsubasa 抗丢包、低功耗加密节点的用户。
>
> **协议特点（v1.2 / Yamabiko v2.2+）**：
> - **端到端 BBR + Tail-FEC 可靠流加速（`-streams`）**：TCP 业务直接在加密隧道之上运行独立的 BBR 拥塞控制与尾部前向纠错（Tail-FEC），彻底消除“TCP over TCP”的丢包降速与队头阻塞；UDP/DNS 流量同时走多路径 GF(256) FEC + HARQ 纠错；
> - **Linux 批量收发与 SplitMix64 FEC 增强**：基于 `tsubasa v1.0.0-rc.2.1`，服务端支持 Linux `recvmmsg`/`sendmmsg` + UDP GSO 批量发包，并修复了大包生成矩阵线性相关问题；
> - **外层流混淆 + UDP 端口跳跃**：默认支持 `QUIC` / `DTLS` / `随机流` 外层混淆与后台多端口轮换，降低单端口 UDP 限速与特征识别风险；
> - **移动端空闲静默省电（Idle Quiesce）**：无业务流量超过 5 秒后自动停止服务端主动探测与周期 `FECCFG` 推送，仅对客户端保活单次 ACK，让手机 5G/LTE 基带稳定进入 `RRC_IDLE` 深度休眠，有流量到来时 1-RTT 瞬间唤醒；
> - **TCP/TLS 自动回落**：遇到彻底封锁 UDP 的网络（如部分公司/酒店 Wi-Fi）时，自动回落至真实 CA 证书保护的 TCP/TLS 隧道；
> - **多设备免配置共存**：Yamabiko 会自动为每台设备分配独立内网地址，iPhone、iPad、Mac、Android、Windows 可同时连接同一台服务器而互不冲突。

---

## 零、一键脚本快速部署（推荐）

如果你想跳过手动步骤，直接把本仓库的 [scripts/install-node.sh](../scripts/install-node.sh)（或 Release 附件中的 `yamabiko-node-install.sh`）上传到任意 Debian / Ubuntu / Rocky / Alma / CentOS VPS，以 `root` 执行一条命令即可完成编译、0 Hz 省电补丁、内核调优、端口跳跃与导入链接生成：

```bash
# 纯 UDP + QUIC 混淆 + 15000-15999 端口跳跃（零交互一键完成）
bash yamabiko-node-install.sh

# 可选：自定义节点名 / 开启 TCP+TLS 自动回落 / 常用维护
bash yamabiko-node-install.sh --name 香港节点
bash yamabiko-node-install.sh --domain vpn.example.com --name 香港节点
bash yamabiko-node-install.sh --status      # 查状态与跳跃计数
bash yamabiko-node-install.sh --upgrade     # 无损升级二进制（保留密钥与配置）
bash yamabiko-node-install.sh --show-link   # 重新打印 tsubasa:// 分享链接
```

如需手动逐步部署或定制细节，可继续参考下方章节。

---

## 一、准备工作

1. **一台 Linux VPS**
   - 系统：Debian 12/13 或 Ubuntu 22.04/24.04（`amd64` / `arm64` 均可，1 核 1G 内存即可跑满百兆）。
   - 防火墙 / 云厂商安全组放行：
     - **UDP `15000-15999`**（端口跳跃范围，若不用端口跳跃则只需放行 UDP `15300`）
     - **TCP `15300`**（可选，用于 UDP 受阻时的 TLS 回落）
     - **TCP `80`**（仅申请 Let's Encrypt 证书时临时使用）
2. **一个解析到该 VPS 的域名（可选，强烈建议）**
   - 若只需要纯 UDP 模式，无需域名，直接用 IP 即可连接；
   - 若希望在 UDP 被屏蔽的网络下自动回落到 **TCP/TLS**，准备一个域名将 A 记录指向 VPS 公网 IP。

---

## 二、安装 `tsubasa-tun` 服务端（rc.2.1 Streams + 移动端低功耗补丁）

登录 VPS（以 `root` 执行），安装基础工具与 Go（`1.24+`）：

```bash
apt-get update && apt-get install -y git curl nftables iproute2 ca-certificates python3
```

若系统未安装较新版本 Go，快速安装官方 Go（自动识别 `amd64` / `arm64`）：

```bash
ARCH=$(dpkg --print-architecture)
GO_VER="1.24.4"
curl -fL "https://go.dev/dl/go${GO_VER}.linux-${ARCH}.tar.gz" -o /tmp/go.tgz
rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tgz && rm -f /tmp/go.tgz
export PATH=/usr/local/go/bin:$PATH
go version
```

拉取源码、应用 **低功耗空闲静默补丁（Idle Quiesce）** 并编译安装到 `/usr/local/bin/tsubasa-tun`：

```bash
rm -rf /tmp/tsubasa
git clone --depth 1 https://github.com/AFK-in-RL/tsubasa.git /tmp/tsubasa
cd /tmp/tsubasa

# 应用移动端低功耗补丁：无业务流量超过 5s 后暂停服务端周期 FECCFG 与空闲/死路探测，
# 避免每 1-2s 唤醒手机 5G 基带（100% 保持 Wire Protocol v1 互通，恢复流量 1-RTT 即刻唤醒）
python3 - <<'PY'
from pathlib import Path

def patch(rel, replacements):
    p = Path(rel)
    s = p.read_text()
    for old, new in replacements:
        assert old in s, f"missing anchor in {rel}: {old[:60]!r}"
        s = s.replace(old, new, 1)
    p.write_text(s)

# 1. link/link.go: 单路径与多路径（含 EncodeStream）均记录最近一次真实应用数据时间戳
p_link = Path("link/link.go")
s_link = p_link.read_text()
old_ld = "\tif l.ps.multi.Load() {\n\t\tl.ps.lastData.Store(time.Now().UnixNano())\n\t}"
assert s_link.count(old_ld) >= 2, f"expected >=2 lastData blocks, got {s_link.count(old_ld)}"
s_link = s_link.replace(old_ld, "\tl.ps.lastData.Store(time.Now().UnixNano())")
old_rx = "\t\tif perr == nil && l.ps.multi.Load() {"
assert old_rx in s_link, "missing rx lastData anchor"
s_link = s_link.replace(old_rx, "\t\tif perr == nil {", 1)
p_link.write_text(s_link)

# 2. link/paths.go: 新增 SetQuietIdle()，空闲超过阈值后停止服务端主动 PathProbes
patch("link/paths.go", [
    ("\tlastData atomic.Int64 // unix nanoseconds of the last application datagram\n}",
     "\tlastData   atomic.Int64 // unix nanoseconds of the last application datagram\n\tcreatedAt  int64\n\tquietAfter atomic.Int64\n}"),
    ("func (ps *pathSet) init() {\n\tps.send[0].open = true",
     "func (ps *pathSet) init() {\n\tps.send[0].open = true\n\tps.createdAt = time.Now().UnixNano()"),
    ("func (l *Link) Multipath() bool { return l.ps.multi.Load() }",
     "func (l *Link) Multipath() bool { return l.ps.multi.Load() }\n\n"
     "func (l *Link) LastDataTime() time.Time {\n\tif ns := l.ps.lastData.Load(); ns != 0 {\n\t\treturn time.Unix(0, ns)\n\t}\n\treturn time.Time{}\n}\n\n"
     "func (l *Link) SetQuietIdle(after time.Duration) {\n\tif after < 0 { after = 0 }\n\tl.ps.quietAfter.Store(int64(after))\n}"),
    ("\tbusy := now.UnixNano()-ps.lastData.Load() < int64(busyFor)",
     "\tlastData := ps.lastData.Load()\n\tbusy := lastData != 0 && now.UnixNano()-lastData < int64(busyFor)\n"
     "\tif !busy {\n\t\tif qa := ps.quietAfter.Load(); qa > 0 {\n\t\t\tref := lastData\n\t\t\tif ref == 0 { ref = ps.createdAt }\n\t\t\tif now.UnixNano()-ref >= qa { return nil }\n\t\t}\n\t}"),
])

# 3. relay/relay.go: 服务端会话开启 5s 空闲静默（停止空闲 PathProbes 与重复 FECCFG）
patch("relay/relay.go", [
    ("\tpathAckInterval = 250 * time.Millisecond\n)",
     "\tpathAckInterval = 250 * time.Millisecond\n\tserverQuietIdle = 5 * time.Second\n)"),
    ("\tl, err := link.New(sess, cfg.Win, cfg.MaxWire, cfg.Policy)\n\tif err != nil {\n\t\ts.cfg.logf(\"link: %v\", err)\n\t\treturn\n\t}",
     "\tl, err := link.New(sess, cfg.Win, cfg.MaxWire, cfg.Policy)\n\tif err != nil {\n\t\ts.cfg.logf(\"link: %v\", err)\n\t\treturn\n\t}\n\tl.SetQuietIdle(serverQuietIdle)"),
    ("\tannounced := !s.cfg.FEC.HARQ",
     "\tannounced := !s.cfg.FEC.HARQ\n\thasSentAdapt := false\n\tlastSentR := -1\n\tlastSentDataNS := int64(0)"),
    ("\t\t\t_, _ = s.writeTo(ss, ss.link.EncodeFecCfg(r, int(loss*1e6)), peer)",
     "\t\t\tlastData := ss.link.LastDataTime()\n\t\t\tidle := lastData.IsZero() || time.Since(lastData) >= serverQuietIdle\n"
     "\t\t\tvar lastDataNS int64\n\t\t\tif !lastData.IsZero() { lastDataNS = lastData.UnixNano() }\n"
     "\t\t\tif hasSentAdapt && idle && r == lastSentR && lastDataNS == lastSentDataNS { continue }\n"
     "\t\t\thasSentAdapt, lastSentR, lastSentDataNS = true, r, lastDataNS\n"
     "\t\t\t_, _ = s.writeTo(ss, ss.link.EncodeFecCfg(r, int(loss*1e6)), peer)"),
])
print("Idle-quiesce patch applied cleanly.")
PY

CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X github.com/AFK-in-RL/tsubasa/version.Version=1.2.0-idle-quiesce" \
  -o /usr/local/bin/tsubasa-tun ./cmd/tsubasa-tun
chmod 755 /usr/local/bin/tsubasa-tun
rm -rf /tmp/tsubasa

/usr/local/bin/tsubasa-tun -version
```

> **开发 / 本地交叉编译提示**：若你持有 Yamabiko 仓库源码，其内置的 `third_party/tsubasa` 已集成 `v1.0.0-rc.2.1`（`-streams` BBR + Tail-FEC + SplitMix64 FEC + Linux `recvmmsg`/`sendmmsg`）与低功耗空闲静默补丁（以及 `-tcp-masquerade` / `-obfs-prefix quic|dtls` 增强，版本号 `1.2.0-yamabiko`），也可在本地直接执行：
> ```bash
> cd third_party/tsubasa
> GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o tsubasa-tun ./cmd/tsubasa-tun
> ```
> 再将产物上传至 VPS 的 `/usr/local/bin/tsubasa-tun` 即可。
>
> **兼容性说明**：服务端完全保持 Wire Protocol v1，新旧客户端无缝互通；新版客户端（Yamabiko v2.2+）会自动通过握手能力位（`CapStream`）协商启用 **BBR + Tail-FEC 流加速**，旧版客户端则透明回退到经典 FEC 分组模式，同时所有版本均享受待机 **0 控制包唤醒** 省电优化。

---

## 三、优化 VPS 内核网络参数（转发 + BBR + UDP 缓冲）

```bash
cat <<'EOF' > /etc/sysctl.d/99-tsubasa.conf
net.ipv4.ip_forward = 1
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
EOF
sysctl --system
```

---

## 四、（可选）申请真实 TLS 证书（用于 TCP 回落）

> 若暂时不需要 TCP/TLS 回落、只用 UDP，可跳过本节，直接看第五节的「模式 A」。

确保 `<YOUR_DOMAIN>` 的 DNS A 记录已指向 VPS 公网 IP 且 TCP 80 端口未被占用：

```bash
apt-get install -y certbot
certbot certonly --standalone -d <YOUR_DOMAIN> \
  --non-interactive --agree-tos --register-unsafely-without-email
```

签发成功后证书位于：
- 证书链：`/etc/letsencrypt/live/<YOUR_DOMAIN>/fullchain.pem`
- 私钥：`/etc/letsencrypt/live/<YOUR_DOMAIN>/privkey.pem`

> 若机上已有 Caddy / Nginx / Certbot 签好的有效证书，直接复用其证书与私钥路径即可。

---

## 五、配置并启动 `tsubasa-tun` 系统服务

### 5.1 生成强连接密钥

```bash
PSK=$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 32)
echo "你的连接密钥（请妥善保存）: ${PSK}"
```

### 5.2 写入服务端配置（二选一）

- **模式 A：纯 UDP 模式（无需域名，最快上手）**

```bash
mkdir -p /etc/tsubasa
cat <<EOF > /etc/tsubasa/tun.env
TSUBASA_PASSWORD=${PSK}
TSUBASA_FLAGS=-mode server -listen :15300 -tun-addr 10.9.0.1/24 -gateway -multi -streams -fec -obfs -obfs-prefix none
EOF
chmod 600 /etc/tsubasa/tun.env
```

- **模式 B：UDP + TCP/TLS 双栈回落模式（推荐，需已完成第四节证书申请）**

将 `<YOUR_DOMAIN>` 替换为你的真实域名：

```bash
DOMAIN="<YOUR_DOMAIN>"
mkdir -p /etc/tsubasa
cat <<EOF > /etc/tsubasa/tun.env
TSUBASA_PASSWORD=${PSK}
TSUBASA_FLAGS=-mode server -listen :15300 -tcp-listen :15300 -tcp-cert /etc/letsencrypt/live/${DOMAIN}/fullchain.pem -tcp-key /etc/letsencrypt/live/${DOMAIN}/privkey.pem -tun-addr 10.9.0.1/24 -gateway -multi -streams -fec -obfs -obfs-prefix none
EOF
chmod 600 /etc/tsubasa/tun.env
```

> **核心参数解释**：
> - `-tun-addr 10.9.0.1/24`：服务端隧道网关地址（客户端自动在 `10.9.0.0/24` 内分配地址）。
> - `-gateway`：自动开启 NAT 出口转发，服务停止时自动清理防火墙表。
> - `-multi`：支持多台客户端同时在线。
> - `-streams`：开启 BBR + Tail-FEC 可靠流加速（强烈推荐，大幅提升高丢包/高延迟链路下 TCP 下载与流媒体速度；对旧客户端 100% 向下兼容）。
> - `-fec`：开启前向纠错 + HARQ 重传补包（保护 UDP/DNS 等数据报流量）。
> - `-obfs`：开启外层密钥流混淆（服务端无感知解码客户端发送的 `quic` / `dtls` / `tls` / `none` 任意伪装前缀）。

### 5.3 创建 systemd 服务

```bash
cat <<'EOF' > /etc/systemd/system/tsubasa-tun.service
[Unit]
Description=Tsubasa TUN VPN Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/tsubasa/tun.env
ExecStart=/bin/sh -c 'exec /usr/local/bin/tsubasa-tun $TSUBASA_FLAGS'
Restart=on-failure
RestartSec=5s
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now tsubasa-tun.service
```

---

## 六、（推荐）配置持久化 UDP 端口跳跃

端口跳跃可将客户端发往 UDP `15000-15999` 任意端口的流量透明重定向到 `:15300`，大幅减轻运营商对单一高流量 UDP 端口的限速。

> 先确认 VPS 上没有其他代理服务（如 Hysteria2）正在占用 `15000-15999`；如有冲突，可将下方端口段改成空闲区间（例如 `25000-25999`），并在 Yamabiko 客户端同步填写该区间。

```bash
WAN_IF=$(ip route show default | awk '{print $5; exit}')
echo "检测到公网网卡: ${WAN_IF}"

cat <<EOF > /etc/tsubasa/porthop.nft
table ip tsubasa_hop {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "${WAN_IF}" udp dport 15000-15999 counter redirect to :15300
    }
}
EOF

cat <<'EOF' > /etc/systemd/system/tsubasa-porthop.service
[Unit]
Description=Tsubasa UDP Port Hopping (15000-15999 -> 15300)
After=network-online.target tsubasa-tun.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'nft delete table ip tsubasa_hop 2>/dev/null || true; nft -f /etc/tsubasa/porthop.nft'
ExecStop=/bin/sh -c 'nft delete table ip tsubasa_hop 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now tsubasa-porthop.service
```

---

## 七、服务端验收检查

```bash
# 1. 确认已运行最新版本（应输出 1.2.0-idle-quiesce 或 1.2.0-yamabiko）
/usr/local/bin/tsubasa-tun -version

# 2. 查看服务运行状态与日志
systemctl is-active tsubasa-tun tsubasa-porthop
journalctl -u tsubasa-tun -n 20 --no-pager

# 3. 确认虚拟网卡与 NAT/端口跳跃规则已生效
ip addr show dev tsub0
nft list table ip tsubasa_gw
nft list table ip tsubasa_hop
```

若 `tsubasa-tun` 与 `tsubasa-porthop` 均为 `active` 且 `tsub0` 显示 `10.9.0.1/24`，服务端即部署完成！

---

## 八、生成分享链接并导入 Yamabiko 全平台客户端

### 方式 1：一键生成 `tsubasa://` 链接导入（iOS / macOS / Android / Windows 通用）

按以下格式拼出你的专属分享链接：

- **纯 UDP（未配 TLS 域名）**：
  ```text
  tsubasa://<你的连接密钥>@<VPS公网IP>:15300?obfs=quic&hop=15000-15999#我的节点
  ```
- **UDP + TCP/TLS 回落（已配 TLS 域名）**：
  ```text
  tsubasa://<你的连接密钥>@<VPS公网IP>:15300?obfs=quic&hop=15000-15999&sni=<YOUR_DOMAIN>#我的节点
  ```
- **若未配置第六节的端口跳跃**，将 `hop=15000-15999` 改为 `hop=off` 即可。

导入步骤：
1. 打开 **Yamabiko**（iOS / macOS / Android / Windows）→ 切换到 **「节点」**；
2. 在 **「链接导入」** 框内粘贴上面的 `tsubasa://` 链接，点击 **「导入节点」**；
3. 切回 **「运行」** 页，点击 **「连接」**（移动端首次使用允许系统添加 VPN 配置即可）。

### 方式 2：手动填写

在 Yamabiko **「节点 → 手动添加节点」** 中依次填写：
- **节点名称**：自定义（如 `日本节点`）
- **服务器地址**：`<VPS公网IP>:15300`
- **连接密钥**：第五节生成的 32 位密钥
- 如需调整伪装协议、端口跳跃范围或填写 TCP 回落 SNI 域名，展开下方 **「高级网络选项」** 填写即可（内网地址留空自动分配）。

---

## 九、进阶与常见问题排查

1. **客户端连不上 / 一直连接中？**
   - 检查云厂商控制台「安全组 / 防火墙」是否已放行 **UDP `15000-15999`**（以及 **TCP `15300`**）；
   - 在 VPS 上执行 `journalctl -u tsubasa-tun -f` 观察是否收到握手包；如果完全无日志，说明端口被防火墙拦截或端口跳跃网卡 `<WAN_IF>` 填错；
   - 如果报认证失败，检查客户端与 `/etc/tsubasa/tun.env` 中的 `TSUBASA_PASSWORD` 是否完全一致。
2. **老节点如何无损升级到 v1.2（Streams BBR + 低功耗空闲静默版）？**
   - 重新执行本文 **第二节** 编译新二进制覆盖 `/usr/local/bin/tsubasa-tun`（建议先 `cp -a /usr/local/bin/tsubasa-tun /usr/local/bin/tsubasa-tun.bak` 备份）；
   - 在 `/etc/tsubasa/tun.env` 的 `TSUBASA_FLAGS` 中追加 `-streams`（证书与端口跳跃规则无需改动），然后执行：
     ```bash
     systemctl restart tsubasa-tun.service
     /usr/local/bin/tsubasa-tun -version
     systemctl is-active tsubasa-tun tsubasa-porthop
     ```
   - 重启后客户端会在 1–2 秒内自动无感重连并自动切换至 **`UDP+BBR`** 流加速模式。
3. **证书自动续签后如何生效？**
   - Certbot 续签证书后，可添加续签钩子自动重启生效：
     ```bash
     mkdir -p /etc/letsencrypt/renewal-hooks/deploy
     cat <<'EOF' > /etc/letsencrypt/renewal-hooks/deploy/reload-tsubasa.sh
     #!/bin/sh
     systemctl restart tsubasa-tun.service
     EOF
     chmod +x /etc/letsencrypt/renewal-hooks/deploy/reload-tsubasa.sh
     ```
4. **多人共用一台 VPS 时如何隔离权限？**
   - 默认单密钥模式下，所有客户端共享同一 `TSUBASA_PASSWORD`，由客户端自动分配不同内网 IP；
   - 如需给不同朋友分配**独立密钥**并支持随时吊销单个用户，可使用 `-peers /etc/tsubasa/peers.toml`（为每个用户配置独立 `password` 与固定 `ips`，并在对方客户端的「高级网络选项 → 自定义内网地址」填入对应 IP 即可）。
5. **如何确认自己用的是 BBR 流加速、经典 UDP 还是回落到了 TCP/TLS？**
   - 连接成功后在 Yamabiko 首页 **「传输通道 / 传输模式」** 卡片查看：
     - 显示 **`UDP+BBR`**：已与服务端协商成功启用 **BBR + Tail-FEC 可靠流加速**（TCP 走端到端 BBR 流，UDP 走多路径 FEC）；
     - 显示 **`UDP`**：已连接经典多路径 FEC 隧道（服务端未开启 `-streams` 时自动兼容回退）；
     - 显示 **`TCP/TLS`**：当前网络封锁 UDP，已自动回落至 TLS 隧道保持不断网。
