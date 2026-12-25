# Yamabiko / Tsubasa 自建节点部署指南

> [English Version (docs/server-setup.md)](server-setup.md)
>
> **适用对象**：使用 **Yamabiko `v3.2.0+`**（或 `v3.1.0+`，iOS / macOS / Android / Windows 独立非官方多平台原生客户端），希望在自有 Linux VPS 上部署 **`tsubasa` `v310.34`（`310.34-yamabiko` / Wire Protocol v2）** 服务端节点的用户 —— 支持后量子 `CapPQ`（ML-KEM-768）、Chrome 158 `-look quic`/`-look tls` 免证书拟态与可选三栈 Fake-TCP。
>
> **上游致谢与非商业许可声明**：服务端核心源自 [AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa)，采用 **PolyForm Noncommercial License 1.0.0**（源码可用，**非** OSI 开源许可，禁止未经上游授权的任何商业用途）。本仓库为非官方客户端与配套部署脚本，与 `AFK-in-RL` 无隶属或背书关系。部署脚本会将上游许可与声明安装至 `/usr/local/share/doc/tsubasa/{LICENSE,NOTICE}`。

---

## 协议版本与破坏性变更提醒（Wire Protocol v2）

> [!IMPORTANT]
> **Yamabiko `v3.1.0+` 所有客户端均强制要求 Wire Protocol v2（`min=2, max=2`），不再兼容旧版 Wire Protocol v1（`v1.0.0-rc.*` / `1.2.x` / `30x`）服务端。**
>
> - **全新部署**：直接运行一键脚本即可安装 `310.34-yamabiko`（Wire Protocol v2）。
> - **从 Wire v1 旧节点升级**：脚本内置了跨代升级安全拦截，直接执行 `--upgrade` 会中止以防误断旧版客户端。请确认客户端已同步升级至 **Yamabiko `v3.1.0+`** 后，显式附加 `--allow-protocol-upgrade`：
>   ```bash
>   sudo bash yamabiko-node-install.sh --upgrade --allow-protocol-upgrade
>   ```
> - **从同代 Wire v2（如 `310.29-yamabiko`）升级到 `310.34-yamabiko`**：直接执行 `sudo bash yamabiko-node-install.sh --upgrade` 即可平滑无损升级。

### 当前服务端（`310.34-yamabiko` / Wire v2）核心特性
- **原生 Wire Protocol v2 协议核**：基于上游 `AFK-in-RL/tsubasa v310.34`（后量子 **`CapPQ` / FIPS 203 ML-KEM-768** 混合密钥交换、随路 TLV 控制面 `SayAddrs`/`SayInPlaceOf`、每路径统一 BBR / Careful Resume、`-streams` 端到端流 BBR + Stripe-FEC、暂停流防饿死、`-conn-window` 窗口限幅、`-control` 本地控制面、Linux `recvmmsg`/`sendmmsg` 与 UDP GSO 批量收发）。
- **免证书 Chrome 158 浏览器拟态（`--look quic --look-site www.cloudflare.com:443`）**：`v3.2.0+` 推荐模式，UDP 模拟 Chrome 158 QUIC v1 Initial（`X25519MLKEM768`/ECH），TCP 回落模拟裸 TCP Chrome TLS 1.3，**服务端无需域名与本地 TLS 证书**，非认证探测流量自动转发至 `--look-site`。
- **传统 UDP + TCP/TLS 双栈 + 有界 HTTP 伪装（`--look none` 默认模式）**：同时监听 UDP 与 TCP/TLS，附带 QUIC/DTLS 混淆前缀与受并发限流/超时保护的 HTTP/1.1 反向代理伪装（`-tcp-masquerade`，默认 `https://news.ycombinator.com/`）。
- **可选三栈 Fake-TCP 共存（`--faketcp-port` / `-faketcp-listen`）**：通过 `RunTripleTunServer` 在同一张 `tsub0` 虚拟网卡上同时提供 UDP + TCP/TLS + Fake-TCP 服务；配合 `--look quic` 时自动开启 `synGate`（SYN-ISN 令牌）、Chrome TLS 分段拟态与 gVisor `sitestack` 主动探测转接。
- **持久化双栈 UDP 端口跳跃**：默认通过 `nftables` 表 `inet tsubasa_hop` 将 `UDP 15000-15999` 重定向至主监听端口 `:15300`（旧内核自动回退至 `ip`/`ip6` 表）。
- **本地 Unix Socket 控制面**：默认开启 `-control unix:/run/tsubasa/control.sock`，可通过 `--status` 或 `curl --unix-socket` 实时查看 `/v1/users` 与 `/v1/flows` 统计。
- **低内存 VPS 自适应保护**：内存 `<= 600 MiB` 时自动启用 `-conn-window 16M`、`GOMEMLIMIT=140MiB`、`GOGC=50` 以及受限 `128 MiB` LZ4 `zram`（物理上限 `96 MiB`）+ 低优先级 `1 GiB` `/swapfile`。

---

## 一、准备工作

1. **一台 Linux VPS**
   - 推荐系统：Debian 12/13、Ubuntu 22.04/24.04、Rocky / AlmaLinux 9（`amd64` 或 `arm64`，需支持 `systemd` 与 `/dev/net/tun`）。
   - 硬件配置：1 核 512 MiB–1 GiB 内存即可运行（脚本已针对低内存机做编译与运行期防 OOM 优化）。
   - 云厂商安全组 / 外部防火墙需放行：
     - **UDP `15000-15999`**（端口跳跃区间；若传 `--no-hop`，则只需放行主 UDP 端口 `15300`）
     - **TCP `15300`**（TCP/TLS 自动回落端口，默认与主 UDP 端口相同）
     - **TCP `15301`**（可选 —— 仅在使用 `--faketcp-port 15301` 或自定义端口段（最多 64 个端口，且不与 `--port`/`--tcp-port` 重叠）开启 Fake-TCP 时需要）
     - **TCP `80`**（仅在使用 `--domain` 通过 Certbot 首次申请 Let's Encrypt 证书时临时需要）
2. **选择伪装 / 证书模式**
   - **免证书 Chrome 158 浏览器拟态（`--look quic --look-site www.cloudflare.com:443`，`v3.2.0+` 推荐）**：**无需域名、无需本地 TLS 证书**（跳过自签/Certbot 证书生成，且不启用 `-obfs`/`-tcp-cert`/`-tcp-key`/`-tcp-masquerade`）。UDP 模拟 Chrome 158 QUIC v1 Initial（`X25519MLKEM768`/ECH），`-tcp-listen` 模拟裸 TCP Chrome TLS 1.3，非认证主动探测转发至 `--look-site`。分享链接自动输出 `look=quic&sni=<伪装域名>&hop=<hop>`。（需搭配 Yamabiko `v3.2.0+` 客户端。）
   - **传统自有域名 CA 证书模式（`--domain <YOUR_DOMAIN>` 或 `--cert`/`--key`）**：使用真实受信任 CA 证书（Let's Encrypt 或自有证书）配合 `-obfs -obfs-prefix quic` 与 `-tcp-masquerade`，分享链接自动携带 `obfs=quic&hop=<hop>&sni=<YOUR_DOMAIN>`，客户端强制校验外层 TLS 证书链与主机名；且服务端 `ServerTLSConfigFiles` 会按证书文件 mtime 自动热重载续签后的证书。
   - **默认自签证书模式（零参数）**：自动生成自签 ECDSA P-256 证书（`/etc/tsubasa/tls/server.{crt,key}`）开启 UDP + TCP/TLS 双栈回落。生成的 `tsubasa://` 链接 `sni` 为空，客户端回落到 TCP/TLS 时会跳过外层 CA 校验（内层仍由 X25519 + ML-KEM-768 + PSK 强认证，但外层无法防范主动 TLS 中间人）。

---

## 二、一键脚本部署（推荐）

在 VPS 上直接下载本仓库的 [scripts/install-node.sh](../scripts/install-node.sh)（或使用 GitHub Release 附件中的 `yamabiko-node-install.sh`），以 `root` 权限执行：

```bash
# 直接从 main 分支下载安装脚本
curl -fsSL https://raw.githubusercontent.com/brian952700/yamabiko-slugger/main/scripts/install-node.sh -o yamabiko-node-install.sh

# 1. 推荐（v3.2.0+）：免证书 Chrome 158 QUIC/TLS 1.3 拟态 + ML-KEM-768 后量子握手
sudo bash yamabiko-node-install.sh \
  --look quic \
  --look-site www.cloudflare.com:443 \
  --name 东京节点

# 2. 三栈同服（UDP + Chrome TLS + Fake-TCP 共享同一 TUN）：附加 --faketcp-port（单端口或 <=64 端口段）
sudo bash yamabiko-node-install.sh \
  --look quic \
  --look-site www.cloudflare.com:443 \
  --faketcp-port 15301 \
  --name 东京三栈节点

# 3. 传统自有域名 CA 证书模式：使用 Let's Encrypt 证书开启严格 SNI 校验 + 有界 HTTP 伪装
sudo bash yamabiko-node-install.sh --domain vpn.example.com --name 香港节点

# 4. 默认零参数一键安装（UDP + 自签 TCP/TLS 双栈 + HTTP 伪装 + 15000-15999 端口跳跃 + 本地控制面）
sudo bash yamabiko-node-install.sh

# 5. 复用已有证书与自定义端口 / 跳跃段 / 伪装目标 / 可选 Fake-TCP
sudo bash yamabiko-node-install.sh \
  --cert /path/to/fullchain.pem \
  --key /path/to/privkey.pem \
  --port 25300 \
  --hop 25000-25999 \
  --faketcp-port 25301 \
  --masquerade https://example.org/ \
  --name 日本节点

# 6. 关闭端口跳跃（仅使用单一 UDP/TCP 端口）
sudo bash yamabiko-node-install.sh --no-hop --port 15300
```

> **`--look`、`--look-site` 与 `--faketcp-port` 参数说明**：
> - `--look <none|quic>`（默认 `none`）：启用 `quic` 后以 Chrome 158 QUIC/TLS 1.3 拟态替代 `-obfs`/`-obfs-prefix`/`-tcp-cert`/`-tcp-key`/`-tcp-masquerade`，免本地 TLS 证书。
> - `--look-site <host:port>`（启用 `--look quic` 时默认 `www.cloudflare.com:443`）：严格执行 `域名:端口` 白名单校验（拒绝纯 IPv4 字面量与特殊字符），其中域名部分会自动写入分享链接的 `sni=` 字段。
> - `--faketcp-port <端口|起始-结束>`：支持单端口（如 `15301`）或最多 **64 个端口**的连续范围（如 `15400-15463`），必须与 `--port` 及 `--tcp-port` 不重叠；脚本会自动在 UFW/firewalld/iptables 中放行对应 TCP 端口、持久化 `YAMABIKO_FAKETCP_PORT`，并在主分享链接附带 `&faketcp=` 同时额外输出一条 Fake-TCP 专用直连链接。已部署的 Wire v2 节点也可通过 `sudo bash yamabiko-node-install.sh --upgrade --faketcp-port 15301` 无损追加开启。
> - 对 `-look quic` 节点执行 `--upgrade` 时，脚本会自动保护 `-look` 配置，不会误注入 `-tcp-cert` 或改写 `-obfs-prefix`。

> **安全说明**：
> - 脚本对所有 CLI 参数执行严格正则校验（拒绝空白、换行、shell 元字符与 `..` 路径穿越），固定上游 `v310.34` commit SHA，校验官方 Go 压缩包 SHA-256（`GOTOOLCHAIN=local`），并在写入私钥与 `/etc/tsubasa/tun.env` 前通过 `umask 077` 与 `0700` 目录权限避免密钥创建竞态。
> - 如需指定自定义密钥，建议通过环境变量或重装沿用自动生成的 32 位随机密钥，避免在共享主机命令行历史或进程列表中暴露明文 `--psk`。
> - 若本机已启用 **UFW**，脚本会自动放行 UDP/TCP 入站端口并添加 `ufw route allow in on tsub0 out on <WAN_IF>` 转发规则（解决 UFW 默认 `DROP` 转发策略导致客户端连上却无法上网的问题）。

### 常用运维命令

```bash
sudo bash yamabiko-node-install.sh --status      # 查看版本、服务状态、控制面 /v1/users & /v1/flows、端口跳跃计数与日志
sudo bash yamabiko-node-install.sh --show-link   # 重新打印 tsubasa:// 分享链接
sudo bash yamabiko-node-install.sh --upgrade     # 同代 Wire v2 无损升级二进制（保留密钥与配置）
sudo bash yamabiko-node-install.sh --upgrade --allow-protocol-upgrade  # 从 Wire v1 跨代升级至 Wire v2
sudo bash yamabiko-node-install.sh --uninstall   # 完整卸载服务、nft/UFW 规则、配置文件与脚本创建的 zram/swap
```

---

## 三、手动编译 / 交叉编译（高级用户）

本仓库 `third_party/tsubasa/` 已内置基于上游 `AFK-in-RL/tsubasa v310.34` 的完整服务端源码与 Yamabiko 兼容层（版本号 `310.34-yamabiko`，需要 **Go `1.27.3+`**，脚本默认安装 `go1.27.5`）。

> 请**不要**再对上游源码套用旧版 `rc.2.1` 手动 Python 补丁；请直接使用 `scripts/install-node.sh` 或直接编译本仓库的 `third_party/tsubasa/`。

### 3.1 从本仓库本地交叉编译并交由脚本安装

```bash
git clone https://github.com/brian952700/yamabiko-slugger.git
cd yamabiko-slugger/third_party/tsubasa

# 确认 Go >= 1.27.3
go version

# 编译 Linux amd64（ARM64 请改为 GOARCH=arm64）
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local \
  go build -trimpath -ldflags "-s -w" -o tsubasa-tun ./cmd/tsubasa-tun
```

将产物 `tsubasa-tun` 上传到 VPS 后，可通过 `--binary` 跳过 VPS 上的 Go 编译，自动完成内核调优、证书、systemd、防火墙与端口跳跃配置：

```bash
sudo bash yamabiko-node-install.sh --binary ./tsubasa-tun --domain vpn.example.com --name 自建节点
```

### 3.2 纯手动配置参考（仅在不使用一键脚本时）

1. **安装二进制与许可文件**：
   - 将 `tsubasa-tun` 安装至 `/usr/local/bin/tsubasa-tun`（`0755`）。
   - 将 `third_party/tsubasa/LICENSE` 与 `third_party/tsubasa/NOTICE` 复制至 `/usr/local/share/doc/tsubasa/`。
2. **内核网络参数**（`/etc/sysctl.d/99-tsubasa.conf`）：
   ```ini
   net.ipv4.ip_forward = 1
   net.core.default_qdisc = fq
   net.ipv4.tcp_congestion_control = bbr
   net.core.rmem_max = 67108864
   net.core.wmem_max = 67108864
   net.core.rmem_default = 1048576
   net.core.wmem_default = 1048576
   net.core.netdev_max_backlog = 16384
   ```
3. **安全创建密钥与配置**（`0700` 目录 + `0600` 文件）：
   ```bash
   install -d -m 0700 /etc/tsubasa /etc/tsubasa/tls
   umask 077
   PSK="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 32)"
   cat > /etc/tsubasa/tun.env <<EOF
   TSUBASA_PASSWORD=${PSK}
   GOMEMLIMIT=768MiB
   GOGC=100
   EOF
   chmod 0600 /etc/tsubasa/tun.env
   ```
4. **核心启动参数示例**：
   - **免证书 Chrome 158 拟态 + 三栈 Fake-TCP**：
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
   - **传统 Let's Encrypt 证书 + `-obfs` + 有界 HTTP 伪装**：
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
   - `-faketcp-listen`（可选，单端口或最多 64 端口范围，不可与 `-tcp-listen` 重叠）会通过 `RunTripleTunServer` 在单一 `tsub0` 上同时提供 UDP + TCP/TLS + Fake-TCP 服务（若未指定 `-tcp-listen` 则运行 `RunDualUDPFakeTCPServer`）。
   - `-gateway` 会自动按子网创建名为 `tsubasa_gw_<subnet>` 的 `nftables` 出口 NAT 表（例如 `10.9.0.1/24` 对应 `ip tsubasa_gw_10_9_0_0_24`），服务退出时自动清理。
   - 若系统启用了 UFW 且默认转发策略为 `DROP`，需同时放行：`ufw route allow in on tsub0 out on <WAN_IF>`。
5. **持久化双栈 UDP 端口跳跃**（`/etc/tsubasa/porthop.nft`）：
   ```nft
   table inet tsubasa_hop {
       chain prerouting {
           type nat hook prerouting priority dstnat; policy accept;
           iifname "<WAN_IF>" udp dport 15000-15999 counter redirect to :15300
       }
   }
   ```

---

## 四、部署验收与控制面监控

```bash
# 1. 验证服务端版本（应输出 310.34-yamabiko 且标注 wire protocol 2）
/usr/local/bin/tsubasa-tun -version

# 2. 查看服务运行状态与完整诊断信息（含 -look / Fake-TCP 状态、在线用户与活跃连接流）
sudo bash yamabiko-node-install.sh --status

# 3. 核对虚拟网卡、端口监听、出口 NAT 表与端口跳跃表
ip addr show dev tsub0
ss -ulnp | grep tsubasa-tun
ss -tlnp | grep tsubasa-tun
nft list table ip tsubasa_gw_10_9_0_0_24
nft list table inet tsubasa_hop

# 4. 直接查询本地 Unix Socket 控制面 API
curl --unix-socket /run/tsubasa/control.sock http://localhost/v1/users
curl --unix-socket /run/tsubasa/control.sock http://localhost/v1/flows

# 5. 确认上游许可与声明文件已就位
ls -l /usr/local/share/doc/tsubasa/
```

---

## 五、`tsubasa://` 分享链接与参数说明

Yamabiko 全平台客户端（iOS / macOS / Android / Windows）均支持导入与导出 `tsubasa://` 链接（含上游 `-link` 参数）：

```text
# 1. 推荐（v3.2.0+）：Chrome 158 QUIC/TLS 1.3 免证书拟态
tsubasa://<PSK>@<VPS_IP>:15300?look=quic&sni=www.cloudflare.com&hop=15000-15999#节点名称

# 2. 三栈同服主链接（Chrome 158 拟态 + 附带桌面端 Fake-TCP 端口提示）
tsubasa://<PSK>@<VPS_IP>:15300?look=quic&sni=www.cloudflare.com&hop=15000-15999&faketcp=15301#节点名称

# 3. Fake-TCP 专用直连链接（macOS Root TUN 守护进程 / Windows 管理员服务 + 自备 WinDivert）
tsubasa://<PSK>@<VPS_IP>:15301?transport=faketcp&look=quic&sni=www.cloudflare.com#节点名称-FakeTCP

# 4. 传统 CA 证书模式（已配置 --domain / 有效 CA 证书，开启严格 SNI 校验）
tsubasa://<PSK>@<VPS_IP>:15300?obfs=quic&hop=15000-15999&sni=<YOUR_DOMAIN>#节点名称

# 5. 默认自签证书模式（sni 留空，支持 UDP + 免 CA 校验 TCP/TLS 回落）
tsubasa://<PSK>@<VPS_IP>:15300?obfs=quic&hop=15000-15999#节点名称

# 6. 关闭端口跳跃
tsubasa://<PSK>@<VPS_IP>:15300?obfs=quic&hop=off&sni=<YOUR_DOMAIN>#节点名称
```

### 参数对照表（如实区分导出与导入范围）

| 部分 / 参数 | 说明 | 分享链接导出 | 导入解析支持 |
|---|---|---|---|
| `<PSK>` (`user`) | 连接密钥（经 Argon2id 派生为 32 字节 PSK） | 是 | 是 |
| `<HOST>:<PORT>` | 服务器公网 IP/域名与主监听端口（IPv6 用 `[addr]:port`） | 是 | 是 |
| `look` | Chrome 158 浏览器拟态模式：`quic` 或 `tls`（替代 `obfs`，必须同时提供伪装域名 `sni=`） | 是（启用拟态时） | 是 |
| `obfs` | 传统外层混淆前缀：`quic` / `dtls` / `tls` / `none`（默认 `quic`；启用 `look=` 时忽略） | 是（非拟态且启用时） | 是 |
| `hop` | UDP 端口跳跃区间（如 `15000-15999`），传 `off` 或 `none` 关闭 | 是（非空时） | 是 |
| `sni`（Apple/Android 导入亦兼容 `look_name`） | 启用 `look=` 时为对应服务端 `--look-site` 的伪装域名；传统模式下为外层 TLS SNI 主机名，非空时强制校验 CA 证书链与主机名（不会被 `insecure` 覆盖） | 是（非空时） | 是 |
| `transport` | 传输策略：`auto`（默认，UDP 优先 + 自动回落 TCP/TLS）、`udp`、`tcp`、`faketcp`、`faketcp-auto` | 仅在非 `auto` 时 | 是 |
| `faketcp` | 三栈服务端的 Fake-TCP 端口（如 `15301`，或 `--faketcp-port` 范围的首端口） | 是（非空时） | 是 |
| `pq` | 后量子 ML-KEM-768（`CapPQ`）：默认开启（`1`），非拟态链路可传 `pq=0` 关闭 | 仅在为 `0` 时 | 是 |
| `tun` / `ip` | 自定义客户端 TUN 内网地址（如 `10.9.0.42/24`；`ip=` 兼容上游 `-link` 格式；留空由客户端自动分配） | 否（本地配置；Android 非空时导出） | 是 |
| `paths` | 客户端多路径并发 UDP 数量（`1`–`8`，默认 `4`） | 否（本地配置；Android 非 4 时导出） | 是 |
| `#<NAME>` (`fragment`) | 节点备注名（支持中文；Android 深度链接导入会先弹出确认框展示主机、端口与 SNI 状态） | 是 | 是 |

> **Fake-TCP 客户端支持说明**：Fake-TCP 仅支持 **macOS Root TUN 守护进程**（`SOCK_RAW` + `/dev/bpf*` + 引用计数 `pf` 锚点）与 **Windows 管理员服务**（需用户自行从上游获取官方 WHQL 签名 **WinDivert 2.2+** 的 `WinDivert.dll` + `WinDivert64.sys`，并在安装 `YamabikoService` 前放入 `yamabiko-daemon.exe` 同目录 —— 因 LGPLv3/GPLv2 许可限制绝不内置）。受沙盒限制的 **iOS**（`NEPacketTunnelProvider`）与非 Root **Android**（`VpnService`）无法打开原始套接字，会自动回落至 UDP / TCP-TLS（完整保留 Chrome 158 `-look quic`/`-look tls` + `CapPQ`）。
>
> **说明**：`tsubasa://` 分享链接是有意保持精简的跨端交换格式，**不包含** `tunMTU`、`portHopInterval`、`fec*`、`reorder`、`keepalive`、`dns` 等高级本地调优项（导入后沿用客户端默认值，可在各端「高级网络选项」中单独调整）。

---

## 六、常见问题排查

1. **客户端提示协议版本不匹配或握手失败？**
   - 检查 `/usr/local/bin/tsubasa-tun -version` 是否包含 `wire protocol 2`（`310.34-yamabiko`）。若服务端仍是 Wire v1，请升级服务端并确保客户端为 `v3.1.0+`。
   - 核对客户端连接密钥与 `/etc/tsubasa/tun.env` 中的 `TSUBASA_PASSWORD` 是否完全一致。
2. **能连上节点，但网页打不开 / 无法访问外网？**
   - 检查 `sysctl net.ipv4.ip_forward` 是否为 `1`。
   - 若启用了 UFW，执行 `ufw status verbose` 确认存在 `Anywhere on <WAN_IF> ALLOW FWD Anywhere on tsub0` 规则（如缺失，手动执行 `ufw route allow in on tsub0 out on <WAN_IF>`）。
   - 执行 `nft list tables` 确认存在对应子网的 `tsubasa_gw_*` NAT 表。
3. **完全无握手日志（客户端一直「连接中」）？**
   - 检查云厂商控制台安全组是否放行 **UDP `15000-15999`**（或自定义端口段）与 **TCP `15300`**。
   - 检查 `nft list table inet tsubasa_hop` 中的 `iifname` 是否与实际公网出口网卡（`ip -4 route show default`）一致；如不一致，使用 `--wan-if <网卡名>` 重新运行脚本。
   - 实时观察日志：`journalctl -u tsubasa-tun -f`。
4. **多人共享一台 VPS 时如何隔离用户与按人吊销？**
   - 默认单密钥模式下，多个客户端共享 `TSUBASA_PASSWORD` 并各自自动分配不同内网 IP。
   - 如需每人独立密钥并支持单独吊销或统计流量，可在上游 `tsubasa-tun` 配置 `-peers /etc/tsubasa/peers.toml`，为每位用户配置独立 `password` 与 `ips`，并在对方客户端的 `tun` 参数填入对应地址，随后通过 `--status`（`/v1/users`）即可查看分用户流量。
5. **如何确认当前传输通道与后量子安全状态？**
   - 连接成功后在 Yamabiko 客户端主界面查看传输通道与徽章状态：
     - **`UDP+BBR`**：已通过 Wire v2 握手协商启用 `-streams`（TCP 走端到端 BBR + Stripe-FEC 可靠流，UDP 走多路径 FEC，可配合 Chrome 158 `-look quic` 或传统 `-obfs`）。
     - **`UDP`**：经典多路径 FEC 隧道（服务端未开启 `-streams` 时回退）。
     - **`TCP/TLS`**：当前网络封锁或严重劣化 UDP，已自动回落至 TCP/TLS（启用 `-look quic`/`-look tls` 时走裸 TCP Chrome TLS 1.3 拟态）。
     - **`Fake-TCP`**：仅在 macOS Root TUN 守护进程或 Windows 管理员服务（已放置用户自备 WinDivert 2.2+）上启用；非特权桌面模式、iOS 与非 Root Android 自动平滑回落至 UDP / TCP-TLS。
     - **`PQ` 徽章**：表示当前会话已完成 FIPS 203 ML-KEM-768（`CapPQ`）后量子混合密钥交换。
