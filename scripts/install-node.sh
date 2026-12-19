#!/usr/bin/env bash
# ==============================================================================
# Yamabiko / Tsubasa 自建节点一键部署脚本 (v1.3.0-yamabiko / rc.3 Stripe-Streams + 双栈 TLS)
#
# 功能特性:
#   - 基于上游 AFK-in-RL/tsubasa (v1.0.0-rc.3) 自动融合 6 项现网加固补丁：QUIC/DTLS 混淆零配置兼容、TCP/TLS 伪装与批写/ECN/RED 加速、4 路径按 Token 分片回包与 0 Hz 静默省电、5G BBR 慢启动防误退、CGNAT PathMemory 防投毒、低内存动态 SendBuffer
#   - 开启 -streams (rc.3 条带流 BBR + Stripe-FEC + TALLY/SEEN)、-multi (多设备)、-fec (AVX2/GFNI/NEON HARQ)、-obfs (QUIC 混淆)
#   - 自动配置持久化 nftables IPv4/IPv6 双栈 UDP 端口跳跃 (默认 15000-15999 -> :15300)
#   - 默认自动生成自签 ECDSA P-256 证书 (/etc/tsubasa/tls/server.{crt,key})，开箱即用 UDP + TCP/TLS 双栈回落 + HTTP 伪装
#   - 可选 --domain 自动申请 Let's Encrypt 证书并开启续签自动重启，或 --cert/--key 复用已有证书
#   - 自动放行本机已启用的 UFW / firewalld / iptables 的 UDP 与 TCP 端口
#   - 自动适配低内存 VPS (编译降并发/临时 swap + 运行期 GOMEMLIMIT)
#   - 零破坏性共存：不降级已有高内核缓冲，不触碰 nginx/xray/sshd 等现有服务
#   - 部署完毕自动验收并输出可直接导入全平台 Yamabiko 客户端的 tsubasa:// 链接
#
# 用法示例:
#   bash yamabiko-node-install.sh                                  # 默认一键安装 (UDP + TCP/TLS 双栈 + 端口跳跃)
#   bash yamabiko-node-install.sh --name 香港节点                   # 指定客户端显示备注名
#   bash yamabiko-node-install.sh --domain vpn.example.com         # 使用 Let's Encrypt 证书开启 CA 认证 TCP/TLS 回落
#   bash yamabiko-node-install.sh --port 25300 --hop 25000-25999   # 自定义端口与跳跃段
#   bash yamabiko-node-install.sh --no-hop                         # 关闭端口跳跃
#   bash yamabiko-node-install.sh --upgrade                        # 无损升级二进制 (保留密钥与配置)
#   bash yamabiko-node-install.sh --show-link                      # 重新打印 tsubasa:// 分享链接
#   bash yamabiko-node-install.sh --status                         # 查看运行状态、网卡与跳跃计数
#   bash yamabiko-node-install.sh --uninstall                      # 完整卸载节点服务与配置
# ==============================================================================

set -euo pipefail

# ---------- 默认参数 ----------
TSUBASA_REPO="https://github.com/AFK-in-RL/tsubasa.git"
TSUBASA_REF="v1.0.0-rc.3"
BUILD_VERSION="1.3.0-yamabiko"
FALLBACK_GO_VER="go1.27.5"

BIN_PATH="/usr/local/bin/tsubasa-tun"
CONF_DIR="/etc/tsubasa"
TLS_DIR="${CONF_DIR}/tls"
DEFAULT_TLS_CERT="${TLS_DIR}/server.crt"
DEFAULT_TLS_KEY="${TLS_DIR}/server.key"
ENV_FILE="${CONF_DIR}/tun.env"
HOP_NFT_FILE="${CONF_DIR}/porthop.nft"
TUN_SERVICE="/etc/systemd/system/tsubasa-tun.service"
HOP_SERVICE="/etc/systemd/system/tsubasa-porthop.service"
SYSCTL_FILE="/etc/sysctl.d/99-tsubasa.conf"
CERTBOT_HOOK="/etc/letsencrypt/renewal-hooks/deploy/restart-tsubasa.sh"

ACTION="install"
PORT="15300"
TCP_PORT=""
HOP_RANGE="15000-15999"
ENABLE_HOP="1"
TUN_ADDR="10.9.0.1/24"
DOMAIN=""
CERT_PATH=""
KEY_PATH=""
SELF_SIGNED_CERT="0"
TCP_MASQUERADE="https://news.ycombinator.com/"
CUSTOM_PSK=""
RESET_PSK="0"
NODE_NAME=""
WAN_IF=""
PREBUILT_BIN=""

BUILD_TMP_DIR=""
TEMP_SWAP_FILE=""

# ---------- 终端输出辅助 ----------
if [[ -t 1 ]]; then
    C_BLUE='\033[1;34m'
    C_GREEN='\033[1;32m'
    C_YELLOW='\033[1;33m'
    C_RED='\033[1;31m'
    C_CYAN='\033[1;36m'
    C_BOLD='\033[1m'
    C_RESET='\033[0m'
else
    C_BLUE='' C_GREEN='' C_YELLOW='' C_RED='' C_CYAN='' C_BOLD='' C_RESET=''
fi

info() { printf "${C_BLUE}[INFO]${C_RESET} %s\n" "$*"; }
ok()   { printf "${C_GREEN}[ OK ]${C_RESET} %s\n" "$*"; }
warn() { printf "${C_YELLOW}[WARN]${C_RESET} %s\n" "$*"; }
err()  { printf "${C_RED}[ERR ]${C_RESET} %s\n" "$*" >&2; }
die()  { err "$*"; exit 1; }

cleanup() {
    if [[ -n "${TEMP_SWAP_FILE}" && -f "${TEMP_SWAP_FILE}" ]]; then
        swapoff "${TEMP_SWAP_FILE}" 2>/dev/null || true
        rm -f "${TEMP_SWAP_FILE}" 2>/dev/null || true
    fi
    if [[ -n "${BUILD_TMP_DIR}" && -d "${BUILD_TMP_DIR}" ]]; then
        rm -rf "${BUILD_TMP_DIR}" 2>/dev/null || true
    fi
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Yamabiko / Tsubasa 自建节点一键部署脚本

用法:
  bash yamabiko-node-install.sh [选项]

安装 / 配置选项:
  --port <端口>            主监听 UDP 端口 (默认: 15300)
  --tcp-port <端口>        TCP/TLS 回落监听端口 (默认与 --port 相同，默认开启双栈)
  --hop <起始-结束>        UDP 端口跳跃范围 (默认: 15000-15999)
  --no-hop                 禁用 UDP 端口跳跃
  --domain <域名>          通过 Certbot 自动签发 Let's Encrypt 证书 (不传则自动生成自签 ECDSA P-256 证书)
  --cert <路径>            复用已有 TLS 证书链 (需配合 --key)
  --key <路径>             复用已有 TLS 私钥 (需配合 --cert)
  --masquerade <URL>       非 tsubasa TCP/TLS 主动探测伪装反代目标 (默认: https://news.ycombinator.com/)
  --psk <密钥>             指定连接密钥 (默认自动生成 32 位强密钥；重装默认沿用旧密钥)
  --reset-psk              重装时强制重新生成连接密钥
  --name <备注名>          分享链接 #后的节点名称 (默认自动检测地区/主机名)
  --tun-addr <CIDR>        服务端 TUN 网段 (默认: 10.9.0.1/24)
  --wan-if <网卡名>        手动指定公网出口网卡 (默认自动识别默认路由网卡)
  --ref <tag/branch>       上游 tsubasa 源码版本 (默认: v1.0.0-rc.3)
  --binary <路径>          直接使用预编译好的 tsubasa-tun 二进制 (跳过 Go 编译)

运维动作:
  --upgrade                无损升级服务端二进制并平滑重启 (保留原配置与密钥)
  --show-link              打印当前节点的 tsubasa:// 导入链接
  --status                 查看服务状态、虚拟网卡、端口跳跃计数与近期日志
  --uninstall              完整卸载 tsubasa-tun、端口跳跃服务与配置文件
  -h, --help               显示本帮助信息
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --port)       [[ $# -ge 2 ]] || die "--port 需要参数"; PORT="$2"; shift 2 ;;
            --tcp-port)   [[ $# -ge 2 ]] || die "--tcp-port 需要参数"; TCP_PORT="$2"; shift 2 ;;
            --hop)        [[ $# -ge 2 ]] || die "--hop 需要参数"; HOP_RANGE="$2"; ENABLE_HOP="1"; shift 2 ;;
            --no-hop)     ENABLE_HOP="0"; shift ;;
            --domain)     [[ $# -ge 2 ]] || die "--domain 需要参数"; DOMAIN="$2"; shift 2 ;;
            --cert)       [[ $# -ge 2 ]] || die "--cert 需要参数"; CERT_PATH="$2"; shift 2 ;;
            --key)        [[ $# -ge 2 ]] || die "--key 需要参数"; KEY_PATH="$2"; shift 2 ;;
            --masquerade) [[ $# -ge 2 ]] || die "--masquerade 需要参数"; TCP_MASQUERADE="$2"; shift 2 ;;
            --psk)        [[ $# -ge 2 ]] || die "--psk 需要参数"; CUSTOM_PSK="$2"; shift 2 ;;
            --reset-psk)  RESET_PSK="1"; shift ;;
            --name)       [[ $# -ge 2 ]] || die "--name 需要参数"; NODE_NAME="$2"; shift 2 ;;
            --tun-addr)   [[ $# -ge 2 ]] || die "--tun-addr 需要参数"; TUN_ADDR="$2"; shift 2 ;;
            --wan-if)     [[ $# -ge 2 ]] || die "--wan-if 需要参数"; WAN_IF="$2"; shift 2 ;;
            --ref)        [[ $# -ge 2 ]] || die "--ref 需要参数"; TSUBASA_REF="$2"; shift 2 ;;
            --binary)     [[ $# -ge 2 ]] || die "--binary 需要参数"; PREBUILT_BIN="$2"; shift 2 ;;
            --upgrade)    ACTION="upgrade"; shift ;;
            --show-link)  ACTION="show-link"; shift ;;
            --status)     ACTION="status"; shift ;;
            --uninstall)  ACTION="uninstall"; shift ;;
            -h|--help)    usage; exit 0 ;;
            *)            die "未知参数: $1 (使用 --help 查看帮助)" ;;
        esac
    done
}

# ---------- 基础检查与工具函数 ----------
require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        die "请使用 root 权限运行本脚本 (例如: sudo bash $0)"
    fi
}

require_linux_systemd() {
    [[ "$(uname -s)" == "Linux" ]] || die "本脚本仅支持 Linux 服务器"
    command -v systemctl >/dev/null 2>&1 || die "未检测到 systemd，当前系统暂不支持自动托管服务"
    [[ -c /dev/net/tun ]] || die "未检测到 /dev/net/tun 设备，请在 VPS 面板中开启 TUN/TAP 支持"
}

validate_port() {
    local p="$1"
    [[ "${p}" =~ ^[0-9]+$ ]] && (( p >= 1 && p <= 65535 ))
}

validate_inputs() {
    validate_port "${PORT}" || die "无效监听端口: ${PORT}"
    if [[ -n "${TCP_PORT}" ]]; then
        validate_port "${TCP_PORT}" || die "无效 TCP 端口: ${TCP_PORT}"
    else
        TCP_PORT="${PORT}"
    fi
    if [[ "${ENABLE_HOP}" == "1" ]]; then
        if [[ ! "${HOP_RANGE}" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            die "无效端口跳跃区间: ${HOP_RANGE} (格式示例: 15000-15999)"
        fi
        local lo="${BASH_REMATCH[1]}"
        local hi="${BASH_REMATCH[2]}"
        if (( lo < 1 || hi > 65535 || lo >= hi )); then
            die "无效端口跳跃范围: ${HOP_RANGE}"
        fi
    fi
    if [[ -n "${CERT_PATH}" || -n "${KEY_PATH}" ]]; then
        [[ -n "${CERT_PATH}" && -n "${KEY_PATH}" ]] || die "--cert 与 --key 必须同时提供"
        [[ -f "${CERT_PATH}" ]] || die "证书文件不存在: ${CERT_PATH}"
        [[ -f "${KEY_PATH}" ]] || die "私钥文件不存在: ${KEY_PATH}"
    fi
    if [[ -n "${PREBUILT_BIN}" ]]; then
        [[ -f "${PREBUILT_BIN}" ]] || die "预编译二进制不存在: ${PREBUILT_BIN}"
    fi
}

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64)   echo "amd64" ;;
        aarch64|arm64)  echo "arm64" ;;
        *)              die "暂不支持的 CPU 架构: $(uname -m)" ;;
    esac
}

detect_wan_if() {
    if [[ -n "${WAN_IF}" ]]; then
        ip link show dev "${WAN_IF}" >/dev/null 2>&1 || die "指定网卡不存在: ${WAN_IF}"
        return
    fi
    WAN_IF="$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    if [[ -z "${WAN_IF}" ]]; then
        WAN_IF="$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    fi
    [[ -n "${WAN_IF}" ]] || die "无法自动识别公网出口网卡，请通过 --wan-if 手动指定"
}

detect_public_ip() {
    local ip=""
    local url
    for url in "https://api.ipify.org" "https://ifconfig.me/ip" "https://ip.sb" "https://ipv4.icanhazip.com"; do
        ip="$(curl -4 -fsS --max-time 4 "${url}" 2>/dev/null | tr -d '[:space:]' || true)"
        if [[ "${ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            echo "${ip}"
            return
        fi
    done
    # 回退到公网网卡 IPv4
    if [[ -n "${WAN_IF}" ]]; then
        ip="$(ip -4 -o addr show dev "${WAN_IF}" scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1 || true)"
    fi
    echo "${ip:-<YOUR_VPS_IP>}"
}

detect_default_node_name() {
    local cc=""
    cc="$(curl -4 -fsS --max-time 3 "https://ipinfo.io/country" 2>/dev/null | tr -dc 'A-Za-z' || true)"
    if [[ -n "${cc}" && "${#cc}" -eq 2 ]]; then
        echo "${cc}-Yamabiko"
        return
    fi
    local host
    host="$(hostname -s 2>/dev/null | tr -dc 'A-Za-z0-9._-' || true)"
    echo "${host:-Yamabiko-Node}"
}

sanitize_name() {
    # 去除空白与影响 URI 解析的特殊字符，保持中文/字母/数字可读性
    printf '%s' "$1" | tr '[:space:]' '-' | tr -d '#?&/'
}

read_env_var() {
    local key="$1"
    [[ -f "${ENV_FILE}" ]] || return 0
    grep -E "^${key}=" "${ENV_FILE}" 2>/dev/null | head -n1 | cut -d= -f2- || true
}

get_ram_mb() {
    awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 1024
}

get_swap_mb() {
    awk '/SwapTotal/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0
}

version_ge() {
    # version_ge "1.27.5" "1.27.3" -> 0 (true)
    printf '%s\n%s\n' "$2" "$1" | sort -V -C
}

# ---------- 1. 安装基础依赖 ----------
install_deps() {
    local need_certbot="$1"
    local pkgs=(git curl nftables iproute2 ca-certificates python3 openssl)
    if [[ "${need_certbot}" == "1" ]]; then
        pkgs+=(certbot)
    fi

    if command -v apt-get >/dev/null 2>&1; then
        info "安装基础依赖 (apt)..."
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq "${pkgs[@]}" >/dev/null
    elif command -v dnf >/dev/null 2>&1; then
        info "安装基础依赖 (dnf)..."
        dnf install -y -q "${pkgs[@]}" >/dev/null
    elif command -v yum >/dev/null 2>&1; then
        info "安装基础依赖 (yum)..."
        yum install -y -q "${pkgs[@]}" >/dev/null
    else
        warn "未识别包管理器 (非 apt/dnf/yum)，请确保已安装: ${pkgs[*]}"
    fi

    for cmd in curl nft ip python3 openssl; do
        command -v "${cmd}" >/dev/null 2>&1 || die "缺少必需命令: ${cmd}"
    done
}

# ---------- 2. 安装/校验 Go 工具链 ----------
ensure_go() {
    local min_ver="$1"
    export PATH="/usr/local/go/bin:${PATH}"

    if command -v go >/dev/null 2>&1; then
        local cur
        cur="$(go version | awk '{print $3}' | sed 's/^go//')"
        if [[ -n "${cur}" ]] && version_ge "${cur}" "${min_ver}"; then
            ok "检测到已安装 Go ${cur} (满足 >= ${min_ver})"
            return
        fi
        info "当前 Go 版本 (${cur:-unknown}) 低于源码要求 (${min_ver})，将自动更新..."
    fi

    local arch go_ver tgz_url tmp_tgz
    arch="$(detect_arch)"
    go_ver="$(curl -fsSL --max-time 8 "https://go.dev/VERSION?m=text" 2>/dev/null | head -n1 | tr -d '[:space:]' || true)"
    if [[ ! "${go_ver}" =~ ^go[0-9]+\.[0-9]+ ]]; then
        go_ver="${FALLBACK_GO_VER}"
    fi
    local go_num="${go_ver#go}"
    if ! version_ge "${go_num}" "${min_ver}"; then
        go_ver="go${min_ver}"
    fi

    tgz_url="https://go.dev/dl/${go_ver}.linux-${arch}.tar.gz"
    tmp_tgz="/tmp/${go_ver}.linux-${arch}.tar.gz"
    info "下载官方 Go 工具链: ${go_ver} (${arch})..."
    curl -fSL --retry 3 --retry-delay 2 "${tgz_url}" -o "${tmp_tgz}"
    rm -rf /usr/local/go
    tar -C /usr/local -xzf "${tmp_tgz}"
    rm -f "${tmp_tgz}"
    export PATH="/usr/local/go/bin:${PATH}"
    ok "Go 安装完成: $(go version)"
}

# ---------- 3. 拉取源码、打 0 Hz 省电补丁并编译 ----------
build_or_install_binary() {
    if [[ -n "${PREBUILT_BIN}" ]]; then
        info "使用本地预编译二进制: ${PREBUILT_BIN}"
        if [[ -f "${BIN_PATH}" ]]; then
            cp -a "${BIN_PATH}" "${BIN_PATH}.bak"
        fi
        install -m 0755 "${PREBUILT_BIN}" "${BIN_PATH}"
        ok "已安装二进制: $("${BIN_PATH}" -version 2>&1 || echo "${BIN_PATH}")"
        return
    fi

    command -v git >/dev/null 2>&1 || die "缺少 git，无法拉取源码"
    BUILD_TMP_DIR="$(mktemp -d /tmp/tsubasa-build.XXXXXX)"
    info "拉取 tsubasa 源码 (${TSUBASA_REF})..."
    git clone --depth 1 --branch "${TSUBASA_REF}" "${TSUBASA_REPO}" "${BUILD_TMP_DIR}/src"

    local req_go
    req_go="$(awk '/^go[[:space:]]+[0-9]/ {print $2; exit}' "${BUILD_TMP_DIR}/src/go.mod" || echo "1.27.3")"
    ensure_go "${req_go}"

    info "应用 Yamabiko v1.3.0 (rc.3 融合架构) 6 项现网加固补丁..."
    python3 - "${BUILD_TMP_DIR}/src" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])

def patch(rel, replacements):
    p = root / rel
    s = p.read_text()
    for old, new in replacements:
        assert old in s, f"missing anchor in {rel}: {old[:60]!r}"
        s = s.replace(old, new, 1)
    p.write_text(s)

(root / "relay/masquerade.go").write_text('// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0\n\npackage relay\n\nimport (\n\t"context"\n\t"io"\n\t"log"\n\t"net"\n\t"net/http"\n\t"net/http/httputil"\n\t"net/url"\n\t"sync"\n\t"time"\n)\n\n// prefixConn replays pre-read bytes before reading from the underlying net.Conn,\n// and signals done when closed so a single-connection HTTP server exits cleanly.\ntype prefixConn struct {\n\tnet.Conn\n\tpre  []byte\n\tdone chan struct{}\n\tonce sync.Once\n}\n\nfunc (c *prefixConn) Read(p []byte) (int, error) {\n\tif len(c.pre) > 0 {\n\t\tn := copy(p, c.pre)\n\t\tc.pre = c.pre[n:]\n\t\treturn n, nil\n\t}\n\treturn c.Conn.Read(p)\n}\n\nfunc (c *prefixConn) Close() error {\n\tc.once.Do(func() { close(c.done) })\n\treturn c.Conn.Close()\n}\n\n// singleConnListener yields one net.Conn to http.Server.Serve and then blocks\n// until that connection closes (or ctx cancels), so Serve stays alive for the\n// full lifetime of the proxied HTTP/1.1 connection.\ntype singleConnListener struct {\n\tmu   sync.Mutex\n\tconn net.Conn\n\tdone <-chan struct{}\n\tctx  context.Context\n\taddr net.Addr\n}\n\nfunc (l *singleConnListener) Accept() (net.Conn, error) {\n\tl.mu.Lock()\n\tc := l.conn\n\tl.conn = nil\n\tl.mu.Unlock()\n\tif c != nil {\n\t\treturn c, nil\n\t}\n\tselect {\n\tcase <-l.done:\n\tcase <-l.ctx.Done():\n\t}\n\treturn nil, net.ErrClosed\n}\n\nfunc (l *singleConnListener) Close() error   { return nil }\nfunc (l *singleConnListener) Addr() net.Addr { return l.addr }\n\nvar (\n\tmasqCacheMu sync.Mutex\n\tmasqProxies = make(map[string]*httputil.ReverseProxy)\n)\n\nfunc getMasqueradeProxy(rawURL string) *httputil.ReverseProxy {\n\tmasqCacheMu.Lock()\n\tdefer masqCacheMu.Unlock()\n\tif p, ok := masqProxies[rawURL]; ok {\n\t\treturn p\n\t}\n\ttarget, err := url.Parse(rawURL)\n\tif err != nil || target.Scheme == "" || target.Host == "" {\n\t\treturn nil\n\t}\n\trp := &httputil.ReverseProxy{\n\t\tRewrite: func(pr *httputil.ProxyRequest) {\n\t\t\tpr.SetURL(target)\n\t\t\tpr.Out.Host = target.Host\n\t\t},\n\t\tTransport: &http.Transport{\n\t\t\tProxy:                 http.ProxyFromEnvironment,\n\t\t\tDialContext:           (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).DialContext,\n\t\t\tTLSHandshakeTimeout:   8 * time.Second,\n\t\t\tResponseHeaderTimeout: 10 * time.Second,\n\t\t\tMaxIdleConns:          16,\n\t\t\tIdleConnTimeout:       30 * time.Second,\n\t\t},\n\t\tErrorLog: log.New(io.Discard, "", 0),\n\t}\n\tmasqProxies[rawURL] = rp\n\treturn rp\n}\n\n// serveMasquerade hands a non-tsubasa TCP/TLS connection (with its already-read\n// prefix bytes) to an HTTP/1.1 reverse proxy targeting s.cfg.TCPMasquerade.\nfunc (s *StreamServer) serveMasquerade(ctx context.Context, conn net.Conn, pre []byte) {\n\tproxy := getMasqueradeProxy(s.cfg.TCPMasquerade)\n\tif proxy == nil {\n\t\treturn\n\t}\n\t_ = conn.SetDeadline(time.Time{})\n\tdone := make(chan struct{})\n\tpc := &prefixConn{Conn: conn, pre: pre, done: done}\n\tln := &singleConnListener{conn: pc, done: done, ctx: ctx, addr: conn.LocalAddr()}\n\tsrv := &http.Server{\n\t\tHandler:           proxy,\n\t\tReadHeaderTimeout: 10 * time.Second,\n\t\tIdleTimeout:       15 * time.Second,\n\t\tErrorLog:          log.New(io.Discard, "", 0),\n\t}\n\t_ = srv.Serve(ln)\n}\n')

patch('version/version.go', [
    ('// settle on in the handshake (crypto.Version): releases that speak the same one\n// work together whatever their own numbers.\nvar Version = "1.0.0-rc.3"\n\n// String is the line a command prints for -version. Its last item is what does\n',
     '// settle on in the handshake (crypto.Version): releases that speak the same one\n// work together whatever their own numbers.\nvar Version = "1.3.0-yamabiko"\n\n// String is the line a command prints for -version. Its last item is what does\n'),
])

patch('internal/obfs/obfs.go', [
    ('\tModePlain Mode = iota // random prefix: the whole datagram uniformly random\n\tModeTLS               // a TLS application-data record header\n)\n\n',
     '\tModePlain Mode = iota // random prefix: the whole datagram uniformly random\n\tModeTLS               // a TLS application-data record header\n\tModeQUIC              // RFC 9000 QUIC 1-RTT short header (01xxxxxx + 4-byte pseudo-DCID)\n\tModeDTLS              // DTLS 1.2 application-data record header (17 fe fd 00 01)\n)\n\n'),
    ('\tcase ModeTLS:\n\t\treturn "tls"\n\tdefault:\n\t\treturn "mode?"\n',
     '\tcase ModeTLS:\n\t\treturn "tls"\n\tcase ModeQUIC:\n\t\treturn "quic"\n\tcase ModeDTLS:\n\t\treturn "dtls"\n\tdefault:\n\t\treturn "mode?"\n'),
    ('// may be changed concurrently with Wrap/Unwrap.\ntype Obfuscator struct {\n\tblock cipher.Block\n\tmode  atomic.Int32 // Mode\n}\n\n',
     '// may be changed concurrently with Wrap/Unwrap.\ntype Obfuscator struct {\n\tblock   cipher.Block\n\tcidMask [4]byte // PSK-derived mask turning session IDs into opaque QUIC DCIDs\n\tmode    atomic.Int32\n}\n\n'),
    ('\t\tpanic("obfs: aes key: " + err.Error()) // 32 bytes is always valid\n\t}\n\to := &Obfuscator{block: block}\n\to.mode.Store(int32(mode))\n\treturn o\n',
     '\t\tpanic("obfs: aes key: " + err.Error()) // 32 bytes is always valid\n\t}\n\tcidHash := sha256.Sum256(append([]byte("tsubasa-cid-v1\\x00"), psk...))\n\to := &Obfuscator{block: block}\n\tcopy(o.cidMask[:], cidHash[:4])\n\to.mode.Store(int32(mode))\n\treturn o\n'),
    ('\tnonce := out[prefixLen : prefixLen+nonceLen]\n\tbody := out[prefixLen+nonceLen:]\n\tif Mode(o.mode.Load()) == ModeTLS {\n\t\t// Fake TLS application-data record header; length covers everything\n\t\t// after the 5-byte header (nonce + body), matching a real record.\n',
     '\tnonce := out[prefixLen : prefixLen+nonceLen]\n\tbody := out[prefixLen+nonceLen:]\n\tswitch Mode(o.mode.Load()) {\n\tcase ModeTLS:\n\t\t// Fake TLS application-data record header; length covers everything\n\t\t// after the 5-byte header (nonce + body), matching a real record.\n'),
    ('\t\tout[3], out[4] = byte(rlen>>8), byte(rlen)\n\t\tmustRand(nonce)\n\t} else {\n\t\t// Random prefix + nonce in one draw: no fixed bytes anywhere.\n\t\tmustRand(out[:prefixLen+nonceLen])\n',
     '\t\tout[3], out[4] = byte(rlen>>8), byte(rlen)\n\t\tmustRand(nonce)\n\tcase ModeQUIC:\n\t\t// RFC 9000 QUIC 1-RTT Short Header: Header Form=0, Fixed Bit=1,\n\t\t// remaining 6 bits protected/random, followed by a 4-byte DCID.\n\t\t// Data packets carry a stable per-session opaque DCID (sid ^ cidMask);\n\t\t// handshake packets (sid=0) carry a fresh random DCID.\n\t\tmustRand(out[:prefixLen+nonceLen])\n\t\tout[0] = 0x40 | (out[0] & 0x3F)\n\t\tif len(pkt) >= 4 && (pkt[0]|pkt[1]|pkt[2]|pkt[3]) != 0 {\n\t\t\tout[1] = pkt[0] ^ o.cidMask[0]\n\t\t\tout[2] = pkt[1] ^ o.cidMask[1]\n\t\t\tout[3] = pkt[2] ^ o.cidMask[2]\n\t\t\tout[4] = pkt[3] ^ o.cidMask[3]\n\t\t}\n\tcase ModeDTLS:\n\t\t// DTLS 1.2 Application Data magic + version + epoch 1.\n\t\tout[0], out[1], out[2], out[3], out[4] = 0x17, 0xfe, 0xfd, 0x00, 0x01\n\t\tmustRand(nonce)\n\tdefault:\n\t\t// Random prefix + nonce in one draw: no fixed bytes anywhere.\n\t\tmustRand(out[:prefixLen+nonceLen])\n'),
])

patch('streamconn/streamconn.go', [
    ('\t"io"\n\t"net"\n\t"sync"\n\t"time"\n',
     '\t"io"\n\t"net"\n\t"os"\n\t"sync"\n\t"time"\n'),
    ('\tbinary.BigEndian.PutUint16(b, uint16(len(p)))\n\tcopy(b[2:], p)\n\tfor len(b) > 0 {\n\t\tn, err := s.c.Write(b)\n',
     '\tbinary.BigEndian.PutUint16(b, uint16(len(p)))\n\tcopy(b[2:], p)\n\treturn s.writeAllLocked(b)\n}\n\n// WriteMsgs writes multiple length-prefixed messages coalesced into contiguous\n// underlying writes (up to 64 KiB per write). This is wire-identical to calling\n// WriteMsg for each message, while slashing TLS record overhead and syscalls\n// under multi-stream high-throughput traffic.\nfunc (s *Conn) WriteMsgs(msgs [][]byte) error {\n\tif len(msgs) == 0 {\n\t\treturn nil\n\t}\n\tif len(msgs) == 1 {\n\t\treturn s.WriteMsg(msgs[0])\n\t}\n\tfor _, p := range msgs {\n\t\tif len(p) > s.max {\n\t\t\treturn fmt.Errorf("streamconn: message %d exceeds max %d", len(p), s.max)\n\t\t}\n\t}\n\ts.wmu.Lock()\n\tdefer s.wmu.Unlock()\n\tconst maxChunk = 64 * 1024\n\tbuf := s.wbuf[:0]\n\tfor _, p := range msgs {\n\t\tneed := 2 + len(p)\n\t\tif len(buf) > 0 && len(buf)+need > maxChunk {\n\t\t\tif err := s.writeAllLocked(buf); err != nil {\n\t\t\t\ts.wbuf = buf[:0]\n\t\t\t\treturn err\n\t\t\t}\n\t\t\tbuf = buf[:0]\n\t\t}\n\t\toff := len(buf)\n\t\tif cap(buf) < off+need {\n\t\t\tgrown := make([]byte, off+need, max(off+need, maxChunk))\n\t\t\tcopy(grown, buf)\n\t\t\tbuf = grown\n\t\t} else {\n\t\t\tbuf = buf[:off+need]\n\t\t}\n\t\tbinary.BigEndian.PutUint16(buf[off:], uint16(len(p)))\n\t\tcopy(buf[off+2:], p)\n\t}\n\ts.wbuf = buf[:0]\n\tif len(buf) > 0 {\n\t\treturn s.writeAllLocked(buf)\n\t}\n\treturn nil\n}\n\nfunc (s *Conn) writeAllLocked(b []byte) error {\n\tfor len(b) > 0 {\n\t\tn, err := s.c.Write(b)\n'),
    ('\t\treturn nil, err\n\t}\n\treturn &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil\n}\n',
     '\t\treturn nil, err\n\t}\n\treturn &tls.Config{\n\t\tCertificates: []tls.Certificate{cert},\n\t\tMinVersion:   tls.VersionTLS12,\n\t\tNextProtos:   []string{"http/1.1"},\n\t}, nil\n}\n\n// ServerTLSConfigFiles builds a server TLS config from cert/key file paths that\n// automatically hot-reloads whenever the certificate file\'s mtime changes (e.g.\n// when Hysteria2 / Certbot / acme.sh renews a Let\'s Encrypt certificate).\nfunc ServerTLSConfigFiles(certFile, keyFile string) (*tls.Config, error) {\n\tinitial, err := tls.LoadX509KeyPair(certFile, keyFile)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tvar initMod time.Time\n\tif fi, serr := os.Stat(certFile); serr == nil {\n\t\tinitMod = fi.ModTime()\n\t}\n\tvar (\n\t\tmu       sync.RWMutex\n\t\tcur      = &initial\n\t\tlastMod  = initMod\n\t\tlastStat = time.Now()\n\t)\n\tgetCert := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {\n\t\tmu.RLock()\n\t\tc := cur\n\t\tstale := time.Since(lastStat) >= time.Minute\n\t\tmu.RUnlock()\n\t\tif !stale {\n\t\t\treturn c, nil\n\t\t}\n\t\tmu.Lock()\n\t\tdefer mu.Unlock()\n\t\tif time.Since(lastStat) < time.Minute {\n\t\t\treturn cur, nil\n\t\t}\n\t\tlastStat = time.Now()\n\t\tfi, err := os.Stat(certFile)\n\t\tif err == nil && !fi.ModTime().Equal(lastMod) {\n\t\t\tif fresh, lerr := tls.LoadX509KeyPair(certFile, keyFile); lerr == nil {\n\t\t\t\tcur = &fresh\n\t\t\t\tlastMod = fi.ModTime()\n\t\t\t}\n\t\t}\n\t\treturn cur, nil\n\t}\n\treturn &tls.Config{\n\t\tGetCertificate: getCert,\n\t\tMinVersion:     tls.VersionTLS12,\n\t\tNextProtos:     []string{"http/1.1"},\n\t}, nil\n}\n'),
])

patch('link/link.go', [
    ('\tnow := time.Now()\n\tl.paths[path].est.OnSend(binary.BigEndian.Uint64(wire[4:12]), len(wire), now)\n\tif len(pl) > 0 && frame.Type(pl[0]) != frame.TypeAck {\n\t\t// A report calls for no report back, so it says nothing about whether the\n\t\t// path still answers: only the rest is counted as sent and awaiting one.\n\t\tl.ps.noteSend(path, now)\n\t}\n\treturn wire\n',
     '\tnow := time.Now()\n\tl.paths[path].est.OnSend(binary.BigEndian.Uint64(wire[4:12]), len(wire), now)\n\tif len(pl) > 0 {\n\t\tft := frame.Type(pl[0])\n\t\tif ft != frame.TypeAck {\n\t\t\t// A report calls for no report back, so it says nothing about whether the\n\t\t\t// path still answers: only the rest is counted as sent and awaiting one.\n\t\t\tisData := ft == frame.TypeData || ft == frame.TypeFrag || ft == frame.TypeFecData || ft == frame.TypeFecDataR || ft == frame.TypeFecRepair || ft == frame.TypeStream\n\t\t\tl.ps.noteSend(path, now, isData)\n\t\t}\n\t}\n\treturn wire\n'),
    ("\t\treturn nil, ErrNotReady // nothing of the application's goes out under the first keys\n\t}\n\tif l.ps.watched() {\n\t\tl.ps.lastData.Store(time.Now().UnixNano())\n\t}\n\tl.pmu.RLock()\n\tp := l.p\n",
     "\t\treturn nil, ErrNotReady // nothing of the application's goes out under the first keys\n\t}\n\tl.ps.lastData.Store(time.Now().UnixNano())\n\tl.pmu.RLock()\n\tp := l.p\n"),
    ('// application datagrams: the stream layer repairs and orders its own.\nfunc (l *Link) EncodeStream(token uint32, pkt []byte) ([]byte, error) {\n\tif l.PQPending() {\n\t\treturn nil, ErrNotReady\n',
     '// application datagrams: the stream layer repairs and orders its own.\nfunc (l *Link) EncodeStream(token uint32, pkt []byte) ([]byte, error) {\n\treturn l.EncodeStreamOn(l.ps.pickSteady(), token, pkt)\n}\n\n// EncodeStreamOn seals one stream-layer packet on the requested path when that\n// path is open and alive, falling back to pickSteady otherwise. Pinning each\n// stream connection (token) to its own path lets concurrent streams aggregate\n// per-5-tuple rate-limited paths without reordering packets within any stream.\nfunc (l *Link) EncodeStreamOn(path uint8, token uint32, pkt []byte) ([]byte, error) {\n\tif l.PQPending() {\n\t\treturn nil, ErrNotReady\n'),
    ('\t\treturn nil, err\n\t}\n\tif l.ps.watched() {\n\t\tl.ps.lastData.Store(time.Now().UnixNano())\n\t}\n\treturn l.sealOn(l.ps.pickSteady(), f), nil\n}\n\n',
     '\t\treturn nil, err\n\t}\n\tnow := time.Now()\n\tl.ps.lastData.Store(now.UnixNano())\n\tif !l.ps.isPathUsable(path, now) {\n\t\tpath = l.ps.pickSteady()\n\t}\n\treturn l.sealOn(path, f), nil\n}\n\n'),
    ("\t\tl.rmu.Unlock()\n\t\tl.pathHeard(pk.Path)\n\t\tif traffic && multi {\n\t\t\t// The peer's traffic makes this a link in use as much as this end's\n\t\t\t// own does: what this end sends back for it -- repairs, requests for\n",
     "\t\tl.rmu.Unlock()\n\t\tl.pathHeard(pk.Path)\n\t\tif traffic {\n\t\t\t// The peer's traffic makes this a link in use as much as this end's\n\t\t\t// own does: what this end sends back for it -- repairs, requests for\n"),
])

patch('link/paths.go', [
    ('\n\t// The active paths are chosen again this often.\n\tevalEvery = 250 * time.Millisecond\n)\n\n',
     '\n\t// The active paths are chosen again this often.\n\tevalEvery      = 250 * time.Millisecond\n\tsteadyCooldown = 10 * time.Second\n)\n\n'),
    ('// pathSet.mu.\ntype pathSend struct {\n\topen      bool\n\tjudged    bool          // measured on judgeSamples once since its flow was opened\n\tquiet     time.Duration // how long without a report makes it dead (quietFor); 0 for deadAfter\n\tlastProbe time.Time\n\tackedSent uint64 // sent, when the last report for the path arrived\n\t// A path taken up for what it lost while it carried nothing is held to\n\t// that until it has carried enough to say what it loses with the\n',
     '// pathSet.mu.\ntype pathSend struct {\n\topen      atomic.Bool\n\tjudged    bool          // measured on judgeSamples once since its flow was opened\n\tquiet     atomic.Int64  // how long without a report makes it dead (quietFor); 0 for deadAfter\n\tlastProbe time.Time\n\tackedSent atomic.Uint64 // sent, when the last report for the path arrived\n\t// A path taken up for what it lost while it carried nothing is held to\n\t// that until it has carried enough to say what it loses with the\n'),
    ('\tsent         atomic.Uint64 // how many were sent on the path\n\tlastSend     atomic.Int64  // when the last went, unix nanoseconds\n\tunackedSince atomic.Int64  // when the first went that no report has followed; 0 if none\n}\n',
     '\tsent         atomic.Uint64 // how many were sent on the path\n\tlastSend     atomic.Int64  // when the last went, unix nanoseconds\n\tlastDataSend atomic.Int64  // when the last application/stream datagram went, unix nanoseconds\n\tunackedSince atomic.Int64  // when the first went that no report has followed; 0 if none\n}\n'),
    ("// pathSet is a link's choice among its paths.\ntype pathSet struct {\n\tmu       sync.Mutex\n\tsend     [crypto.MaxPaths]pathSend\n\tactive   atomic.Pointer[[]uint8] // never empty\n\tsteady   atomic.Uint32           // the one path a stream connection's packets keep to (pickSteady)\n\tturn     atomic.Uint32\n\tmulti    atomic.Bool  // more than one path is open\n\tcarry    atomic.Int32 // the most paths that carry traffic; 0: every one that is good enough\n\tjudgeOn  atomic.Int32 // packets a path is judged on, in judgeSamples' place (JudgeOn): 0 for that\n\theard    [crypto.MaxPaths]atomic.Bool\n\tlastEval time.Time\n\tlastData atomic.Int64 // unix nanoseconds of the last application datagram\n\n\t// What carrying the session's traffic costs a path, as it was last seen\n",
     "// pathSet is a link's choice among its paths.\ntype pathSet struct {\n\tmu         sync.Mutex\n\tsend       [crypto.MaxPaths]pathSend\n\tactive     atomic.Pointer[[]uint8] // never empty\n\tsteady     atomic.Uint32           // the one path a stream connection's packets keep to (pickSteady)\n\tsteadyAt   time.Time               // when steady last switched (under mu)\n\tturn       atomic.Uint32\n\tmulti      atomic.Bool  // more than one path is open\n\tcarry      atomic.Int32 // the most paths that carry traffic; 0: every one that is good enough\n\tjudgeOn    atomic.Int32 // packets a path is judged on, in judgeSamples' place (JudgeOn): 0 for that\n\theard      [crypto.MaxPaths]atomic.Bool\n\tlastEval   time.Time\n\tlastData   atomic.Int64 // unix nanoseconds of the last application datagram\n\tcreatedAt  int64        // unix nanoseconds when pathSet was initialized\n\tquietAfter atomic.Int64 // nanoseconds of data silence after which idle PathProbes stop (0 = off)\n\n\t// What carrying the session's traffic costs a path, as it was last seen\n"),
    ('\nfunc (ps *pathSet) init() {\n\tps.send[0].open = true\n\tfirst := []uint8{0}\n\tps.active.Store(&first)\n',
     '\nfunc (ps *pathSet) init() {\n\tps.send[0].open.Store(true)\n\tps.createdAt = time.Now().UnixNano()\n\tfirst := []uint8{0}\n\tps.active.Store(&first)\n'),
    ('}\n\n// steadyLocked chooses the steady path again from the candidates and the new\n// active set: the one in use while it is still active, else the active one\n// that loses least, then has the shortest round trip.\nfunc (ps *pathSet) steadyLocked(cands []candidate, active []uint8) {\n\tif isActive(active, uint8(ps.steady.Load())) {\n\t\treturn\n\t}\n',
     '}\n\n// isPathUsable reports whether path is open and not currently declared dead.\n// Lock-free so EncodeStreamOn can pin packets on the hot path.\nfunc (ps *pathSet) isPathUsable(path uint8, now time.Time) bool {\n\tif int(path) >= len(ps.send) {\n\t\treturn false\n\t}\n\treturn ps.send[path].open.Load() && !ps.deadLocked(int(path), now)\n}\n\n// steadyLocked chooses the steady path again from the candidates and the new\n// active set: the one in use while it is still active, else the active one\n// that loses least, then has the shortest round trip.\nfunc (ps *pathSet) steadyLocked(cands []candidate, active []uint8) {\n\tps.steadyLockedAt(cands, active, time.Time{})\n}\n\nfunc (ps *pathSet) steadyLockedAt(cands []candidate, active []uint8, now time.Time) {\n\tcur := uint8(ps.steady.Load())\n\tif isActive(active, cur) {\n\t\treturn\n\t}\n\tcurAlive := false\n\tfor _, c := range cands {\n\t\tif c.id == cur {\n\t\t\tcurAlive = !c.dead\n\t\t\tbreak\n\t\t}\n\t}\n\tif curAlive && !now.IsZero() && !ps.steadyAt.IsZero() && now.Sub(ps.steadyAt) < steadyCooldown {\n\t\treturn\n\t}\n'),
    ('\t}\n\tps.steady.Store(uint32(best))\n}\n\n',
     '\t}\n\tps.steady.Store(uint32(best))\n\tif !now.IsZero() {\n\t\tps.steadyAt = now\n\t}\n}\n\n'),
    ("\t// constant by which the ends' clocks differ, the same for every path), so\n\t// only its differences mean anything.\n\trtt    time.Duration\n\tdead   bool\n\tjudged bool // measured well enough, once, to take another's place (judgeSamples)\n\t// onTrust: taken up for what it lost carrying nothing, and not yet\n\t// measured with the traffic on it: it keeps its place until it is, for\n",
     "\t// constant by which the ends' clocks differ, the same for every path), so\n\t// only its differences mean anything.\n\trtt     time.Duration\n\tdead    bool\n\thasData bool // carried application/stream traffic recently (not keepalive-only)\n\tjudged  bool // measured well enough, once, to take another's place (judgeSamples)\n\t// onTrust: taken up for what it lost carrying nothing, and not yet\n\t// measured with the traffic on it: it keeps its place until it is, for\n"),
    ('\t\treturn chooseFew(measured, held, isCurrent, margin, carry, load)\n\t}\n\tout := []uint8{best.id}\n\tfor _, c := range measured[1:] {\n\t\tlossLimit, rttLimit := margin, rttJoin\n\t\tif isCurrent(c.id) {\n\t\t\tlossLimit, rttLimit = 2*margin, rttStay\n\t\t}\n\t\tif c.atBest() <= best.loss+lossLimit && c.rtt <= best.rtt+rttLimit {\n\t\t\tout = append(out, c.id)\n\t\t}\n',
     '\t\treturn chooseFew(measured, held, isCurrent, margin, carry, load)\n\t}\n\tvar bestData candidate\n\thasBestData := false\n\tfor _, c := range measured {\n\t\tif c.hasData {\n\t\t\tbestData = c\n\t\t\thasBestData = true\n\t\t\tbreak\n\t\t}\n\t}\n\tdataMargin := lossMarginAbs\n\tif hasBestData {\n\t\tif m := lossMarginRel * bestData.loss; m > dataMargin {\n\t\t\tdataMargin = m\n\t\t}\n\t}\n\tout := []uint8{best.id}\n\tfor _, c := range measured[1:] {\n\t\tref, refMargin := best, margin\n\t\tif c.hasData && isCurrent(c.id) && hasBestData && !best.hasData {\n\t\t\tref, refMargin = bestData, dataMargin\n\t\t}\n\t\tlossLimit, rttLimit := refMargin, rttJoin\n\t\tif isCurrent(c.id) {\n\t\t\tlossLimit, rttLimit = 2*refMargin, rttStay\n\t\t}\n\t\tif c.atBest() <= ref.loss+lossLimit && c.rtt <= ref.rtt+rttLimit {\n\t\t\tout = append(out, c.id)\n\t\t}\n'),
    ('\tl.ps.mu.Lock()\n\tfor i := 1; i < n; i++ {\n\t\tl.ps.send[i].open = true\n\t}\n\tif n > 1 {\n',
     '\tl.ps.mu.Lock()\n\tfor i := 1; i < n; i++ {\n\t\tl.ps.send[i].open.Store(true)\n\t}\n\tif n > 1 {\n'),
    ('\tfor i := range ps.send {\n\t\ts := &ps.send[i]\n\t\ts.ackedSent = s.sent.Load()\n\t\ts.unackedSince.Store(0)\n\t}\n',
     '\tfor i := range ps.send {\n\t\ts := &ps.send[i]\n\t\ts.ackedSent.Store(s.sent.Load())\n\t\ts.unackedSince.Store(0)\n\t}\n'),
    ('func (l *Link) Multipath() bool { return l.ps.multi.Load() }\n\n// pathHeard notes a packet that arrived on a path: this end may now answer on\n// it.\n',
     'func (l *Link) Multipath() bool { return l.ps.multi.Load() }\n\n// LastDataTime reports when an application or stream datagram was last sent or\n// received on this link (zero time if none has crossed yet).\nfunc (l *Link) LastDataTime() time.Time {\n\tif ns := l.ps.lastData.Load(); ns != 0 {\n\t\treturn time.Unix(0, ns)\n\t}\n\treturn time.Time{}\n}\n\n// SetQuietIdle suspends unsolicited server PathProbes once no application/stream\n// datagram has crossed the link for at least after (0 disables).\nfunc (l *Link) SetQuietIdle(after time.Duration) {\n\tif after < 0 {\n\t\tafter = 0\n\t}\n\tl.ps.quietAfter.Store(int64(after))\n}\n\n// pathHeard notes a packet that arrived on a path: this end may now answer on\n// it.\n'),
    ('\t}\n\tl.ps.mu.Lock()\n\tl.ps.send[path].open = true\n\tl.ps.severalLocked()\n\tl.ps.mu.Unlock()\n',
     '\t}\n\tl.ps.mu.Lock()\n\tl.ps.send[path].open.Store(true)\n\tl.ps.severalLocked()\n\tl.ps.mu.Unlock()\n'),
    ('\tps := &l.ps\n\ts := &ps.send[path]\n\tps.mu.Lock()\n\ts.ackedSent = s.sent.Load()\n\tps.mu.Unlock()\n\ts.unackedSince.Store(0)\n\tl.evaluatePaths(now)\n',
     '\tps := &l.ps\n\ts := &ps.send[path]\n\ts.ackedSent.Store(s.sent.Load())\n\ts.unackedSince.Store(0)\n\tl.evaluatePaths(now)\n'),
    ('\tl.rmu.Lock()\n\tfor i := range ps.send {\n\t\tif ps.send[i].open {\n\t\t\t// What the way back lost when it was last known stands while it is\n\t\t\t// not: after a pause it is the first reports that would say.\n\t\t\tif lossIn, _, known := l.paths[i].in.Loss(); known {\n\t\t\t\tps.send[i].quiet = quietFor(lossIn, true)\n\t\t\t}\n\t\t}\n\t}\n\tl.rmu.Unlock()\n\tcurrent := *ps.active.Load()\n\tvar cands []candidate\n\tfor i := range ps.send {\n\t\tif !ps.send[i].open {\n\t\t\tcontinue\n\t\t}\n\t\tc := candidate{id: uint8(i), dead: ps.deadLocked(i, now)}\n\t\tc.loss, c.known = l.paths[i].est.Loss()\n\t\tc.n = l.paths[i].est.LossSamples()\n',
     '\tl.rmu.Lock()\n\tfor i := range ps.send {\n\t\tif ps.send[i].open.Load() {\n\t\t\t// What the way back lost when it was last known stands while it is\n\t\t\t// not: after a pause it is the first reports that would say.\n\t\t\tif lossIn, _, known := l.paths[i].in.Loss(); known {\n\t\t\t\tps.send[i].quiet.Store(int64(quietFor(lossIn, true)))\n\t\t\t}\n\t\t}\n\t}\n\tl.rmu.Unlock()\n\tnowNS := now.UnixNano()\n\tcurrent := *ps.active.Load()\n\tvar cands []candidate\n\tfor i := range ps.send {\n\t\tif !ps.send[i].open.Load() {\n\t\t\tcontinue\n\t\t}\n\t\tld := ps.send[i].lastDataSend.Load()\n\t\tc := candidate{id: uint8(i), dead: ps.deadLocked(i, now), hasData: ld != 0 && nowNS-ld < int64(busyFor)}\n\t\tc.loss, c.known = l.paths[i].est.Loss()\n\t\tc.n = l.paths[i].est.LossSamples()\n'),
    ('\t\tc.paired = true\n\t\tfor j := range ps.send {\n\t\t\tif j != i && ps.send[j].open {\n\t\t\t\tc.since[j].loss, c.since[j].n = l.paths[i].est.LossSince(j)\n\t\t\t}\n',
     '\t\tc.paired = true\n\t\tfor j := range ps.send {\n\t\t\tif j != i && ps.send[j].open.Load() {\n\t\t\t\tc.since[j].loss, c.since[j].n = l.paths[i].est.LossSince(j)\n\t\t\t}\n'),
    ('\t}\n\tps.active.Store(&next)\n\tps.steadyLocked(cands, next)\n}\n\n',
     '\t}\n\tps.active.Store(&next)\n\tps.steadyLockedAt(cands, next, now)\n}\n\n'),
    ('\n// deadLocked reports whether a path has been sent on and not heard of: enough\n// datagrams, over long enough, with no report for any of them.\nfunc (ps *pathSet) deadLocked(i int, now time.Time) bool {\n\ts := &ps.send[i]\n\tsince := s.unackedSince.Load()\n\treturn since != 0 && s.sent.Load()-s.ackedSent >= deadPackets && now.UnixNano()-since > int64(max(deadAfter, s.quiet))\n}\n\n',
     '\n// deadLocked reports whether a path has been sent on and not heard of: enough\n// datagrams, over long enough, with no report for any of them. Safe for\n// concurrent lock-free reads via atomic fields.\nfunc (ps *pathSet) deadLocked(i int, now time.Time) bool {\n\ts := &ps.send[i]\n\tsince := s.unackedSince.Load()\n\tif since == 0 {\n\t\treturn false\n\t}\n\tacked := s.ackedSent.Load()\n\tsent := s.sent.Load()\n\tquiet := max(deadAfter, time.Duration(s.quiet.Load()))\n\treturn sent >= acked && sent-acked >= deadPackets && now.UnixNano()-since > int64(quiet)\n}\n\n'),
    ('\n// noteSend counts a datagram sent on a path.\nfunc (ps *pathSet) noteSend(path uint8, now time.Time) {\n\ts := &ps.send[path]\n\ts.sent.Add(1)\n\tn := now.UnixNano()\n\tlast := s.lastSend.Swap(n)\n\tswitch since := s.unackedSince.Load(); {\n',
     '\n// noteSend counts a datagram sent on a path.\nfunc (ps *pathSet) noteSend(path uint8, now time.Time, isData bool) {\n\ts := &ps.send[path]\n\ts.sent.Add(1)\n\tn := now.UnixNano()\n\tif isData {\n\t\ts.lastDataSend.Store(n)\n\t}\n\tlast := s.lastSend.Swap(n)\n\tswitch since := s.unackedSince.Load(); {\n'),
    ('\tnow := time.Now()\n\tl.evaluatePaths(now)\n\tbusy := now.UnixNano()-ps.lastData.Load() < int64(busyFor)\n\tactive := *ps.active.Load()\n\tvar due []uint8\n',
     '\tnow := time.Now()\n\tl.evaluatePaths(now)\n\tlastData := ps.lastData.Load()\n\tbusy := lastData != 0 && now.UnixNano()-lastData < int64(busyFor)\n\tif !busy {\n\t\tif qa := ps.quietAfter.Load(); qa > 0 {\n\t\t\tref := lastData\n\t\t\tif ref == 0 {\n\t\t\t\tref = ps.createdAt\n\t\t\t}\n\t\t\tif now.UnixNano()-ref >= qa {\n\t\t\t\treturn nil\n\t\t\t}\n\t\t}\n\t}\n\tactive := *ps.active.Load()\n\tvar due []uint8\n'),
    ('\tfor i := range ps.send {\n\t\ts := &ps.send[i]\n\t\tif !s.open {\n\t\t\tcontinue\n\t\t}\n',
     '\tfor i := range ps.send {\n\t\ts := &ps.send[i]\n\t\tif !s.open.Load() {\n\t\t\tcontinue\n\t\t}\n'),
    ('\tps.mu.Lock()\n\tfor i := range ps.send {\n\t\tif !ps.send[i].open {\n\t\t\tcontinue\n\t\t}\n',
     '\tps.mu.Lock()\n\tfor i := range ps.send {\n\t\tif !ps.send[i].open.Load() {\n\t\t\tcontinue\n\t\t}\n'),
    ('\tdefer ps.mu.Unlock()\n\tfor i := 1; i < len(ps.send); i++ {\n\t\tif !ps.send[i].open {\n\t\t\tl.resetPathLocked(uint8(i))\n\t\t\tps.send[i].open = true\n\t\t\tps.severalLocked()\n\t\t\tl.acksOn.Store(true)\n',
     '\tdefer ps.mu.Unlock()\n\tfor i := 1; i < len(ps.send); i++ {\n\t\tif !ps.send[i].open.Load() {\n\t\t\tl.resetPathLocked(uint8(i))\n\t\t\tps.send[i].open.Store(true)\n\t\t\tps.severalLocked()\n\t\t\tl.acksOn.Store(true)\n'),
    ('\tps := &l.ps\n\ts := &ps.send[path]\n\ts.judged, s.quiet, s.lastProbe, s.onTrust = false, 0, time.Time{}, false\n\ts.ackedSent = s.sent.Load()\n\ts.unackedSince.Store(0)\n\tl.paths[path].est.Reset()\n',
     '\tps := &l.ps\n\ts := &ps.send[path]\n\ts.judged, s.lastProbe, s.onTrust = false, time.Time{}, false\n\ts.quiet.Store(0)\n\ts.lastDataSend.Store(0)\n\ts.ackedSent.Store(s.sent.Load())\n\ts.unackedSince.Store(0)\n\tl.paths[path].est.Reset()\n'),
    ('\tps.mu.Lock()\n\tl.resetPathLocked(path)\n\tps.send[path].open = false\n\tps.mu.Unlock()\n}\n',
     '\tps.mu.Lock()\n\tl.resetPathLocked(path)\n\tps.send[path].open.Store(false)\n\tps.mu.Unlock()\n}\n'),
])

patch('internal/stream/bbr.go', [
    ('\t\tb.nextRoundAt = delivered\n\t\tb.checkFullPipe(rs)\n\t\tb.checkStartupQueue()\n\t\tb.roundMinRTT = 0\n\t\tf := b.roundFate\n',
     '\t\tb.nextRoundAt = delivered\n\t\tb.checkFullPipe(rs)\n\t\tb.checkStartupQueueOnAck(rs.appLimited, b.roundFate.delivered)\n\t\tb.roundMinRTT = 0\n\t\tf := b.roundFate\n'),
    ('}\n\n// checkStartupQueue ends startup after two rounds in a row whose every round\n// trip shows a queue: the pipe is full, whatever the rate samples still say.\n// Random loss leaves round trips alone, so unlike a loss-based exit this does\n',
     '}\n\n// checkStartupQueueOnAck guards checkStartupQueue against 5G cellular radio\n// idle/DRX scheduling jitter on tiny or application-limited rounds: only a\n// non-app-limited round delivering at least minCwndPackets*mss can declare a\n// standing bottleneck queue.\nfunc (b *bbr) checkStartupQueueOnAck(appLimited bool, roundDelivered float64) {\n\tif b.mode != bbrStartup || b.filled || b.hold || b.minRTT == 0 || b.roundMinRTT == 0 {\n\t\treturn\n\t}\n\tif appLimited || roundDelivered < float64(minCwndPackets*b.mss) {\n\t\tb.inflatedRound = 0\n\t\tb.pacingGain = bbrHighGain\n\t\treturn\n\t}\n\tb.checkStartupQueue()\n}\n\n// checkStartupQueue ends startup after three rounds in a row whose every round\n// trip shows a queue: the pipe is full, whatever the rate samples still say.\n// Random loss leaves round trips alone, so unlike a loss-based exit this does\n'),
    ('\t}\n\tif b.ceiling > 0 && b.bw.get() >= crCeiling*b.ceiling {\n\t\t// Back at the rate this path carried last time: the pipe is as full as\n\t\t// it was then, and going on doubling would only overflow its queue.\n\t\t// ProbeBW goes on looking above it, a quarter at a time.\n\t\tb.filled = true\n\t\treturn\n\t}\n\tif bw := b.bw.get(); bw >= b.fullBw*1.25 {\n',
     '\t}\n\tif b.ceiling > 0 && b.bw.get() >= crCeiling*b.ceiling {\n\t\tif b.bw.get() > 1.15*b.ceiling {\n\t\t\t// Delivery exceeded the remembered ceiling (e.g. a halved /24 or\n\t\t\t// quartered /16 CGNAT prefix memory on a faster link): clear the\n\t\t\t// ceiling so Startup continues exponential probing to the true rate.\n\t\t\tb.ceiling = 0\n\t\t} else {\n\t\t\t// Back at the rate this path carried last time: the pipe is as full as\n\t\t\t// it was then, and going on doubling would only overflow its queue.\n\t\t\t// ProbeBW goes on looking above it, a quarter at a time.\n\t\t\tb.filled = true\n\t\t\treturn\n\t\t}\n\t}\n\tif bw := b.bw.get(); bw >= b.fullBw*1.25 {\n'),
])

patch('internal/stream/resume.go', [
    ('\t\t\treturn\n\t\t}\n\t\tc.cc.jump(cr.hint, c.minRTT)\n\t\tcr.state, cr.until, cr.jumpedAt, cr.outcome = crUnvalidated, now.Add(c.minRTT), now, "jumped"\n\tcase crUnvalidated:\n',
     '\t\t\treturn\n\t\t}\n\t\tif initRate := float64(c.cc.initCwnd) / c.minRTT.Seconds(); crRetreatShare*cr.hint.Bandwidth <= initRate {\n\t\t\tcr.state, cr.outcome = crDone, "not used: remembered rate below initial window"\n\t\t\treturn\n\t\t}\n\t\tc.cc.jump(cr.hint, c.minRTT, now)\n\t\tcr.state, cr.until, cr.jumpedAt, cr.outcome = crUnvalidated, now.Add(c.minRTT), now, "jumped"\n\tcase crUnvalidated:\n'),
    ('\t\tcr.outcome = "retreated"\n\t} else {\n\t\tc.cc.resumeStartup(cr.hint.Bandwidth)\n\t\tcr.outcome = "validated"\n',
     '\t\tcr.outcome = "retreated"\n\t} else {\n\t\t// Soft-gain Startup convergence: pass the remembered bandwidth so BBR\n\t\t// tapers Startup to cssGain/cwndGain=2 near crCeiling*hint without\n\t\t// hard-setting filled=true (allowing halved/quartered CGNAT memories\n\t\t// to continue exponential probing up to the true bottleneck).\n\t\tc.cc.resumeStartup(cr.hint.Bandwidth)\n\t\tcr.outcome = "validated"\n'),
    ('// jump starts the controller at half the remembered rate, its random loss\n// made up for, pacing at that rate (gain 1) for the unvalidated round trip.\nfunc (b *bbr) jump(r Resume, rtt time.Duration) {\n\tb.bw.update(b.round, crRetreatShare*r.Bandwidth)\n\tif b.minRTT == 0 || rtt < b.minRTT {\n\t\tb.minRTT = rtt\n\t}\n\tif r.Loss > 0 && b.fateRuns == 0 {\n',
     '// jump starts the controller at half the remembered rate, its random loss\n// made up for, pacing at that rate (gain 1) for the unvalidated round trip.\nfunc (b *bbr) jump(r Resume, rtt time.Duration, now time.Time) {\n\tb.bw.update(b.round, crRetreatShare*r.Bandwidth)\n\tif b.minRTT == 0 || rtt < b.minRTT {\n\t\tb.minRTT, b.minAt = rtt, now\n\t} else if b.minAt.IsZero() {\n\t\tb.minAt = now\n\t}\n\tif r.Loss > 0 && b.fateRuns == 0 {\n'),
])

patch('internal/stream/conn.go', [
    ("\t// end's windows.)\n\tSendBuffer int\n\t// MaxAckDelay is how long a receiver may hold an acknowledgement back.\n\tMaxAckDelay time.Duration\n",
     "\t// end's windows.)\n\tSendBuffer int\n\t// SendBufferFunc, when set, dynamically computes the per-stream send buffer\n\t// limit from the connection's active stream count (e.g., to stay within low\n\t// GOMEMLIMIT budgets under high concurrency).\n\tSendBufferFunc func(activeStreams int) int\n\t// MaxAckDelay is how long a receiver may hold an acknowledgement back.\n\tMaxAckDelay time.Duration\n"),
    ("\taccept chan *Stream\n\n\tmu      sync.Mutex // guards streams, nextID, closed\n\tstreams map[uint64]*Stream\n\tnextID  uint64\n\tclosed  bool\n\n\t// Everything below belongs to the connection's goroutine.\n",
     "\taccept chan *Stream\n\n\tmu          sync.Mutex // guards streams, nextID, closed\n\tstreams     map[uint64]*Stream\n\tstreamCount atomic.Int32\n\tnextID      uint64\n\tclosed      bool\n\n\t// Everything below belongs to the connection's goroutine.\n"),
    ('func (c *Conn) Done() <-chan struct{} { return c.done }\n\n// Open starts a stream to addr (the far end connects there). Data written to it\n// goes out at once, in the same packet as the request when it is there in time:\n',
     'func (c *Conn) Done() <-chan struct{} { return c.done }\n\nfunc (c *Conn) sendBufferLimit() int {\n\tif c.cfg.SendBufferFunc != nil {\n\t\tif n := c.cfg.SendBufferFunc(int(c.streamCount.Load())); n > 0 {\n\t\t\treturn n\n\t\t}\n\t}\n\treturn c.cfg.SendBuffer\n}\n\n// Open starts a stream to addr (the far end connects there). Data written to it\n// goes out at once, in the same packet as the request when it is there in time:\n'),
    ('\tc.nextID += 2\n\tc.streams[s.id] = s\n\tc.mu.Unlock()\n\tc.signal()\n',
     '\tc.nextID += 2\n\tc.streams[s.id] = s\n\tc.streamCount.Store(int32(len(c.streams)))\n\tc.mu.Unlock()\n\tc.signal()\n'),
    ('\ts := newStream(c, id, "", false)\n\tc.streams[id] = s\n\treturn s\n}\n',
     '\ts := newStream(c, id, "", false)\n\tc.streams[id] = s\n\tc.streamCount.Store(int32(len(c.streams)))\n\treturn s\n}\n'),
    ('\t\t\tc.connConsumedBase += consumed\n\t\t\tdelete(c.streams, id)\n\t\t\tif !s.local {\n\t\t\t\tc.closedPeer[id] = time.Now()\n',
     '\t\t\tc.connConsumedBase += consumed\n\t\t\tdelete(c.streams, id)\n\t\t\tc.streamCount.Store(int32(len(c.streams)))\n\t\t\tif !s.local {\n\t\t\t\tc.closedPeer[id] = time.Now()\n'),
])

patch('internal/stream/stream.go', [
    ('\tdefer s.mu.Unlock()\n\tfor len(p) > 0 {\n\t\tfor s.err == nil && !s.writeClosed && s.sendQ.len() >= s.c.cfg.SendBuffer {\n\t\t\ts.cond.Wait()\n\t\t}\n\t\tif s.err != nil {\n',
     '\tdefer s.mu.Unlock()\n\tfor len(p) > 0 {\n\t\tlimit := s.c.sendBufferLimit()\n\t\tfor s.err == nil && !s.writeClosed && s.sendQ.len() >= limit {\n\t\t\ts.cond.Wait()\n\t\t\tlimit = s.c.sendBufferLimit()\n\t\t}\n\t\tif s.err != nil {\n'),
    ('\t\t\treturn n, net.ErrClosed\n\t\t}\n\t\ttake := s.c.cfg.SendBuffer - s.sendQ.len()\n\t\tif take > len(p) {\n\t\t\ttake = len(p)\n',
     '\t\t\treturn n, net.ErrClosed\n\t\t}\n\t\ttake := limit - s.sendQ.len()\n\t\tif take <= 0 {\n\t\t\tcontinue\n\t\t}\n\t\tif take > len(p) {\n\t\t\ttake = len(p)\n'),
])

patch('relay/config.go', [
    ('\t\treturn fmt.Errorf("relay config: invalid transport %q", c.Transport)\n\t}\n\tif c.Idle < 0 || c.Report < 0 || c.Failover < 0 || c.Autotune < 0 || c.ReorderHold < 0 {\n\t\treturn fmt.Errorf("relay config: durations must not be negative")\n\t}\n\tif c.Workers < 0 || c.Workers > 1024 {\n',
     '\t\treturn fmt.Errorf("relay config: invalid transport %q", c.Transport)\n\t}\n\tif c.Idle < 0 || c.Report < 0 || c.Failover < 0 || c.Autotune < 0 || c.ReorderHold < 0 || c.PortHopInterval < 0 {\n\t\treturn fmt.Errorf("relay config: durations must not be negative")\n\t}\n\tif c.PortHopLo != 0 || c.PortHopHi != 0 {\n\t\tif c.PortHopLo < 1 || c.PortHopHi > 65535 || c.PortHopHi < c.PortHopLo {\n\t\t\treturn fmt.Errorf("relay config: invalid port-hop range %d-%d", c.PortHopLo, c.PortHopHi)\n\t\t}\n\t}\n\tif c.Workers < 0 || c.Workers > 1024 {\n'),
    ('\t\treturn fmt.Errorf("relay config: several paths need the UDP transport, not %q", c.Transport)\n\t}\n\tif c.ObfsPrefix != "" && c.ObfsPrefix != "none" && c.ObfsPrefix != "tls" {\n\t\treturn fmt.Errorf("relay config: invalid obfs prefix %q", c.ObfsPrefix)\n\t}\n',
     '\t\treturn fmt.Errorf("relay config: several paths need the UDP transport, not %q", c.Transport)\n\t}\n\tif c.ObfsPrefix != "" && c.ObfsPrefix != "none" && c.ObfsPrefix != "tls" && c.ObfsPrefix != "quic" && c.ObfsPrefix != "dtls" {\n\t\treturn fmt.Errorf("relay config: invalid obfs prefix %q", c.ObfsPrefix)\n\t}\n'),
])

patch('relay/obfswire.go', [
    ('// obfsMode maps Config.ObfsPrefix to an obfs.Mode.\nfunc (c Config) obfsMode() obfs.Mode {\n\tif c.ObfsPrefix == "tls" {\n\t\treturn obfs.ModeTLS\n\t}\n\treturn obfs.ModePlain\n}\n\n',
     '// obfsMode maps Config.ObfsPrefix to an obfs.Mode.\nfunc (c Config) obfsMode() obfs.Mode {\n\tswitch c.ObfsPrefix {\n\tcase "tls":\n\t\treturn obfs.ModeTLS\n\tcase "quic":\n\t\treturn obfs.ModeQUIC\n\tcase "dtls":\n\t\treturn obfs.ModeDTLS\n\tdefault:\n\t\treturn obfs.ModePlain\n\t}\n}\n\n'),
])

patch('relay/parse.go', [
    ('\treturn fallback\n}\n',
     '\treturn fallback\n}\n\n// ParsePortRange parses an optional UDP port-hopping range "LO-HI" (e.g.\n// "15000-15999"). Empty string returns (0, 0, nil) meaning port hopping is off.\nfunc ParsePortRange(s string) (int, int, error) {\n\ts = strings.TrimSpace(s)\n\tif s == "" || s == "none" || s == "0" {\n\t\treturn 0, 0, nil\n\t}\n\tloS, hiS, ok := strings.Cut(s, "-")\n\tif !ok {\n\t\treturn 0, 0, fmt.Errorf("port-hop %q: want LO-HI (e.g. 15000-15999)", s)\n\t}\n\tlo, err := strconv.Atoi(strings.TrimSpace(loS))\n\tif err != nil {\n\t\treturn 0, 0, fmt.Errorf("port-hop low %q: %w", loS, err)\n\t}\n\thi, err := strconv.Atoi(strings.TrimSpace(hiS))\n\tif err != nil {\n\t\treturn 0, 0, fmt.Errorf("port-hop high %q: %w", hiS, err)\n\t}\n\tif lo < 1 || hi > 65535 || hi < lo {\n\t\treturn 0, 0, fmt.Errorf("port-hop %q: ports must satisfy 1 <= LO <= HI <= 65535", s)\n\t}\n\treturn lo, hi, nil\n}\n'),
])

patch('relay/multiwire.go', [
    ('\nimport (\n\t"net"\n\t"os"\n',
     '\nimport (\n\t"crypto/rand"\n\t"encoding/binary"\n\t"net"\n\t"os"\n'),
    ('\t"github.com/AFK-in-RL/tsubasa/crypto"\n)\n\n// multiWire is several wires to one server used as one: each is a path of the\n',
     '\t"github.com/AFK-in-RL/tsubasa/crypto"\n)\n\n// portHopConfig configures zero-drop background UDP port rotation across\n// multiWire\'s paths. Each hop opens a new UDP socket to a fresh random port in\n// [lo, hi], swaps it atomically into place, and drains the old socket for\n// retiredFor before closing so no in-flight replies are dropped.\ntype portHopConfig struct {\n\tbase     *net.UDPAddr\n\tlo, hi   int\n\tinterval time.Duration\n\tdialPath func(addr *net.UDPAddr) (wireConn, error)\n\tlogf     func(format string, args ...any)\n}\n\nfunc randomPortIn(lo, hi int) int {\n\tif hi <= lo {\n\t\treturn lo\n\t}\n\tvar b [2]byte\n\t_, _ = rand.Read(b[:])\n\treturn lo + int(binary.BigEndian.Uint16(b[:]))%(hi-lo+1)\n}\n\nfunc hopUDPAddr(base *net.UDPAddr, lo, hi int) *net.UDPAddr {\n\tif base == nil || lo <= 0 || hi < lo {\n\t\treturn base\n\t}\n\tcp := *base\n\tcp.Port = randomPortIn(lo, hi)\n\treturn &cp\n}\n\n// multiWire is several wires to one server used as one: each is a path of the\n'),
    ('\t}\n\treturn m\n}\n\n',
     '\t}\n\treturn m\n}\n\nfunc (m *multiWire) startPortHop(hop portHopConfig, nPaths int) {\n\tif hop.lo <= 0 || hop.hi < hop.lo || hop.interval <= 0 || hop.dialPath == nil || nPaths <= 0 {\n\t\treturn\n\t}\n\tgo m.hopLoop(hop, min(nPaths, len(m.paths)))\n}\n\nfunc (m *multiWire) hopLoop(hop portHopConfig, nPaths int) {\n\tnextPath := 0\n\tfor {\n\t\tvar rb [1]byte\n\t\t_, _ = rand.Read(rb[:])\n\t\tfrac := 0.75 + 0.50*float64(rb[0])/255.0\n\t\twait := time.Duration(float64(hop.interval) * frac)\n\t\tif wait < 5*time.Second {\n\t\t\twait = 5 * time.Second\n\t\t}\n\t\tt := time.NewTimer(wait)\n\t\tselect {\n\t\tcase <-m.closed:\n\t\t\tt.Stop()\n\t\t\treturn\n\t\tcase <-t.C:\n\t\t}\n\t\tidx := nextPath % nPaths\n\t\tnextPath++\n\t\tdst := hopUDPAddr(hop.base, hop.lo, hop.hi)\n\t\tnw, err := hop.dialPath(dst)\n\t\tif err != nil {\n\t\t\tcontinue\n\t\t}\n\t\tif m.set(uint8(idx), nw) && hop.logf != nil {\n\t\t\thop.logf("port-hop: path %d -> %s", idx, dst)\n\t\t}\n\t}\n}\n\n'),
])

patch('relay/pathmemory.go', [
    ("\nconst (\n\tpathMemoryLife = time.Hour // a path's rate is not trusted longer than this\n\tpathMemoryMax  = 4096 * 3  // three widths of up to 4096 clients\n)\n\n",
     "\nconst (\n\tpathMemoryLife  = time.Hour // a path's rate is not trusted longer than this\n\tpathMemoryMax   = 4096 * 3  // three widths of up to 4096 clients\n\tpathMemoryMinBw = 512 << 10 // ignore tiny/app-limited samples (<~4.1 Mbps) so stalled exits never poison CGNAT prefixes\n)\n\n"),
    ('// measured the path (startup has seen the pipe full), at every width.\nfunc (s *Server) rememberPath(key *serverKey, a netip.Addr, st rstream.Stats, now time.Time) {\n\tif !st.Filled || st.Bandwidth <= 0 || st.MinRTT <= 0 {\n\t\treturn\n\t}\n',
     '// measured the path (startup has seen the pipe full), at every width.\nfunc (s *Server) rememberPath(key *serverKey, a netip.Addr, st rstream.Stats, now time.Time) {\n\tif !st.Filled || st.Bandwidth < pathMemoryMinBw || st.MinRTT <= 0 {\n\t\treturn\n\t}\n'),
    ('\t\ts.pathMem = make(map[pathKey]pathMemory)\n\t}\n\tfor _, k := range keys {\n\t\tif _, ok := s.pathMem[k]; !ok && len(s.pathMem) >= pathMemoryMax {\n\t\t\tfor old, m := range s.pathMem { // full: drop what is past trusting, or one at random\n\t\t\t\tif now.Sub(m.at) > pathMemoryLife || len(s.pathMem) >= pathMemoryMax {\n',
     '\t\ts.pathMem = make(map[pathKey]pathMemory)\n\t}\n\tfor i, k := range keys {\n\t\tif prev, ok := s.pathMem[k]; ok {\n\t\t\t// On shared CGNAT prefixes (/24, /16, IPv6 /48, /32), never let a\n\t\t\t// slower session overwrite a higher non-expired measurement.\n\t\t\tif i > 0 && now.Sub(prev.at) <= pathMemoryLife && st.Bandwidth < prev.r.Bandwidth {\n\t\t\t\tcontinue\n\t\t\t}\n\t\t} else if len(s.pathMem) >= pathMemoryMax {\n\t\t\tfor old, m := range s.pathMem { // full: drop what is past trusting, or one at random\n\t\t\t\tif now.Sub(m.at) > pathMemoryLife || len(s.pathMem) >= pathMemoryMax {\n'),
])

patch('relay/relay.go', [
    ('\tWorkers    int            // Server: parallel receive workers via SO_REUSEPORT (Linux; <=1 -> single)\n\tAutotune   time.Duration  // Client: sweep CC/FEC configs by scorecard, re-tune this often (0 = off)\n\tObfs       bool           // wrap the wire in the PSK-keyed obfuscation layer (set on both ends)\n\tObfsPrefix string         // obfs prefix: "" / "none" (random) or "tls" (each datagram begins like a TLS record)\n\t// Look is how the wire looks to someone watching it. "": as Obfs says. "quic":\n\t// a session opens as a browser\'s QUIC handshake and every packet after is a\n',
     '\tWorkers    int            // Server: parallel receive workers via SO_REUSEPORT (Linux; <=1 -> single)\n\tAutotune   time.Duration  // Client: sweep CC/FEC configs by scorecard, re-tune this often (0 = off)\n\tObfs            bool   // wrap the wire in the PSK-keyed obfuscation layer (set on both ends)\n\tObfsPrefix      string // obfs prefix: "" / "none" (random), "tls", "quic" (RFC 9000 1-RTT), or "dtls" (DTLS 1.2)\n\tPortHopLo       int    // Client (UDP): optional port-hopping range low bound (0 = off)\n\tPortHopHi       int    // Client (UDP): optional port-hopping range high bound\n\tPortHopInterval time.Duration\n\tTCPMasquerade   string // Server (TCP/TLS): optional HTTP reverse-proxy target URL for non-tsubasa probes\n\t// Look is how the wire looks to someone watching it. "": as Obfs says. "quic":\n\t// a session opens as a browser\'s QUIC handshake and every packet after is a\n'),
    ('\tpathTick        = 10 * time.Millisecond\n\tpathAckInterval = link.ReportEvery // what the link takes a silence against: no longer than that\n)\n\n',
     '\tpathTick        = 10 * time.Millisecond\n\tpathAckInterval = link.ReportEvery // what the link takes a silence against: no longer than that\n\tserverQuietIdle = 5 * time.Second\n)\n\n'),
    ("\tborn       atomic.Uint64 // counts the sessions made, for serverSession.born\n\n\tstreamMu    sync.Mutex\n\tstreamConns map[streamKey]*serverStreams                             // each client's stream connection (Streams)\n\trateOnce    sync.Once                                                // sets rateLine up\n\trateLine    *rateLine                                                // MaxRate's, its stream connections' together\n",
     "\tborn       atomic.Uint64 // counts the sessions made, for serverSession.born\n\n\tstreamMu      sync.Mutex\n\tstreamConns   map[streamKey]*serverStreams                             // each client's stream connection (Streams)\n\tactiveStreams atomic.Int32\n\trateOnce    sync.Once                                                // sets rateLine up\n\trateLine    *rateLine                                                // MaxRate's, its stream connections' together\n"),
    ('\t\t\t}\n\t\tcase link.EventStream:\n\t\t\ts.onStream(ctx, ss, ev)\n\t\t}\n\t}\n',
     '\t\t\t}\n\t\tcase link.EventStream:\n\t\t\ts.onStream(ctx, ss, ev, path)\n\t\t}\n\t}\n'),
    ('\t\treturn\n\t}\n\tl.JudgeOn(cfg.judgeOn)\n\tif cfg.FEC.Enabled {\n',
     '\t\treturn\n\t}\n\tl.SetQuietIdle(serverQuietIdle)\n\tl.JudgeOn(cfg.judgeOn)\n\tif cfg.FEC.Enabled {\n'),
    ('\t\t\t\t}\n\t\t\t}\n\t\t\tif !announced {\n\t\t\t\tannounced = true\n\t\t\t\t_, _ = s.writeTo(ss, ss.link.EncodeFecKeep(s.cfg.FEC.minR(), false), peer)\n',
     '\t\t\t\t}\n\t\t\t}\n\t\t\tif !announced && !ss.link.PQPending() {\n\t\t\t\tannounced = true\n\t\t\t\t_, _ = s.writeTo(ss, ss.link.EncodeFecKeep(s.cfg.FEC.minR(), false), peer)\n'),
    ('\t\t\tadapt.Reset(jittered(s.cfg.FEC.adaptInterval()))\n\t\t\tpeer, _ := ss.snapshot()\n\t\t\tif peer == nil {\n\t\t\t\tcontinue\n\t\t\t}\n',
     '\t\t\tadapt.Reset(jittered(s.cfg.FEC.adaptInterval()))\n\t\t\tpeer, _ := ss.snapshot()\n\t\t\tif peer == nil || ss.link.PQPending() {\n\t\t\t\tcontinue\n\t\t\t}\n'),
    ('\t\twc = fc\n\t} else {\n\t\tudp, derr := cfg.dialUDP(addr)\n\t\tif derr != nil {\n\t\t\treturn nil, nil, derr\n',
     '\t\twc = fc\n\t} else {\n\t\tdialDst := addr\n\t\tif cfg.PortHopLo > 0 && cfg.PortHopHi >= cfg.PortHopLo {\n\t\t\tdialDst = hopUDPAddr(addr, cfg.PortHopLo, cfg.PortHopHi)\n\t\t}\n\t\tudp, derr := cfg.dialUDP(dialDst)\n\t\tif derr != nil {\n\t\t\treturn nil, nil, derr\n'),
    ('\t}\n\t_ = tun.SetReadDeadline(time.Time{})\n\tif n := cfg.paths(); n > 1 {\n\t\t// The session is made; the other paths are sockets of their own to the same\n',
     '\t}\n\t_ = tun.SetReadDeadline(time.Time{})\n\tuseHop := cfg.Transport != "faketcp" && cfg.carry == nil && cfg.PortHopLo > 0 && cfg.PortHopHi >= cfg.PortHopLo\n\tif n := cfg.paths(); n > 1 {\n\t\t// The session is made; the other paths are sockets of their own to the same\n'),
    ('\t\tvar raws []wireConn\n\t\tfor i := 1; i < n; i++ {\n\t\t\tudp, derr := cfg.dialUDP(addr)\n\t\t\tif derr != nil {\n\t\t\t\tfor _, w := range raws {\n',
     '\t\tvar raws []wireConn\n\t\tfor i := 1; i < n; i++ {\n\t\t\tdst := addr\n\t\t\tif useHop {\n\t\t\t\tdst = hopUDPAddr(addr, cfg.PortHopLo, cfg.PortHopHi)\n\t\t\t}\n\t\t\tudp, derr := cfg.dialUDP(dst)\n\t\t\tif derr != nil {\n\t\t\t\tfor _, w := range raws {\n'),
    ('\t\t// add (explore).\n\t\ttun = newMultiWire(tun, nil)\n\t}\n\treturn tun, l, nil\n',
     '\t\t// add (explore).\n\t\ttun = newMultiWire(tun, nil)\n\t}\n\tif mw, ok := tun.(*multiWire); ok && useHop {\n\t\tinterval := cfg.PortHopInterval\n\t\tif interval <= 0 {\n\t\t\tinterval = 120 * time.Second\n\t\t}\n\t\tmw.startPortHop(portHopConfig{\n\t\t\tbase:     addr,\n\t\t\tlo:       cfg.PortHopLo,\n\t\t\thi:       cfg.PortHopHi,\n\t\t\tinterval: interval,\n\t\t\tdialPath: func(dst *net.UDPAddr) (wireConn, error) {\n\t\t\t\tudp, derr := cfg.dialUDP(dst)\n\t\t\t\tif derr != nil {\n\t\t\t\t\treturn nil, derr\n\t\t\t\t}\n\t\t\t\tsetUDPBuffers(udp)\n\t\t\t\treturn wrapWire(udp, cfg, obf), nil\n\t\t\t},\n\t\t\tlogf: cfg.logf,\n\t\t}, cfg.paths())\n\t}\n\treturn tun, l, nil\n'),
])

patch('relay/streams.go', [
    ('\t"net/netip"\n\t"os"\n\t"strings"\n\t"sync"\n',
     '\t"net/netip"\n\t"os"\n\t"runtime/debug"\n\t"strings"\n\t"sync"\n'),
    ("// serverStreams is one client's stream connection on a server.\ntype serverStreams struct {\n\tconn *rstream.Conn\n\tcur  atomic.Pointer[serverSession] // the session the client last sent a stream packet on\n\n\t// Used by the connection's goroutine alone, for SendBatch.\n",
     "// serverStreams is one client's stream connection on a server.\ntype serverStreams struct {\n\tconn     *rstream.Conn\n\tcur      atomic.Pointer[serverSession] // the session the client last sent a stream packet on\n\tlastPath atomic.Uint32                 // the path the client last sent this stream connection's packets on\n\thasPath  atomic.Bool\n\n\t// Used by the connection's goroutine alone, for SendBatch.\n"),
    ("}\n\n// onStream hands a stream packet to its client's stream connection, starting\n// one for a token not seen before.\nfunc (s *Server) onStream(ctx context.Context, ss *serverSession, ev link.Event) {\n\tif !s.cfg.Streams {\n\t\tif up, ok := ss.upstream().(bareUpstream); ok {\n",
     "}\n\n// serverSendBuffer returns the per-stream send buffer budget based on the\n// host's GOMEMLIMIT and total active stream count. Low-RAM VPS nodes (<=256MiB)\n// get 4 MiB for 1-2 streams, 2 MiB for 3-4 streams, and 1 MiB for >=5 streams\n// to prevent OOM under high concurrency; high-RAM nodes get 8 MiB (1-4 streams)\n// and 4 MiB (>=5 streams).\nfunc serverSendBuffer(memLimit int64, activeStreams int) int {\n\tif memLimit > 0 && memLimit <= 256<<20 {\n\t\tswitch {\n\t\tcase activeStreams <= 2:\n\t\t\treturn 4 << 20\n\t\tcase activeStreams <= 4:\n\t\t\treturn 2 << 20\n\t\tdefault:\n\t\t\treturn 1 << 20\n\t\t}\n\t}\n\tif activeStreams <= 4 {\n\t\treturn 8 << 20\n\t}\n\treturn 4 << 20\n}\n\n// onStream hands a stream packet to its client's stream connection, starting\n// one for a token not seen before.\nfunc (s *Server) onStream(ctx context.Context, ss *serverSession, ev link.Event, path uint8) {\n\tif !s.cfg.Streams {\n\t\tif up, ok := ss.upstream().(bareUpstream); ok {\n"),
    ('\ts.streamMu.Unlock()\n\tif st == nil {\n\t\tst = s.newServerStreams(ctx, k, ss, ev.Token)\n\t}\n\tst.cur.Store(ss)\n\tst.conn.Receive(ev.Data)\n}\n',
     '\ts.streamMu.Unlock()\n\tif st == nil {\n\t\tst = s.newServerStreams(ctx, k, ss, ev.Token, path)\n\t}\n\tst.cur.Store(ss)\n\tst.lastPath.Store(uint32(path))\n\tst.hasPath.Store(true)\n\tst.conn.Receive(ev.Data)\n}\n'),
    ('// newServerStreams starts the stream connection for a token not seen before\n// (or returns the one another packet just started).\nfunc (s *Server) newServerStreams(ctx context.Context, k streamKey, ss *serverSession, token uint32) *serverStreams {\n\tvar addr netip.Addr\n\tif peer, _ := ss.snapshot(); peer != nil {\n',
     '// newServerStreams starts the stream connection for a token not seen before\n// (or returns the one another packet just started).\nfunc (s *Server) newServerStreams(ctx context.Context, k streamKey, ss *serverSession, token uint32, path uint8) *serverStreams {\n\tvar addr netip.Addr\n\tif peer, _ := ss.snapshot(); peer != nil {\n'),
    ('\t\tst = &serverStreams{batch: newBatchWriter(s.conn)}\n\t\tst.cur.Store(ss)\n\t\tvar sendBatch func([][]byte) error\n\t\tif st.batch != nil {\n\t\t\tsendBatch = func(pkts [][]byte) error { return s.sendStreamBatch(st, token, pkts) }\n\t\t}\n\t\tst.conn = rstream.New(rstream.Config{\n\t\t\tClient:       false,\n\t\t\tSend:         func(p []byte) error { return s.sendStream(st, token, p) },\n\t\t\tSendBatch:    sendBatch,\n\t\t\tMaxPacket:    func() int { return st.cur.Load().link.MaxStreamPayload() },\n\t\t\tInitialRTT:   ss.link.MinRTT(),\n\t\t\tReserve:      s.streamReserve(st),\n\t\t\tArrived:      func() (uint64, uint64) { return st.cur.Load().link.Arrived() },\n\t\t\tIdleTimeout:  streamIdle,\n\t\t\tTailRepair:   !s.cfg.NoTailRepair,\n\t\t\tStreamWindow: s.cfg.StreamWindow,\n\t\t\tConnWindow:   s.cfg.ConnWindow,\n\t\t\tSendBuffer:   s.cfg.StreamSendBuffer,\n\t\t\tResume:       resume,\n\t\t\tLogf:         s.cfg.logf,\n\t\t})\n\t\ts.streamConns[k] = st\n',
     '\t\tst = &serverStreams{batch: newBatchWriter(s.conn)}\n\t\tst.cur.Store(ss)\n\t\tst.lastPath.Store(uint32(path))\n\t\tst.hasPath.Store(true)\n\t\tvar sendBatch func([][]byte) error\n\t\tif st.batch != nil {\n\t\t\tsendBatch = func(pkts [][]byte) error { return s.sendStreamBatch(st, token, pkts) }\n\t\t}\n\t\tvar sendBufFn func(int) int\n\t\tsendBuf := s.cfg.StreamSendBuffer\n\t\tif sendBuf == 0 {\n\t\t\tmemLimit := debug.SetMemoryLimit(-1)\n\t\t\tsendBufFn = func(connStreams int) int {\n\t\t\t\tn := max(connStreams, int(s.activeStreams.Load()))\n\t\t\t\tif n < 1 {\n\t\t\t\t\tn = 1\n\t\t\t\t}\n\t\t\t\treturn serverSendBuffer(memLimit, n)\n\t\t\t}\n\t\t\tsendBuf = sendBufFn(1)\n\t\t}\n\t\tst.conn = rstream.New(rstream.Config{\n\t\t\tClient:         false,\n\t\t\tSend:           func(p []byte) error { return s.sendStream(st, token, p) },\n\t\t\tSendBatch:      sendBatch,\n\t\t\tMaxPacket:      func() int { return st.cur.Load().link.MaxStreamPayload() },\n\t\t\tInitialRTT:     ss.link.MinRTT(),\n\t\t\tReserve:        s.streamReserve(st),\n\t\t\tArrived:        func() (uint64, uint64) { return st.cur.Load().link.Arrived() },\n\t\t\tIdleTimeout:    streamIdle,\n\t\t\tTailRepair:     !s.cfg.NoTailRepair,\n\t\t\tStreamWindow:   s.cfg.StreamWindow,\n\t\t\tConnWindow:     s.cfg.ConnWindow,\n\t\t\tSendBuffer:     sendBuf,\n\t\t\tSendBufferFunc: sendBufFn,\n\t\t\tResume:         resume,\n\t\t\tLogf:           s.cfg.logf,\n\t\t})\n\t\ts.streamConns[k] = st\n'),
    ('}\n\nfunc (s *Server) sendStream(st *serverStreams, token uint32, p []byte) error {\n\tss := st.cur.Load()\n\tw, err := ss.link.EncodeStream(token, p)\n\tif err != nil {\n\t\treturn err\n',
     '}\n\nfunc encodeServerStream(ss *serverSession, st *serverStreams, token uint32, p []byte) ([]byte, error) {\n\tif st.hasPath.Load() {\n\t\tif path := uint8(st.lastPath.Load()); path == 0 || ss.pathAddr(path) != nil {\n\t\t\treturn ss.link.EncodeStreamOn(path, token, p)\n\t\t}\n\t}\n\treturn ss.link.EncodeStream(token, p)\n}\n\nfunc (s *Server) sendStream(st *serverStreams, token uint32, p []byte) error {\n\tss := st.cur.Load()\n\tw, err := encodeServerStream(ss, st, token, p)\n\tif err != nil {\n\t\treturn err\n'),
    ('\tvar firstErr error\n\tfor _, p := range pkts {\n\t\tw, err := ss.link.EncodeStream(token, p)\n\t\tif err != nil {\n\t\t\tif firstErr == nil {\n',
     '\tvar firstErr error\n\tfor _, p := range pkts {\n\t\tw, err := encodeServerStream(ss, st, token, p)\n\t\tif err != nil {\n\t\t\tif firstErr == nil {\n'),
    ('\t\t\tbreak\n\t\t}\n\t\tgo s.serveStream(ctx, str)\n\t}\n\tst.conn.Close()\n',
     '\t\t\tbreak\n\t\t}\n\t\ts.activeStreams.Add(1)\n\t\tgo func() {\n\t\t\tdefer s.activeStreams.Add(-1)\n\t\t\ts.serveStream(ctx, str)\n\t\t}()\n\t}\n\tst.conn.Close()\n'),
])

patch('relay/stream.go', [
    ('\t"crypto/rand"\n\t"crypto/tls"\n\t"errors"\n\t"fmt"\n\t"net"\n\t"net/netip"\n',
     '\t"crypto/rand"\n\t"crypto/tls"\n\t"encoding/binary"\n\t"errors"\n\t"fmt"\n\t"io"\n\t"net"\n\t"net/netip"\n'),
    ('}\n\nfunc (s *StreamServer) serve(ctx context.Context, conn net.Conn) {\n\tdefer conn.Close()\n\tstopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })\n\tdefer stopCancel()\n',
     '}\n\nfunc tuneStreamConn(conn net.Conn) {\n\traw := conn\n\tif tc, ok := conn.(*tls.Conn); ok {\n\t\traw = tc.NetConn()\n\t}\n\ttc, ok := raw.(*net.TCPConn)\n\tif !ok {\n\t\treturn\n\t}\n\t_ = tc.SetNoDelay(true)\n\t_ = tc.SetKeepAliveConfig(net.KeepAliveConfig{\n\t\tEnable:   true,\n\t\tIdle:     15 * time.Second,\n\t\tInterval: 5 * time.Second,\n\t\tCount:    3,\n\t})\n}\n\n// markIPv4ECN sets the ECN Congestion Experienced (CE = 0b11) codepoint on an\n// ECN-capable IPv4 packet (ECT(0) or ECT(1)) and incrementally updates its\n// RFC 1624 header checksum in-place. Returns true if the packet is ECN-capable.\nfunc markIPv4ECN(pkt []byte) bool {\n\tif len(pkt) < 20 || (pkt[0]>>4) != 4 {\n\t\treturn false\n\t}\n\tecn := pkt[1] & 0x03\n\tif ecn == 0 {\n\t\treturn false\n\t}\n\tif ecn == 3 {\n\t\treturn true\n\t}\n\toldWord := uint16(pkt[0])<<8 | uint16(pkt[1])\n\tpkt[1] |= 0x03\n\tnewWord := uint16(pkt[0])<<8 | uint16(pkt[1])\n\toldSum := binary.BigEndian.Uint16(pkt[10:12])\n\tsum := uint32(^oldSum) + uint32(^oldWord) + uint32(newWord)\n\tfor (sum >> 16) != 0 {\n\t\tsum = (sum & 0xFFFF) + (sum >> 16)\n\t}\n\tbinary.BigEndian.PutUint16(pkt[10:12], ^uint16(sum))\n\treturn true\n}\n\nfunc (s *StreamServer) serve(ctx context.Context, conn net.Conn) {\n\tdefer conn.Close()\n\ttuneStreamConn(conn)\n\tstopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })\n\tdefer stopCancel()\n'),
    ('\tif sc == nil {\n\t\tsc = streamconn.New(conn, maxDatagram)\n\t\t// Handshake. On any failure we just close — a prober gets nothing back,\n\t\t// exactly like the UDP path.\n\t\tn, err := sc.ReadMsg(buf)\n\t\tif err != nil {\n\t\t\treturn\n\t\t}\n\t\tresp, se, k, err := s.keys.accept(s.cfg, buf[:n], -1, conn.RemoteAddr())\n\t\tif err != nil {\n\t\t\tif n, due := s.keys.failed.count(time.Now()); due {\n',
     '\tif sc == nil {\n\t\tsc = streamconn.New(conn, maxDatagram)\n\t\t// Handshake with optional HTTP reverse-proxy masquerade for non-tsubasa probes.\n\t\tvar hdr [2]byte\n\t\tif _, err := io.ReadFull(conn, hdr[:]); err != nil {\n\t\t\treturn\n\t\t}\n\t\tmsgLen := int(binary.BigEndian.Uint16(hdr[:]))\n\t\tif msgLen < 72 || msgLen > 1024 {\n\t\t\tif s.cfg.TCPMasquerade != "" {\n\t\t\t\ts.serveMasquerade(ctx, conn, hdr[:])\n\t\t\t}\n\t\t\treturn\n\t\t}\n\t\tif _, err := io.ReadFull(conn, buf[:msgLen]); err != nil {\n\t\t\treturn\n\t\t}\n\t\tresp, se, k, err := s.keys.accept(s.cfg, buf[:msgLen], -1, conn.RemoteAddr())\n\t\tif err != nil {\n\t\t\tif n, due := s.keys.failed.count(time.Now()); due {\n'),
    ('\t\t\tif resp != nil { // an answer that says why, for a peer that authenticated\n\t\t\t\t_ = sc.WriteMsg(resp)\n\t\t\t}\n\t\t\treturn\n',
     '\t\t\tif resp != nil { // an answer that says why, for a peer that authenticated\n\t\t\t\t_ = sc.WriteMsg(resp)\n\t\t\t\treturn\n\t\t\t}\n\t\t\tif s.cfg.TCPMasquerade != "" {\n\t\t\t\tpre := make([]byte, 2+msgLen)\n\t\t\t\tcopy(pre[:2], hdr[:])\n\t\t\t\tcopy(pre[2:], buf[:msgLen])\n\t\t\t\ts.serveMasquerade(ctx, conn, pre)\n\t\t\t}\n\t\t\treturn\n'),
    ("\t// Match the middle relay's bounded datagram queue: a slow stream must not\n\t// block the single TUN reader shared by every UDP and stream client.\n\treplies := make(chan []byte, 256)\n\tdone, writerDone := make(chan struct{}), make(chan struct{})\n\tpulse := startStreamPulse(s.beat, done, l, sc, func(time.Duration) { _ = sc.Close() })\n\tdefer func() {\n\t\tclose(done)\n",
     '\t// Match the middle relay\'s bounded datagram queue: a slow stream must not\n\t// block the single TUN reader shared by every UDP and stream client.\n\tconst (\n\t\thubReplyQueueCap  = 1024\n\t\thubWriteBatchMax  = 48\n\t\thubWriteBatchByte = 60 * 1024\n\t\thubECNMarkStart   = 128\n\t\thubEarlyDropStart = 256\n\t)\n\treplies := make(chan []byte, hubReplyQueueCap)\n\tdone, writerDone := make(chan struct{}), make(chan struct{})\n\ts.cfg.logf("stream session %d up from %v", l.ID(), sc.RemoteAddr())\n\tpulse := startStreamPulse(s.beat, done, l, sc, func(silent time.Duration) {\n\t\ts.cfg.logf("stream session %d silent for %v, closing", l.ID(), silent.Round(time.Millisecond))\n\t\t_ = sc.Close()\n\t})\n\tdefer func() {\n\t\tclose(done)\n'),
    ('\t\t<-writerDone\n\t\tpulse.wait()\n\t}()\n\tgo func() {\n\t\tdefer close(writerDone)\n\t\tfor {\n\t\t\tselect {\n',
     '\t\t<-writerDone\n\t\tpulse.wait()\n\t\ts.cfg.logf("stream session %d closed (%v)", l.ID(), sc.RemoteAddr())\n\t}()\n\tgo func() {\n\t\tdefer close(writerDone)\n\t\tbatch := make([][]byte, 0, hubWriteBatchMax)\n\t\tvar lastDeadline time.Time\n\t\tfor {\n\t\t\tselect {\n'),
    ('\t\t\t\treturn\n\t\t\tcase reply := <-replies:\n\t\t\t\twires, err := l.Encode(reply)\n\t\t\t\tif err != nil {\n\t\t\t\t\tcontinue\n\t\t\t\t}\n\t\t\t\tif err := sc.SetWriteDeadline(time.Now().Add(s.cfg.idle())); err != nil {\n\t\t\t\t\t_ = sc.Close()\n\t\t\t\t\treturn\n\t\t\t\t}\n\t\t\t\tfor _, w := range wires {\n\t\t\t\t\tif err := sc.WriteMsg(w); err != nil {\n\t\t\t\t\t\t_ = sc.Close()\n\t\t\t\t\t\treturn\n\t\t\t\t\t}\n',
     '\t\t\t\treturn\n\t\t\tcase reply := <-replies:\n\t\t\t\tbatch = batch[:0]\n\t\t\t\tbatchBytes := 0\n\t\t\t\tif wires, err := l.Encode(reply); err == nil {\n\t\t\t\t\tfor _, w := range wires {\n\t\t\t\t\t\tbatch = append(batch, w)\n\t\t\t\t\t\tbatchBytes += 2 + len(w)\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\tdrain:\n\t\t\t\tfor len(batch) < hubWriteBatchMax && batchBytes < hubWriteBatchByte {\n\t\t\t\t\tselect {\n\t\t\t\t\tcase <-done:\n\t\t\t\t\t\treturn\n\t\t\t\t\tcase more := <-replies:\n\t\t\t\t\t\tif wires, err := l.Encode(more); err == nil {\n\t\t\t\t\t\t\tfor _, w := range wires {\n\t\t\t\t\t\t\t\tbatch = append(batch, w)\n\t\t\t\t\t\t\t\tbatchBytes += 2 + len(w)\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t}\n\t\t\t\t\tdefault:\n\t\t\t\t\t\tbreak drain\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t\tif len(batch) == 0 {\n\t\t\t\t\tcontinue\n\t\t\t\t}\n\t\t\t\tnow := time.Now()\n\t\t\t\tif now.Sub(lastDeadline) >= time.Second {\n\t\t\t\t\tif err := sc.SetWriteDeadline(now.Add(s.cfg.idle())); err != nil {\n\t\t\t\t\t\t_ = sc.Close()\n\t\t\t\t\t\treturn\n\t\t\t\t\t}\n\t\t\t\t\tlastDeadline = now\n\t\t\t\t}\n\t\t\t\tif err := sc.WriteMsgs(batch); err != nil {\n\t\t\t\t\ts.cfg.logf("stream session %d write error: %v", l.ID(), err)\n\t\t\t\t\t_ = sc.Close()\n\t\t\t\t\treturn\n\t\t\t\t}\n\t\t\t\tclear(batch)\n\t\t\t}\n\t\t}\n\t}()\n\tvar aqmSeq uint32\n\tdeliver := func(reply []byte) {\n\t\tif len(reply) > 100 {\n\t\t\tqlen := len(replies)\n\t\t\tif qlen >= hubECNMarkStart {\n\t\t\t\taqmSeq++\n\t\t\t\tif !markIPv4ECN(reply) && qlen >= hubEarlyDropStart {\n\t\t\t\t\tvar stride uint32 = 32\n\t\t\t\t\tif qlen >= 768 {\n\t\t\t\t\t\tstride = 4\n\t\t\t\t\t} else if qlen >= 512 {\n\t\t\t\t\t\tstride = 8\n\t\t\t\t\t} else if qlen >= 384 {\n\t\t\t\t\t\tstride = 16\n\t\t\t\t\t}\n\t\t\t\t\tif aqmSeq%stride == 0 {\n\t\t\t\t\t\treturn\n\t\t\t\t\t}\n'),
    ('\t\t\t}\n\t\t}\n\t}()\n\tdeliver := func(reply []byte) {\n\t\tselect {\n\t\tcase <-done:\n',
     '\t\t\t}\n\t\t}\n\t\tselect {\n\t\tcase <-done:\n'),
])

patch('cmd/tsubasa-tun/main.go', [
    ('\tlookName := flag.String("look-name", "", "client: "+"with -look quic: the server name the handshake asks for, the name of the site the server\'s -look-site is")\n\tlookSite := flag.String("look-site", "", "server: "+"with -look quic: the real site, host:port (UDP, as for HTTP/3), that flights which are not handshakes of this build are carried to, so that whoever probes the port talks to that site; it is sent at most three times what it sent. Over fake-TCP the same host:port over TCP, where a stranger\'s connection, its SYN not a client\'s, is carried. Empty: such flights get no answer, and a stranger\'s SYN none")\n\tobfsPrefix := flag.String("obfs-prefix", "none", "obfs prefix for this node\'s egress: none|tls (the peer decodes either, so it need NOT match)")\n\tpaths := flag.Int("paths", 1, "client: sockets to open to the server, each a path of the one session with a source port of its own. Routers send different source ports over different links, which lose differently: each end measures every path and sends on those that lose least. 1 = one path. UDP transport only")\n\treorder := flag.Bool("reorder", true, "resequence the received inner stream so path reordering doesn\'t make the inner TCP false-retransmit (each end, for what it receives; in-order traffic is unaffected)")\n',
     '\tlookName := flag.String("look-name", "", "client: "+"with -look quic: the server name the handshake asks for, the name of the site the server\'s -look-site is")\n\tlookSite := flag.String("look-site", "", "server: "+"with -look quic: the real site, host:port (UDP, as for HTTP/3), that flights which are not handshakes of this build are carried to, so that whoever probes the port talks to that site; it is sent at most three times what it sent. Over fake-TCP the same host:port over TCP, where a stranger\'s connection, its SYN not a client\'s, is carried. Empty: such flights get no answer, and a stranger\'s SYN none")\n\tobfsPrefix := flag.String("obfs-prefix", "none", "obfs prefix for this node\'s egress: none|tls|quic|dtls (the peer decodes any, so it need NOT match)")\n\tportHop := flag.String("port-hop", "", "client (UDP): optional destination port-hopping range LO-HI (e.g. 15000-15999)")\n\tportHopInterval := flag.Duration("port-hop-interval", 120*time.Second, "client (UDP): average interval between port hops")\n\tpaths := flag.Int("paths", 1, "client: sockets to open to the server, each a path of the one session with a source port of its own. Routers send different source ports over different links, which lose differently: each end measures every path and sends on those that lose least. 1 = one path. UDP transport only")\n\treorder := flag.Bool("reorder", true, "resequence the received inner stream so path reordering doesn\'t make the inner TCP false-retransmit (each end, for what it receives; in-order traffic is unaffected)")\n'),
    ('\ttcpCert := flag.String("tcp-cert", "", "server: PEM certificate for the TCP listener (with -tcp-key enables TLS; omit for plain TCP)")\n\ttcpKey := flag.String("tcp-key", "", "server: PEM private key for the TCP listener")\n\troutes := flag.String("routes", "", "client: route these CIDRs through the tunnel, comma-separated (auto-reverted; \'0.0.0.0/0\' = full tunnel, pins the server IPs via the old gateway first)")\n\tpassword := flag.String("password", "", "PSK password (prefer TSUBASA_PASSWORD env)")\n',
     '\ttcpCert := flag.String("tcp-cert", "", "server: PEM certificate for the TCP listener (with -tcp-key enables TLS; omit for plain TCP)")\n\ttcpKey := flag.String("tcp-key", "", "server: PEM private key for the TCP listener")\n\ttcpMasquerade := flag.String("tcp-masquerade", "", "server: reverse-proxy non-tsubasa TCP/TLS probes to this URL (e.g. https://news.ycombinator.com/)")\n\troutes := flag.String("routes", "", "client: route these CIDRs through the tunnel, comma-separated (auto-reverted; \'0.0.0.0/0\' = full tunnel, pins the server IPs via the old gateway first)")\n\tpassword := flag.String("password", "", "PSK password (prefer TSUBASA_PASSWORD env)")\n'),
    ('\t\tlog.Fatalf("tsubasa-tun: %v", err)\n\t}\n\n\tvar psk []byte\n',
     '\t\tlog.Fatalf("tsubasa-tun: %v", err)\n\t}\n\thopLo, hopHi, err := relay.ParsePortRange(*portHop)\n\tif err != nil {\n\t\tlog.Fatalf("tsubasa-tun: %v", err)\n\t}\n\n\tvar psk []byte\n'),
    ('\t\tCC:  *ccOn, Measure: *report > 0 || *ccOn || *autotune > 0, Report: *report,\n\t\tAutotune: *autotune, Obfs: *obfsOn, ObfsPrefix: *obfsPrefix, Look: *look,\n\t\tReorder: *reorder, ReorderHold: *reorderHold, Transport: *transport, Idle: *idle,\n\t}\n',
     '\t\tCC:  *ccOn, Measure: *report > 0 || *ccOn || *autotune > 0, Report: *report,\n\t\tAutotune: *autotune, Obfs: *obfsOn, ObfsPrefix: *obfsPrefix, Look: *look,\n\t\tPortHopLo: hopLo, PortHopHi: hopHi, PortHopInterval: *portHopInterval,\n\t\tTCPMasquerade: *tcpMasquerade,\n\t\tReorder: *reorder, ReorderHold: *reorderHold, Transport: *transport, Idle: *idle,\n\t}\n'),
    ('\t\tvar tcpLn net.Listener\n\t\tif opts.tcpCert != "" {\n\t\t\tcertPEM, readErr := os.ReadFile(opts.tcpCert)\n\t\t\tif readErr != nil {\n\t\t\t\treturn fmt.Errorf("read TCP certificate: %w", readErr)\n\t\t\t}\n\t\t\tkeyPEM, readErr := os.ReadFile(opts.tcpKey)\n\t\t\tif readErr != nil {\n\t\t\t\treturn fmt.Errorf("read TCP key: %w", readErr)\n\t\t\t}\n\t\t\ttlsConf, tlsErr := streamconn.ServerTLSConfig(certPEM, keyPEM)\n\t\t\tif tlsErr != nil {\n\t\t\t\treturn fmt.Errorf("TCP TLS: %w", tlsErr)\n',
     '\t\tvar tcpLn net.Listener\n\t\tif opts.tcpCert != "" {\n\t\t\ttlsConf, tlsErr := streamconn.ServerTLSConfigFiles(opts.tcpCert, opts.tcpKey)\n\t\t\tif tlsErr != nil {\n\t\t\t\treturn fmt.Errorf("TCP TLS: %w", tlsErr)\n'),
    ('\t\t}\n\t\tdefer tcpLn.Close()\n\t\tlog.Printf("tsubasa-tun dual server: UDP %s + TCP %s (tls=%v) | %s -> kernel | gateway=%v",\n\t\t\topts.listen, opts.tcpListen, opts.tcpCert != "", dev.Name(), opts.gateway)\n\t\treturn relay.RunDualTunServer(ctx, udpConn, tcpLn, dev, cfg)\n\t}\n',
     '\t\t}\n\t\tdefer tcpLn.Close()\n\t\tlog.Printf("tsubasa-tun dual server: UDP %s + TCP %s (tls=%v masquerade=%q) | %s -> kernel | gateway=%v",\n\t\t\topts.listen, opts.tcpListen, opts.tcpCert != "", cfg.TCPMasquerade, dev.Name(), opts.gateway)\n\t\treturn relay.RunDualTunServer(ctx, udpConn, tcpLn, dev, cfg)\n\t}\n'),
])

patch('cmd/tsubasa-tun/modeflags.go', [
    ('// peer measures by) are not here, so they draw no warning.\nvar (\n\tclientOnlyFlags = []string{"server", "calibrate", "pmtu", "paths", "keepalive", "hop", "metrics", "routes", "look-name", "via", "via-password"}\n\tserverOnlyFlags = []string{"listen", "streams", "tail-repair", "gateway", "multi", "tcp-listen", "tcp-cert", "tcp-key", "idle", "look-site", "carry-listen", "carry-password", "max-rate"}\n)\n\n',
     '// peer measures by) are not here, so they draw no warning.\nvar (\n\tclientOnlyFlags = []string{"server", "calibrate", "pmtu", "paths", "keepalive", "hop", "port-hop", "port-hop-interval", "metrics", "routes", "look-name", "via", "via-password"}\n\tserverOnlyFlags = []string{"listen", "streams", "tail-repair", "gateway", "multi", "tcp-listen", "tcp-cert", "tcp-key", "tcp-masquerade", "idle", "look-site", "carry-listen", "carry-password", "max-rate"}\n)\n\n'),
])

print("Yamabiko 1.3.0-yamabiko (rc.3) patches applied cleanly.")
PY

    # 低内存 VPS 编译保护 (避免 512M 内存机编译 OOM)
    local ram_mb swap_mb build_env=()
    ram_mb="$(get_ram_mb)"
    swap_mb="$(get_swap_mb)"
    if (( ram_mb < 1024 )); then
        info "检测到低内存环境 (${ram_mb} MiB RAM, ${swap_mb} MiB Swap)，启用低内存编译模式..."
        build_env+=(GOMAXPROCS=1 GOGC=50)
        if (( ram_mb + swap_mb < 1024 )); then
            TEMP_SWAP_FILE="/tmp/.tsubasa-build-swap.$$"
            if (fallocate -l 768M "${TEMP_SWAP_FILE}" 2>/dev/null || dd if=/dev/zero of="${TEMP_SWAP_FILE}" bs=1M count=768 status=none) \
               && chmod 600 "${TEMP_SWAP_FILE}" \
               && mkswap "${TEMP_SWAP_FILE}" >/dev/null 2>&1 \
               && swapon "${TEMP_SWAP_FILE}" 2>/dev/null; then
                info "已临时挂载 768 MiB 编译交换空间 (编译结束后自动释放)"
            else
                rm -f "${TEMP_SWAP_FILE}" 2>/dev/null || true
                TEMP_SWAP_FILE=""
            fi
        fi
    fi

    info "开始编译 tsubasa-tun (${BUILD_VERSION})..."
    (
        cd "${BUILD_TMP_DIR}/src"
        env ${build_env[@]+"${build_env[@]}"} CGO_ENABLED=0 GOTOOLCHAIN=auto \
            go build -trimpath \
            -ldflags "-s -w -X github.com/AFK-in-RL/tsubasa/version.Version=${BUILD_VERSION}" \
            -o "${BUILD_TMP_DIR}/tsubasa-tun" ./cmd/tsubasa-tun
    )

    if [[ -f "${BIN_PATH}" ]]; then
        cp -a "${BIN_PATH}" "${BIN_PATH}.bak"
    fi
    install -m 0755 "${BUILD_TMP_DIR}/tsubasa-tun" "${BIN_PATH}"
    ok "编译并安装完成: $("${BIN_PATH}" -version)"
}

# ---------- 4. 内核网络调优 (不降级现有高参数) ----------
configure_sysctl() {
    info "优化内核网络参数 (IP 转发 / BBR / fq / 64MB UDP 缓冲 / conntrack)..."
    modprobe nf_conntrack 2>/dev/null || true
    local cur_rmem cur_wmem cur_rdef cur_wdef cur_backlog cur_conntrack
    local target_max=67108864 target_def=1048576 target_backlog=16384 target_conntrack=32768
    cur_rmem="$(sysctl -n net.core.rmem_max 2>/dev/null || echo 0)"
    cur_wmem="$(sysctl -n net.core.wmem_max 2>/dev/null || echo 0)"
    cur_rdef="$(sysctl -n net.core.rmem_default 2>/dev/null || echo 0)"
    cur_wdef="$(sysctl -n net.core.wmem_default 2>/dev/null || echo 0)"
    cur_backlog="$(sysctl -n net.core.netdev_max_backlog 2>/dev/null || echo 0)"
    cur_conntrack="$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo "")"

    {
        echo "# Managed by yamabiko-node-install.sh"
        echo "net.ipv4.ip_forward = 1"

        modprobe tcp_bbr 2>/dev/null || true
        if sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
            echo "net.core.default_qdisc = fq"
            echo "net.ipv4.tcp_congestion_control = bbr"
        fi

        if (( cur_rmem < target_max )); then echo "net.core.rmem_max = ${target_max}"; fi
        if (( cur_wmem < target_max )); then echo "net.core.wmem_max = ${target_max}"; fi
        if (( cur_rdef < target_def )); then echo "net.core.rmem_default = ${target_def}"; fi
        if (( cur_wdef < target_def )); then echo "net.core.wmem_default = ${target_def}"; fi
        if (( cur_backlog < target_backlog )); then echo "net.core.netdev_max_backlog = ${target_backlog}"; fi
        if [[ "${cur_conntrack}" =~ ^[0-9]+$ ]] && (( cur_conntrack < target_conntrack )); then
            echo "net.netfilter.nf_conntrack_max = ${target_conntrack}"
        fi
    } > "${SYSCTL_FILE}"

    sysctl -p "${SYSCTL_FILE}" >/dev/null 2>&1 || warn "部分 sysctl 参数受宿主机内核限制未生效，已跳过"

    # 将当前公网网卡运行中的 qdisc 切换为 fq（确保 BBR 精确 pacing 立即生效，无需重启网卡）
    if [[ -n "${WAN_IF}" ]] && command -v tc >/dev/null 2>&1 && sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
        tc qdisc replace dev "${WAN_IF}" root fq 2>/dev/null || true
    fi

    local cur_qdisc="?"
    if [[ -n "${WAN_IF}" ]] && command -v tc >/dev/null 2>&1; then
        cur_qdisc="$(tc qdisc show dev "${WAN_IF}" 2>/dev/null | awk 'NR==1 {print $2}' || echo '?')"
    fi
    ok "内核参数就绪 (ip_forward=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo '?'), cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo '?'), qdisc=${cur_qdisc}, rmem_max=$(sysctl -n net.core.rmem_max 2>/dev/null || echo '?'), backlog=$(sysctl -n net.core.netdev_max_backlog 2>/dev/null || echo '?'), conntrack=$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo 'n/a'))"
}

# ---------- 5. 配置 TLS 证书 (自定义证书 / Let's Encrypt / 默认自签 ECDSA P-256) ----------
setup_tls_cert() {
    if [[ -n "${CERT_PATH}" && -n "${KEY_PATH}" ]]; then
        SELF_SIGNED_CERT="0"
        ok "复用已有 TLS 证书: ${CERT_PATH}"
        return
    fi

    if [[ -n "${DOMAIN}" ]]; then
        local le_cert="/etc/letsencrypt/live/${DOMAIN}/fullchain.pem"
        local le_key="/etc/letsencrypt/live/${DOMAIN}/privkey.pem"

        if [[ -f "${le_cert}" && -f "${le_key}" ]]; then
            ok "检测到域名 ${DOMAIN} 已有 Let's Encrypt 证书，直接复用"
        else
            info "通过 Certbot 为 ${DOMAIN} 申请 TLS 证书 (需要 TCP 80 端口空闲且 DNS A 记录已生效)..."
            if ss -H -tlnp 2>/dev/null | awk '{print $4}' | grep -qE '(:|\.)80$'; then
                warn "检测到 TCP 80 端口当前已被占用，若 Certbot standalone 签发失败，请改用 --cert/--key 复用现有证书"
            fi
            certbot certonly --standalone -d "${DOMAIN}" \
                --non-interactive --agree-tos --register-unsafely-without-email
            ok "证书签发成功: ${le_cert}"
        fi

        CERT_PATH="${le_cert}"
        KEY_PATH="${le_key}"
        SELF_SIGNED_CERT="0"

        mkdir -p "$(dirname "${CERTBOT_HOOK}")"
        cat > "${CERTBOT_HOOK}" <<'EOF'
#!/usr/bin/env bash
systemctl restart tsubasa-tun.service 2>/dev/null || true
EOF
        chmod 0755 "${CERTBOT_HOOK}"
        return
    fi

    # 默认：自动生成自签 ECDSA P-256 证书，开箱启用 UDP + TCP/TLS 双栈自动回落
    mkdir -p "${TLS_DIR}"
    chmod 0755 "${TLS_DIR}"
    if [[ -s "${DEFAULT_TLS_CERT}" && -s "${DEFAULT_TLS_KEY}" ]]; then
        ok "检测到已有自签 TLS 证书，直接复用: ${DEFAULT_TLS_CERT}"
    else
        info "未指定 --domain/--cert，自动生成自签 ECDSA P-256 证书以启用 UDP + TCP/TLS 双栈回落..."
        if ! openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
            -sha256 -nodes -days 3650 \
            -subj "/CN=cdn.cloudflare.net" \
            -keyout "${DEFAULT_TLS_KEY}" \
            -out "${DEFAULT_TLS_CERT}" >/dev/null 2>&1; then
            openssl ecparam -name prime256v1 -genkey -noout -out "${DEFAULT_TLS_KEY}"
            openssl req -new -x509 -sha256 -key "${DEFAULT_TLS_KEY}" \
                -out "${DEFAULT_TLS_CERT}" -days 3650 -subj "/CN=cdn.cloudflare.net" >/dev/null 2>&1
        fi
        chmod 0644 "${DEFAULT_TLS_CERT}"
        chmod 0600 "${DEFAULT_TLS_KEY}"
        ok "自签 ECDSA P-256 证书已生成: ${DEFAULT_TLS_CERT}"
    fi
    CERT_PATH="${DEFAULT_TLS_CERT}"
    KEY_PATH="${DEFAULT_TLS_KEY}"
    SELF_SIGNED_CERT="1"
}

# ---------- 6. 检查端口冲突 ----------
check_port_conflicts() {
    if ss -H -ulnp 2>/dev/null | grep -E "(:|\])${PORT}[[:space:]]" | grep -vq "tsubasa-tun"; then
        warn "UDP :${PORT} 似乎已被其他进程监听，请确认是否存在冲突 (可用 --port 修改)"
    fi
    if ss -H -tlnp 2>/dev/null | grep -E "(:|\])${TCP_PORT}[[:space:]]" | grep -vq "tsubasa-tun"; then
        warn "TCP :${TCP_PORT} 似乎已被其他进程监听，请确认是否存在冲突 (可用 --tcp-port 修改)"
    fi
}

# ---------- 7. 写入配置与 systemd 服务 ----------
configure_services() {
    mkdir -p "${CONF_DIR}"

    # 密钥决策：优先 --psk -> 已有密钥 (除非 --reset-psk) -> 随机生成 32 位
    local psk=""
    if [[ -n "${CUSTOM_PSK}" ]]; then
        psk="${CUSTOM_PSK}"
    elif [[ "${RESET_PSK}" != "1" && -f "${ENV_FILE}" ]]; then
        psk="$(read_env_var TSUBASA_PASSWORD)"
        if [[ -n "${psk}" ]]; then
            info "保留已有连接密钥 (如需更换请传 --reset-psk 或 --psk)"
        fi
    fi
    if [[ -z "${psk}" ]]; then
        psk="$(python3 -c 'import secrets, string; a = string.ascii_letters + string.digits; print("".join(secrets.choice(a) for _ in range(32)))')"
    fi

    # 节点备注名决策
    local final_name="${NODE_NAME}"
    if [[ -z "${final_name}" && -f "${ENV_FILE}" ]]; then
        final_name="$(read_env_var YAMABIKO_NODE_NAME)"
    fi
    if [[ -z "${final_name}" ]]; then
        final_name="$(detect_default_node_name)"
    fi
    final_name="$(sanitize_name "${final_name}")"

    # 组装服务端启动参数 (默认同时启用 UDP + TCP/TLS 双栈与 HTTP 主动探测伪装)
    local flags="-mode server -listen :${PORT} -tcp-listen :${TCP_PORT} -tcp-cert ${CERT_PATH} -tcp-key ${KEY_PATH}"
    if [[ -n "${TCP_MASQUERADE}" ]] && ("${BIN_PATH}" -h 2>&1 || true) | grep -q -- '-tcp-masquerade'; then
        flags="${flags} -tcp-masquerade ${TCP_MASQUERADE}"
    fi
    flags="${flags} -tun-addr ${TUN_ADDR} -gateway -multi -streams -fec -obfs -obfs-prefix quic"

    # 自签证书保持 SNI 为空，客户端回落 TCP/TLS 时自动协商免 CA 校验 TLS (内层仍由 X25519+PSK 强认证)；
    # 仅使用 --domain 或自定义 --cert 时写入真实 SNI。
    local sni_val=""
    if [[ "${SELF_SIGNED_CERT}" != "1" ]]; then
        sni_val="${DOMAIN}"
        if [[ -z "${sni_val}" && -n "${CERT_PATH}" ]]; then
            sni_val="$(openssl x509 -in "${CERT_PATH}" -noout -subject 2>/dev/null | sed -n 's/.*CN[[:space:]]*=[[:space:]]*\([^,/]*\).*/\1/p' | tr -d '[:space:]' || true)"
        fi
    fi

    # 按主机内存自动配置 GOMEMLIMIT + GOGC，防止 512 MiB 等小内存 VPS 在多流测速时 OOM
    local ram_mb gomem="768MiB" gogc="50"
    ram_mb="$(get_ram_mb)"
    if (( ram_mb <= 600 )); then
        gomem="180MiB"
    elif (( ram_mb <= 1200 )); then
        gomem="400MiB"
    fi

    local hop_meta="off"
    if [[ "${ENABLE_HOP}" == "1" ]]; then
        hop_meta="${HOP_RANGE}"
    fi

    {
        echo "TSUBASA_PASSWORD=${psk}"
        echo "GOMEMLIMIT=${gomem}"
        echo "GOGC=${gogc}"
        echo "TSUBASA_FLAGS=${flags}"
        echo "YAMABIKO_PORT=${PORT}"
        echo "YAMABIKO_TCP_PORT=${TCP_PORT}"
        echo "YAMABIKO_HOP=${hop_meta}"
        echo "YAMABIKO_SNI=${sni_val}"
        echo "YAMABIKO_NODE_NAME=${final_name}"
    } > "${ENV_FILE}"
    chmod 0600 "${ENV_FILE}"

    cat > "${TUN_SERVICE}" <<'EOF'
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
    systemctl enable tsubasa-tun.service >/dev/null
    systemctl restart tsubasa-tun.service

    # 端口跳跃服务 (优先使用 table inet 支持 IPv4+IPv6 双栈，旧内核自动回落 ip+ip6/ip)
    if [[ "${ENABLE_HOP}" == "1" ]]; then
        cat > "${HOP_NFT_FILE}" <<EOF
table inet tsubasa_hop {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "${WAN_IF}" udp dport ${HOP_RANGE} counter redirect to :${PORT}
    }
}
EOF
        if ! nft -c -f "${HOP_NFT_FILE}" >/dev/null 2>&1; then
            cat > "${HOP_NFT_FILE}" <<EOF
table ip tsubasa_hop {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "${WAN_IF}" udp dport ${HOP_RANGE} counter redirect to :${PORT}
    }
}
table ip6 tsubasa_hop {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "${WAN_IF}" udp dport ${HOP_RANGE} counter redirect to :${PORT}
    }
}
EOF
            if ! nft -c -f "${HOP_NFT_FILE}" >/dev/null 2>&1; then
                cat > "${HOP_NFT_FILE}" <<EOF
table ip tsubasa_hop {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "${WAN_IF}" udp dport ${HOP_RANGE} counter redirect to :${PORT}
    }
}
EOF
                nft -c -f "${HOP_NFT_FILE}" || die "nft 端口跳跃规则校验失败，请检查 ${HOP_NFT_FILE}"
            fi
        fi

        cat > "${HOP_SERVICE}" <<EOF
[Unit]
Description=Tsubasa UDP Port Hopping (${HOP_RANGE} -> ${PORT})
After=network-online.target tsubasa-tun.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'nft delete table inet tsubasa_hop 2>/dev/null || true; nft delete table ip tsubasa_hop 2>/dev/null || true; nft delete table ip6 tsubasa_hop 2>/dev/null || true; nft -f /etc/tsubasa/porthop.nft'
ExecStop=/bin/sh -c 'nft delete table inet tsubasa_hop 2>/dev/null || true; nft delete table ip tsubasa_hop 2>/dev/null || true; nft delete table ip6 tsubasa_hop 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable tsubasa-porthop.service >/dev/null
        systemctl restart tsubasa-porthop.service
    else
        if systemctl list-unit-files tsubasa-porthop.service >/dev/null 2>&1; then
            systemctl disable --now tsubasa-porthop.service 2>/dev/null || true
        fi
        rm -f "${HOP_SERVICE}" "${HOP_NFT_FILE}"
        nft delete table inet tsubasa_hop 2>/dev/null || true
        nft delete table ip tsubasa_hop 2>/dev/null || true
        nft delete table ip6 tsubasa_hop 2>/dev/null || true
        systemctl daemon-reload
    fi
}

# ---------- 8. 自动放行本机已启用的防火墙 (不主动开启未启用防火墙) ----------
iptables_allow_rule() {
    local bin="$1"
    shift
    if ! "${bin}" -C INPUT "$@" >/dev/null 2>&1; then
        "${bin}" -I INPUT 1 "$@" >/dev/null 2>&1 || true
    fi
}

configure_firewall() {
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        info "检测到 UFW 防火墙已启用，放行节点 UDP/TCP 端口..."
        if [[ "${ENABLE_HOP}" == "1" ]]; then
            ufw allow "${HOP_RANGE/-/:}/udp" comment "Yamabiko Tsubasa Hop" >/dev/null 2>&1 || true
        fi
        ufw allow "${PORT}/udp" comment "Yamabiko Tsubasa UDP" >/dev/null 2>&1 || true
        ufw allow "${TCP_PORT}/tcp" comment "Yamabiko Tsubasa TLS" >/dev/null 2>&1 || true
        ok "UFW 规则已放行 (UDP ${PORT}, TCP ${TCP_PORT})"
    elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        info "检测到 firewalld 已启用，放行节点 UDP/TCP 端口..."
        if [[ "${ENABLE_HOP}" == "1" ]]; then
            firewall-cmd --permanent --add-port="${HOP_RANGE}/udp" >/dev/null 2>&1 || true
        fi
        firewall-cmd --permanent --add-port="${PORT}/udp" >/dev/null 2>&1 || true
        firewall-cmd --permanent --add-port="${TCP_PORT}/tcp" >/dev/null 2>&1 || true
        firewall-cmd --reload >/dev/null 2>&1 || true
        ok "firewalld 规则已放行 (UDP ${PORT}, TCP ${TCP_PORT})"
    elif command -v iptables >/dev/null 2>&1; then
        local ipt_rules
        ipt_rules="$(iptables -S INPUT 2>/dev/null || true)"
        if printf '%s\n' "${ipt_rules}" | grep -qE '^(-P INPUT (DROP|REJECT)|.*-j (DROP|REJECT))'; then
            info "检测到 iptables INPUT 链存在拦截策略，放行节点 UDP/TCP 端口..."
            if [[ "${ENABLE_HOP}" == "1" ]]; then
                iptables_allow_rule iptables -p udp --dport "${HOP_RANGE/-/:}" -j ACCEPT
            fi
            iptables_allow_rule iptables -p udp --dport "${PORT}" -j ACCEPT
            iptables_allow_rule iptables -p tcp --dport "${TCP_PORT}" -j ACCEPT
            if command -v ip6tables >/dev/null 2>&1 && ip6tables -S INPUT 2>/dev/null | grep -qE '^(-P INPUT (DROP|REJECT)|.*-j (DROP|REJECT))'; then
                if [[ "${ENABLE_HOP}" == "1" ]]; then
                    iptables_allow_rule ip6tables -p udp --dport "${HOP_RANGE/-/:}" -j ACCEPT
                fi
                iptables_allow_rule ip6tables -p udp --dport "${PORT}" -j ACCEPT
                iptables_allow_rule ip6tables -p tcp --dport "${TCP_PORT}" -j ACCEPT
            fi
            if command -v netfilter-persistent >/dev/null 2>&1; then
                netfilter-persistent save >/dev/null 2>&1 || true
            elif command -v service >/dev/null 2>&1 && [[ -x /etc/init.d/iptables ]]; then
                service iptables save >/dev/null 2>&1 || true
            fi
            ok "iptables 规则已放行 (UDP ${PORT}, TCP ${TCP_PORT})"
        fi
    fi
}

# ---------- 9. 验收检查 ----------
verify_deployment() {
    info "等待 tsubasa-tun 启动并验证虚拟网卡与双栈监听..."
    local i
    for i in $(seq 1 15); do
        if systemctl is-active --quiet tsubasa-tun.service && ip link show dev tsub0 >/dev/null 2>&1; then
            break
        fi
        sleep 0.5
    done

    if ! systemctl is-active --quiet tsubasa-tun.service; then
        err "tsubasa-tun 启动失败，最近日志如下:"
        journalctl -u tsubasa-tun.service -n 30 --no-pager >&2 || true
        exit 1
    fi
    if ! ip link show dev tsub0 >/dev/null 2>&1; then
        err "未检测到 tsub0 虚拟网卡，最近日志如下:"
        journalctl -u tsubasa-tun.service -n 30 --no-pager >&2 || true
        exit 1
    fi
    if [[ "${ENABLE_HOP}" == "1" ]] && ! systemctl is-active --quiet tsubasa-porthop.service; then
        err "tsubasa-porthop 服务未正常运行:"
        journalctl -u tsubasa-porthop.service -n 20 --no-pager >&2 || true
        exit 1
    fi
    local udp_ok="no" tcp_ok="no"
    if ss -H -ulnp 2>/dev/null | grep -qE "(:|\])${PORT}[[:space:]]"; then udp_ok="yes"; fi
    if ss -H -tlnp 2>/dev/null | grep -qE "(:|\])${TCP_PORT}[[:space:]]"; then tcp_ok="yes"; fi
    ok "服务验收通过: tsubasa-tun=active, tsub0=$(ip -4 -o addr show dev tsub0 | awk '{print $4; exit}'), UDP:${PORT}=${udp_ok}, TCP:${TCP_PORT}=${tcp_ok}"
}

# ---------- 10. 输出 tsubasa:// 分享链接 ----------
print_share_link() {
    [[ -f "${ENV_FILE}" ]] || die "未找到配置文件 ${ENV_FILE}，请先执行安装"

    local psk port tcp_port hop sni name pub_ip query link flags="" has_tcp="0" masq=""
    psk="$(read_env_var TSUBASA_PASSWORD)"
    port="$(read_env_var YAMABIKO_PORT)"
    tcp_port="$(read_env_var YAMABIKO_TCP_PORT)"
    hop="$(read_env_var YAMABIKO_HOP)"
    sni="$(read_env_var YAMABIKO_SNI)"
    name="${NODE_NAME:-$(read_env_var YAMABIKO_NODE_NAME)}"
    flags="$(read_env_var TSUBASA_FLAGS)"

    # 兼容老版本手动安装的 tun.env (未写 YAMABIKO_* 元数据)
    if [[ -z "${port}" ]]; then
        port="$(printf '%s' "${flags}" | sed -nE 's/.*-listen[[:space:]]+[^[:space:]]*:([0-9]+).*/\1/p')"
        port="${port:-15300}"
    fi
    if printf '%s' "${flags}" | grep -qE '(^|[[:space:]])-tcp-listen([[:space:]]|$)'; then
        has_tcp="1"
    fi
    if [[ -z "${tcp_port}" ]]; then
        tcp_port="$(printf '%s' "${flags}" | sed -nE 's/.*-tcp-listen[[:space:]]+[^[:space:]]*:([0-9]+).*/\1/p')"
        tcp_port="${tcp_port:-${port}}"
    fi
    masq="$(printf '%s' "${flags}" | sed -nE 's/.*-tcp-masquerade[[:space:]]+([^[:space:]]+).*/\1/p')"
    if [[ -z "${sni}" ]]; then
        sni="$(printf '%s' "${flags}" | sed -nE 's#.*/etc/letsencrypt/live/([^/[:space:]]+)/fullchain\.pem.*#\1#p')"
    fi
    if [[ -z "${hop}" ]]; then
        if [[ -f "${HOP_NFT_FILE}" ]]; then
            hop="$(awk '/udp dport/ {for(i=1;i<=NF;i++) if($i=="dport"){print $(i+1); exit}}' "${HOP_NFT_FILE}" || true)"
        fi
        hop="${hop:-off}"
    fi
    if [[ -z "${name}" ]]; then
        name="$(detect_default_node_name)"
    fi
    name="$(sanitize_name "${name}")"

    detect_wan_if 2>/dev/null || true
    pub_ip="$(detect_public_ip)"

    query="obfs=quic&hop=${hop}"
    if [[ -n "${sni}" ]]; then
        query="${query}&sni=${sni}"
    fi
    link="tsubasa://${psk}@${pub_ip}:${port}?${query}#${name}"

    printf '\n'
    printf "${C_GREEN}======================================================================${C_RESET}\n"
    printf "${C_BOLD}  Yamabiko / Tsubasa 节点部署完成！${C_RESET}\n"
    printf "${C_GREEN}======================================================================${C_RESET}\n"
    printf "  服务端版本 : %s\n" "$("${BIN_PATH}" -version 2>&1 || echo "unknown")"
    printf "  公网地址   : %s:%s (网卡: %s)\n" "${pub_ip}" "${port}" "${WAN_IF:-auto}"
    printf "  端口跳跃   : %s\n" "${hop}"
    if [[ "${has_tcp}" == "1" ]]; then
        if [[ -n "${sni}" ]]; then
            printf "  TCP/TLS    : 已开启 (TCP :%s, SNI: %s%s)\n" "${tcp_port}" "${sni}" "${masq:+, 伪装: ${masq}}"
        else
            printf "  TCP/TLS    : 已开启 (TCP :%s, 自签 ECDSA P-256 证书，UDP/TLS 双栈自动回落%s)\n" "${tcp_port}" "${masq:+, 伪装: ${masq}}"
        fi
    else
        printf "  TCP/TLS    : 未开启 (纯 UDP 模式)\n"
    fi
    printf "  连接密钥   : %s\n" "${psk}"
    printf '\n'
    printf "${C_CYAN}  一键导入链接 (iOS / macOS / Android / Windows 通用):${C_RESET}\n"
    printf "  %s\n" "${link}"
    printf '\n'
    printf "${C_YELLOW}  提示:${C_RESET} 请确认云厂商安全组已放行 UDP %s" "$([[ "${hop}" != "off" ]] && echo "${hop}" || echo "${port}")"
    if [[ "${has_tcp}" == "1" ]]; then
        printf " 与 TCP %s" "${tcp_port}"
    fi
    printf "。\n"
    printf "  常用管理: --status (查状态) | --show-link (查链接) | --upgrade (无损升级) | --uninstall (卸载)\n"
    printf "${C_GREEN}======================================================================${C_RESET}\n\n"
}

# ---------- 11. 运维动作: upgrade / status / uninstall ----------
do_upgrade() {
    require_root
    require_linux_systemd
    [[ -f "${ENV_FILE}" ]] || die "未检测到已安装的配置 ${ENV_FILE}，请直接执行安装命令"

    install_deps 0
    detect_wan_if 2>/dev/null || true
    build_or_install_binary
    configure_sysctl

    local cur_flags existing_port existing_tcp_port existing_hop need_fw="0"
    cur_flags="$(read_env_var TSUBASA_FLAGS)"
    existing_port="$(read_env_var YAMABIKO_PORT)"
    if [[ -z "${existing_port}" ]]; then
        existing_port="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-listen[[:space:]]+[^[:space:]]*:([0-9]+).*/\1/p')"
    fi
    PORT="${existing_port:-${PORT}}"

    existing_tcp_port="$(read_env_var YAMABIKO_TCP_PORT)"
    if [[ -z "${existing_tcp_port}" ]]; then
        existing_tcp_port="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-tcp-listen[[:space:]]+[^[:space:]]*:([0-9]+).*/\1/p')"
    fi
    TCP_PORT="${TCP_PORT:-${existing_tcp_port:-${PORT}}}"

    existing_hop="$(read_env_var YAMABIKO_HOP)"
    if [[ -n "${existing_hop}" && "${existing_hop}" != "off" ]]; then
        HOP_RANGE="${existing_hop}"
        ENABLE_HOP="1"
    elif [[ -f "${HOP_SERVICE}" ]]; then
        ENABLE_HOP="1"
    else
        ENABLE_HOP="0"
    fi

    # 若老配置尚未开启 -streams，自动追加
    if [[ -n "${cur_flags}" ]] && ! printf '%s' "${cur_flags}" | grep -qE '(^|[[:space:]])-streams([[:space:]]|$)'; then
        info "检测到旧版配置未包含 -streams，自动追加端到端 BBR + Tail-FEC 流加速参数..."
        cur_flags="${cur_flags} -streams"
    fi

    # 若老配置仍使用 -obfs-prefix none，自动升级为双向对称 -obfs-prefix quic（Unwrap 无关模式，100% 兼容老客户端）
    if [[ -n "${cur_flags}" ]] && printf '%s' "${cur_flags}" | grep -qE '(^|[[:space:]])-obfs-prefix[[:space:]]+none([[:space:]]|$)'; then
        info "检测到旧版配置使用 -obfs-prefix none，自动升级为双向对称 -obfs-prefix quic 混淆..."
        cur_flags="$(printf '%s' "${cur_flags}" | sed -E 's/((^|[[:space:]])-obfs-prefix[[:space:]]+)none(([[:space:]]|$))/\1quic\3/g')"
    fi

    # 若老配置尚未开启 TCP/TLS 双栈，自动生成自签 ECDSA P-256 证书并开启双栈 + 伪装
    if [[ -n "${cur_flags}" ]] && ! printf '%s' "${cur_flags}" | grep -qE '(^|[[:space:]])-tcp-listen([[:space:]]|$)'; then
        info "检测到旧版配置未开启 TCP/TLS 双栈，自动配置自签 ECDSA P-256 证书并启用双栈回落..."
        setup_tls_cert
        cur_flags="${cur_flags} -tcp-listen :${TCP_PORT} -tcp-cert ${CERT_PATH} -tcp-key ${KEY_PATH}"
        if [[ -n "${TCP_MASQUERADE}" ]] && ("${BIN_PATH}" -h 2>&1 || true) | grep -q -- '-tcp-masquerade'; then
            cur_flags="${cur_flags} -tcp-masquerade ${TCP_MASQUERADE}"
        fi
        need_fw="1"
    fi

    if [[ -n "${cur_flags}" ]]; then
        python3 - "${ENV_FILE}" "${cur_flags}" "${TCP_PORT}" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
new_flags = sys.argv[2]
tcp_port = sys.argv[3]
lines = p.read_text().splitlines()
out = []
has_tcp_port = False
for line in lines:
    if line.startswith("TSUBASA_FLAGS="):
        out.append("TSUBASA_FLAGS=" + new_flags)
    elif line.startswith("YAMABIKO_TCP_PORT="):
        out.append("YAMABIKO_TCP_PORT=" + tcp_port)
        has_tcp_port = True
    else:
        out.append(line)
if not has_tcp_port:
    out.append("YAMABIKO_TCP_PORT=" + tcp_port)
p.write_text("\n".join(out) + "\n")
PY
        chmod 0600 "${ENV_FILE}"
    fi

    if [[ "${need_fw}" == "1" ]]; then
        configure_firewall
    fi

    systemctl restart tsubasa-tun.service
    verify_deployment
    print_share_link
}

do_status() {
    printf "${C_BOLD}=== Yamabiko / Tsubasa 节点状态 ===${C_RESET}\n"
    if [[ -x "${BIN_PATH}" ]]; then
        printf "版本      : %s\n" "$("${BIN_PATH}" -version 2>&1)"
    else
        printf "版本      : 未安装\n"
    fi
    printf "tun 服务  : %s\n" "$(systemctl is-active tsubasa-tun.service 2>/dev/null || true)"
    printf "跳跃服务  : %s\n" "$(systemctl is-active tsubasa-porthop.service 2>/dev/null || echo '未启用')"
    printf "虚拟网卡  : %s\n" "$(ip -4 -o addr show dev tsub0 2>/dev/null | awk '{print $4; exit}' || echo '未启动')"
    local udp_listen tcp_listen
    udp_listen="$(ss -H -ulnp 2>/dev/null | awk '/tsubasa-tun/ {print $4}' | paste -sd, - || true)"
    tcp_listen="$(ss -H -tlnp 2>/dev/null | awk '/tsubasa-tun/ {print $4}' | paste -sd, - || true)"
    printf "UDP 监听  : %s\n" "${udp_listen:-无}"
    printf "TCP 监听  : %s\n" "${tcp_listen:-无}"
    printf "可用内存  : %s MiB / %s MiB\n" "$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo '?')" "$(get_ram_mb)"

    if nft list table inet tsubasa_hop >/dev/null 2>&1; then
        printf "\n${C_BOLD}--- 端口跳跃计数 (nft inet tsubasa_hop) ---${C_RESET}\n"
        nft list table inet tsubasa_hop
    elif nft list table ip tsubasa_hop >/dev/null 2>&1; then
        printf "\n${C_BOLD}--- 端口跳跃计数 (nft ip tsubasa_hop) ---${C_RESET}\n"
        nft list table ip tsubasa_hop
        if nft list table ip6 tsubasa_hop >/dev/null 2>&1; then
            nft list table ip6 tsubasa_hop
        fi
    fi

    printf "\n${C_BOLD}--- 最近 15 条服务日志 ---${C_RESET}\n"
    journalctl -u tsubasa-tun.service -n 15 --no-pager 2>/dev/null || true
}

do_uninstall() {
    require_root
    info "开始卸载 Yamabiko / Tsubasa 节点..."
    systemctl disable --now tsubasa-porthop.service 2>/dev/null || true
    systemctl disable --now tsubasa-tun.service 2>/dev/null || true
    rm -f "${HOP_SERVICE}" "${TUN_SERVICE}" "${SYSCTL_FILE}" "${CERTBOT_HOOK}"
    systemctl daemon-reload 2>/dev/null || true

    nft delete table inet tsubasa_hop 2>/dev/null || true
    nft delete table ip tsubasa_hop 2>/dev/null || true
    nft delete table ip6 tsubasa_hop 2>/dev/null || true
    # 清理残留网关 NAT 表 (如有)
    local tbl
    for tbl in $(nft list tables ip 2>/dev/null | awk '$2=="ip" && $3 ~ /^tsubasa_gw/ {print $3}'); do
        nft delete table ip "${tbl}" 2>/dev/null || true
    done

    rm -rf "${CONF_DIR}"
    rm -f "${BIN_PATH}" "${BIN_PATH}.bak"
    ok "卸载完成 (未触碰 nginx / xray / TLS 证书 / Go 工具链)"
}

# ---------- 主流程 ----------
main() {
    parse_args "$@"

    case "${ACTION}" in
        status)
            do_status
            exit 0
            ;;
        show-link)
            print_share_link
            exit 0
            ;;
        uninstall)
            do_uninstall
            exit 0
            ;;
        upgrade)
            require_root
            require_linux_systemd
            do_upgrade
            exit 0
            ;;
        install)
            require_root
            require_linux_systemd
            validate_inputs
            detect_wan_if
            check_port_conflicts

            local need_certbot="0"
            if [[ -n "${DOMAIN}" && -z "${CERT_PATH}" ]]; then
                need_certbot="1"
            fi
            install_deps "${need_certbot}"

            build_or_install_binary
            configure_sysctl
            setup_tls_cert
            configure_services
            configure_firewall
            verify_deployment
            print_share_link
            ;;
    esac
}

main "$@"
