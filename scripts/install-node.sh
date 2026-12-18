#!/usr/bin/env bash
# ==============================================================================
# Yamabiko / Tsubasa 自建节点一键部署脚本 (v1.2.8-yamabiko / Streams BBR + 双栈 TLS)
#
# 功能特性:
#   - 基于上游 AFK-in-RL/tsubasa (v1.0.0-rc.2.5) 自动应用 0 Hz 移动端空闲静默、TCP/TLS 伪装与批写加速、多路径流分片回源、动态 SendBuffer、BBR 防超调与乱序丢包回滚补丁
#   - 开启 -streams (端到端 BBR + Tail-FEC)、-multi (多设备)、-fec (HARQ)、-obfs (QUIC 混淆)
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
TSUBASA_REF="v1.0.0-rc.2.5"
BUILD_VERSION="1.2.8-yamabiko"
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
  --ref <tag/branch>       上游 tsubasa 源码版本 (默认: v1.0.0-rc.2.5)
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

    info "应用移动端 0 Hz 空闲静默省电补丁与 TCP/TLS 伪装回落补丁..."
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

# 1. link/link.go: 单路径与多路径（含 EncodeStream）均记录最近一次真实应用数据时间戳 + EncodeStreamOn 路径绑定
p_link = root / "link/link.go"
s_link = p_link.read_text()
old_ld = "\tif l.ps.multi.Load() {\n\t\tl.ps.lastData.Store(time.Now().UnixNano())\n\t}"
assert s_link.count(old_ld) >= 2, f"expected >=2 lastData blocks, got {s_link.count(old_ld)}"
s_link = s_link.replace(old_ld, "\tl.ps.lastData.Store(time.Now().UnixNano())")
old_rx = "\t\tif perr == nil && l.ps.multi.Load() {"
assert old_rx in s_link, "missing rx lastData anchor"
s_link = s_link.replace(old_rx, "\t\tif perr == nil {", 1)
p_link.write_text(s_link)

patch("link/link.go", [
    ("\tif len(pl) > 0 && frame.Type(pl[0]) != frame.TypeAck {\n"
     "\t\t// A report calls for no report back, so it says nothing about whether the\n"
     "\t\t// path still answers: only the rest is counted as sent and awaiting one.\n"
     "\t\tl.ps.noteSend(path, now)\n"
     "\t}",
     "\tif len(pl) > 0 {\n"
     "\t\tft := frame.Type(pl[0])\n"
     "\t\tif ft != frame.TypeAck {\n"
     "\t\t\tisData := ft == frame.TypeData || ft == frame.TypeFrag || ft == frame.TypeFecData || ft == frame.TypeFecDataR || ft == frame.TypeFecRepair || ft == frame.TypeStream\n"
     "\t\t\tl.ps.noteSend(path, now, isData)\n"
     "\t\t}\n"
     "\t}"),
    ("func (l *Link) EncodeStream(token uint32, pkt []byte) ([]byte, error) {\n"
     "\tif l.PQPending() {\n"
     "\t\treturn nil, ErrNotReady\n"
     "\t}\n"
     "\tp := l.streamParams()\n"
     "\tchunks, err := p.Plan(len(pkt))\n"
     "\tif err != nil {\n"
     "\t\treturn nil, err\n"
     "\t}\n"
     "\tif len(chunks) != 1 || chunks[0].Frag {\n"
     "\t\treturn nil, fmt.Errorf(\"link: stream packet of %d B does not fit one datagram\", len(pkt))\n"
     "\t}\n"
     "\tf, err := frame.BuildStream(token, pkt, chunks[0].PadTo)\n"
     "\tif err != nil {\n"
     "\t\treturn nil, err\n"
     "\t}\n"
     "\tl.ps.lastData.Store(time.Now().UnixNano())\n"
     "\treturn l.sealOn(l.ps.pickSteady(), f), nil\n"
     "}",
     "func (l *Link) EncodeStream(token uint32, pkt []byte) ([]byte, error) {\n"
     "\treturn l.EncodeStreamOn(l.ps.pickSteady(), token, pkt)\n"
     "}\n\n"
     "func (l *Link) EncodeStreamOn(path uint8, token uint32, pkt []byte) ([]byte, error) {\n"
     "\tif l.PQPending() {\n"
     "\t\treturn nil, ErrNotReady\n"
     "\t}\n"
     "\tp := l.streamParams()\n"
     "\tchunks, err := p.Plan(len(pkt))\n"
     "\tif err != nil {\n"
     "\t\treturn nil, err\n"
     "\t}\n"
     "\tif len(chunks) != 1 || chunks[0].Frag {\n"
     "\t\treturn nil, fmt.Errorf(\"link: stream packet of %d B does not fit one datagram\", len(pkt))\n"
     "\t}\n"
     "\tf, err := frame.BuildStream(token, pkt, chunks[0].PadTo)\n"
     "\tif err != nil {\n"
     "\t\treturn nil, err\n"
     "\t}\n"
     "\tnow := time.Now()\n"
     "\tl.ps.lastData.Store(now.UnixNano())\n"
     "\tif !l.ps.isPathUsable(path, now) {\n"
     "\t\tpath = l.ps.pickSteady()\n"
     "\t}\n"
     "\treturn l.sealOn(path, f), nil\n"
     "}"),
])

# 2. link/paths.go: 0Hz 空闲静默 SetQuietIdle() + 无锁 isPathUsable + 防纯保活探测驱逐数据路径 + steady 10s 冷却防抖
patch("link/paths.go", [
    ("\tevalEvery = 250 * time.Millisecond\n)",
     "\tevalEvery      = 250 * time.Millisecond\n\tsteadyCooldown = 10 * time.Second\n)"),
    ("type pathSend struct {\n"
     "\topen      bool\n"
     "\tlastProbe time.Time\n"
     "\tackedSent uint64 // sent, when the last report for the path arrived\n\n"
     "\t// Of the datagrams that call for a report from the other end (everything but\n"
     "\t// reports themselves):\n"
     "\tsent         atomic.Uint64 // how many were sent on the path\n"
     "\tlastSend     atomic.Int64  // when the last went, unix nanoseconds\n"
     "\tunackedSince atomic.Int64  // when the first went that no report has followed; 0 if none\n"
     "}",
     "type pathSend struct {\n"
     "\topen         atomic.Bool\n"
     "\tlastProbe    time.Time\n"
     "\tackedSent    atomic.Uint64\n"
     "\tsent         atomic.Uint64\n"
     "\tlastSend     atomic.Int64\n"
     "\tlastDataSend atomic.Int64\n"
     "\tunackedSince atomic.Int64\n"
     "}"),
    ("\tsteady   atomic.Uint32           // the one path a stream connection's packets keep to (pickSteady)\n"
     "\tturn     atomic.Uint32\n"
     "\tmulti    atomic.Bool // more than one path is open\n"
     "\theard    [crypto.MaxPaths]atomic.Bool\n"
     "\tlastEval time.Time\n"
     "\tlastData atomic.Int64 // unix nanoseconds of the last application datagram\n"
     "}",
     "\tsteady     atomic.Uint32\n"
     "\tsteadyAt   time.Time\n"
     "\tturn       atomic.Uint32\n"
     "\tmulti      atomic.Bool\n"
     "\theard      [crypto.MaxPaths]atomic.Bool\n"
     "\tlastEval   time.Time\n"
     "\tlastData   atomic.Int64\n"
     "\tcreatedAt  int64\n"
     "\tquietAfter atomic.Int64\n"
     "}"),
    ("func (ps *pathSet) init() {\n\tps.send[0].open = true",
     "func (ps *pathSet) init() {\n\tps.send[0].open.Store(true)\n\tps.createdAt = time.Now().UnixNano()"),
    ("func (ps *pathSet) steadyLocked(cands []candidate, active []uint8) {\n"
     "\tif isActive(active, uint8(ps.steady.Load())) {\n"
     "\t\treturn\n"
     "\t}\n"
     "\tbest, found := active[0], false\n"
     "\tvar bc candidate\n"
     "\tfor _, c := range cands {\n"
     "\t\tif !isActive(active, c.id) || !c.known {\n"
     "\t\t\tcontinue\n"
     "\t\t}\n"
     "\t\tif !found || c.loss < bc.loss || (c.loss == bc.loss && c.rtt < bc.rtt) {\n"
     "\t\t\tbest, bc, found = c.id, c, true\n"
     "\t\t}\n"
     "\t}\n"
     "\tps.steady.Store(uint32(best))\n"
     "}",
     "func (ps *pathSet) isPathUsable(path uint8, now time.Time) bool {\n"
     "\tif int(path) >= len(ps.send) {\n"
     "\t\treturn false\n"
     "\t}\n"
     "\treturn ps.send[path].open.Load() && !ps.deadLocked(int(path), now)\n"
     "}\n\n"
     "func (ps *pathSet) steadyLocked(cands []candidate, active []uint8, now time.Time) {\n"
     "\tcur := uint8(ps.steady.Load())\n"
     "\tif isActive(active, cur) {\n"
     "\t\treturn\n"
     "\t}\n"
     "\tcurAlive := false\n"
     "\tfor _, c := range cands {\n"
     "\t\tif c.id == cur {\n"
     "\t\t\tcurAlive = !c.dead\n"
     "\t\t\tbreak\n"
     "\t\t}\n"
     "\t}\n"
     "\tif curAlive && !ps.steadyAt.IsZero() && now.Sub(ps.steadyAt) < steadyCooldown {\n"
     "\t\treturn\n"
     "\t}\n"
     "\tbest, found := active[0], false\n"
     "\tvar bc candidate\n"
     "\tfor _, c := range cands {\n"
     "\t\tif !isActive(active, c.id) || !c.known {\n"
     "\t\t\tcontinue\n"
     "\t\t}\n"
     "\t\tif !found || c.loss < bc.loss || (c.loss == bc.loss && c.rtt < bc.rtt) {\n"
     "\t\t\tbest, bc, found = c.id, c, true\n"
     "\t\t}\n"
     "\t}\n"
     "\tps.steady.Store(uint32(best))\n"
     "\tps.steadyAt = now\n"
     "}"),
    ("type candidate struct {\n"
     "\tid    uint8\n"
     "\tloss  float64\n"
     "\tn     float64 // packets behind loss\n"
     "\tknown bool    // loss is measured\n"
     "\trtt   time.Duration\n"
     "\tdead  bool\n"
     "}",
     "type candidate struct {\n"
     "\tid      uint8\n"
     "\tloss    float64\n"
     "\tn       float64\n"
     "\tknown   bool\n"
     "\trtt     time.Duration\n"
     "\tdead    bool\n"
     "\thasData bool\n"
     "}"),
    ("\tbest := measured[0]\n"
     "\tmargin := lossMarginAbs\n"
     "\tif m := lossMarginRel * best.loss; m > margin {\n"
     "\t\tmargin = m\n"
     "\t}\n"
     "\tout := []uint8{best.id}\n"
     "\tfor _, c := range measured[1:] {\n"
     "\t\tlossLimit, rttLimit := margin, rttJoin\n"
     "\t\tif isCurrent(c.id) {\n"
     "\t\t\tlossLimit, rttLimit = 2*margin, rttStay\n"
     "\t\t}\n"
     "\t\tif c.atBest() <= best.loss+lossLimit && c.rtt <= best.rtt+rttLimit {\n"
     "\t\t\tout = append(out, c.id)\n"
     "\t\t}\n"
     "\t}",
     "\tbest := measured[0]\n"
     "\tmargin := lossMarginAbs\n"
     "\tif m := lossMarginRel * best.loss; m > margin {\n"
     "\t\tmargin = m\n"
     "\t}\n"
     "\tvar bestData candidate\n"
     "\thasBestData := false\n"
     "\tfor _, c := range measured {\n"
     "\t\tif c.hasData {\n"
     "\t\t\tbestData = c\n"
     "\t\t\thasBestData = true\n"
     "\t\t\tbreak\n"
     "\t\t}\n"
     "\t}\n"
     "\tdataMargin := lossMarginAbs\n"
     "\tif hasBestData {\n"
     "\t\tif m := lossMarginRel * bestData.loss; m > dataMargin {\n"
     "\t\t\tdataMargin = m\n"
     "\t\t}\n"
     "\t}\n"
     "\tout := []uint8{best.id}\n"
     "\tfor _, c := range measured[1:] {\n"
     "\t\tref, refMargin := best, margin\n"
     "\t\tif c.hasData && isCurrent(c.id) && hasBestData && !best.hasData {\n"
     "\t\t\tref, refMargin = bestData, dataMargin\n"
     "\t\t}\n"
     "\t\tlossLimit, rttLimit := refMargin, rttJoin\n"
     "\t\tif isCurrent(c.id) {\n"
     "\t\t\tlossLimit, rttLimit = 2*refMargin, rttStay\n"
     "\t\t}\n"
     "\t\tif c.atBest() <= ref.loss+lossLimit && c.rtt <= ref.rtt+rttLimit {\n"
     "\t\t\tout = append(out, c.id)\n"
     "\t\t}\n"
     "\t}"),
    ("\tl.ps.mu.Lock()\n\tfor i := 1; i < n; i++ {\n\t\tl.ps.send[i].open = true\n\t}\n\tl.ps.mu.Unlock()",
     "\tl.ps.mu.Lock()\n\tfor i := 1; i < n; i++ {\n\t\tl.ps.send[i].open.Store(true)\n\t}\n\tl.ps.mu.Unlock()"),
    ("func (l *Link) Multipath() bool { return l.ps.multi.Load() }",
     "func (l *Link) Multipath() bool { return l.ps.multi.Load() }\n\n"
     "func (l *Link) LastDataTime() time.Time {\n\tif ns := l.ps.lastData.Load(); ns != 0 {\n\t\treturn time.Unix(0, ns)\n\t}\n\treturn time.Time{}\n}\n\n"
     "func (l *Link) SetQuietIdle(after time.Duration) {\n\tif after < 0 { after = 0 }\n\tl.ps.quietAfter.Store(int64(after))\n}"),
    ("\tl.ps.mu.Lock()\n\tl.ps.send[path].open = true\n\tl.ps.mu.Unlock()",
     "\tl.ps.mu.Lock()\n\tl.ps.send[path].open.Store(true)\n\tl.ps.mu.Unlock()"),
    ("\tps.mu.Lock()\n\ts.ackedSent = s.sent.Load()\n\tps.mu.Unlock()",
     "\ts.ackedSent.Store(s.sent.Load())"),
    ("\tvar cands []candidate\n"
     "\tfor i := range ps.send {\n"
     "\t\tif !ps.send[i].open {\n"
     "\t\t\tcontinue\n"
     "\t\t}\n"
     "\t\tc := candidate{id: uint8(i), dead: ps.deadLocked(i, now), rtt: l.paths[i].est.MinRTT()}\n"
     "\t\tc.loss, c.known = l.paths[i].est.Loss()\n"
     "\t\tc.n = l.paths[i].est.LossSamples()\n"
     "\t\tc.known = c.known && c.n >= joinSamples\n"
     "\t\tcands = append(cands, c)\n"
     "\t}\n"
     "\tnext := choose(cands, current)\n"
     "\tps.active.Store(&next)\n"
     "\tps.steadyLocked(cands, next)\n"
     "}\n\n"
     "// deadLocked reports whether a path has been sent on and not heard of: enough\n"
     "// datagrams, over long enough, with no report for any of them.\n"
     "func (ps *pathSet) deadLocked(i int, now time.Time) bool {\n"
     "\ts := &ps.send[i]\n"
     "\tsince := s.unackedSince.Load()\n"
     "\treturn since != 0 && s.sent.Load()-s.ackedSent >= deadPackets && now.UnixNano()-since > int64(deadAfter)\n"
     "}\n\n"
     "// noteSend counts a datagram sent on a path.\n"
     "func (ps *pathSet) noteSend(path uint8, now time.Time) {\n"
     "\ts := &ps.send[path]\n"
     "\ts.sent.Add(1)\n"
     "\tn := now.UnixNano()\n"
     "\ts.lastSend.Store(n)\n"
     "\tif s.unackedSince.Load() == 0 {\n"
     "\t\ts.unackedSince.CompareAndSwap(0, n)\n"
     "\t}\n"
     "}",
     "\tnowNS := now.UnixNano()\n"
     "\tvar cands []candidate\n"
     "\tfor i := range ps.send {\n"
     "\t\tif !ps.send[i].open.Load() {\n"
     "\t\t\tcontinue\n"
     "\t\t}\n"
     "\t\tld := ps.send[i].lastDataSend.Load()\n"
     "\t\tc := candidate{id: uint8(i), dead: ps.deadLocked(i, now), rtt: l.paths[i].est.MinRTT(), hasData: ld != 0 && nowNS-ld < int64(busyFor)}\n"
     "\t\tc.loss, c.known = l.paths[i].est.Loss()\n"
     "\t\tc.n = l.paths[i].est.LossSamples()\n"
     "\t\tc.known = c.known && c.n >= joinSamples\n"
     "\t\tcands = append(cands, c)\n"
     "\t}\n"
     "\tnext := choose(cands, current)\n"
     "\tps.active.Store(&next)\n"
     "\tps.steadyLocked(cands, next, now)\n"
     "}\n\n"
     "func (ps *pathSet) deadLocked(i int, now time.Time) bool {\n"
     "\ts := &ps.send[i]\n"
     "\tsince := s.unackedSince.Load()\n"
     "\tif since == 0 { return false }\n"
     "\tacked := s.ackedSent.Load()\n"
     "\tsent := s.sent.Load()\n"
     "\treturn sent >= acked && sent-acked >= deadPackets && now.UnixNano()-since > int64(deadAfter)\n"
     "}\n\n"
     "func (ps *pathSet) noteSend(path uint8, now time.Time, isData bool) {\n"
     "\ts := &ps.send[path]\n"
     "\ts.sent.Add(1)\n"
     "\tn := now.UnixNano()\n"
     "\ts.lastSend.Store(n)\n"
     "\tif isData {\n"
     "\t\ts.lastDataSend.Store(n)\n"
     "\t}\n"
     "\tif s.unackedSince.Load() == 0 {\n"
     "\t\ts.unackedSince.CompareAndSwap(0, n)\n"
     "\t}\n"
     "}"),
    ("\tbusy := now.UnixNano()-ps.lastData.Load() < int64(busyFor)",
     "\tlastData := ps.lastData.Load()\n\tbusy := lastData != 0 && now.UnixNano()-lastData < int64(busyFor)\n"
     "\tif !busy {\n\t\tif qa := ps.quietAfter.Load(); qa > 0 {\n\t\t\tref := lastData\n\t\t\tif ref == 0 { ref = ps.createdAt }\n\t\t\tif now.UnixNano()-ref >= qa { return nil }\n\t\t}\n\t}"),
    ("\t\tif !s.open {\n\t\t\tcontinue\n\t\t}",
     "\t\tif !s.open.Load() {\n\t\t\tcontinue\n\t\t}"),
    ("\tfor i := range ps.send {\n\t\tif !ps.send[i].open {\n\t\t\tcontinue\n\t\t}\n\t\tst := PathStat",
     "\tfor i := range ps.send {\n\t\tif !ps.send[i].open.Load() {\n\t\t\tcontinue\n\t\t}\n\t\tst := PathStat"),
])

# 3. relay/relay.go: 服务端会话开启 5s 空闲静默 + PQ HARQ 宣告保护 + TCPMasquerade + 入向路径透传与全局活跃流计数
patch("relay/relay.go", [
    ("\tTransport  string             // datagram wire: \"\" / \"udp\" (default), \"faketcp\", or \"auto\" (UDP with fake-TCP fallback)",
     "\tTransport     string             // datagram wire: \"\" / \"udp\" (default), \"faketcp\", or \"auto\" (UDP with fake-TCP fallback)\n"
     "\tTCPMasquerade string             // Server (TCP/TLS): optional HTTP reverse-proxy target URL for non-tsubasa probes"),
    ("\tpathAckInterval = 250 * time.Millisecond\n)",
     "\tpathAckInterval = 250 * time.Millisecond\n\tserverQuietIdle = 5 * time.Second\n)"),
    ("\tstreamMu    sync.Mutex\n\tstreamConns map[streamKey]*serverStreams                             // each client's stream connection (Streams)",
     "\tstreamMu      sync.Mutex\n\tstreamConns   map[streamKey]*serverStreams                             // each client's stream connection (Streams)\n\tactiveStreams atomic.Int32"),
    ("\t\tcase link.EventStream:\n\t\t\ts.onStream(ctx, ss, ev)",
     "\t\tcase link.EventStream:\n\t\t\ts.onStream(ctx, ss, ev, path)"),
    ("\tl, err := link.New(sess, cfg.Win, cfg.MaxWire, cfg.Policy)\n\tif err != nil {\n\t\ts.cfg.logf(\"link: %v\", err)\n\t\treturn\n\t}",
     "\tl, err := link.New(sess, cfg.Win, cfg.MaxWire, cfg.Policy)\n\tif err != nil {\n\t\ts.cfg.logf(\"link: %v\", err)\n\t\treturn\n\t}\n\tl.SetQuietIdle(serverQuietIdle)"),
    ("\tannounced := !s.cfg.FEC.HARQ",
     "\tannounceLeft := 0\n\tif s.cfg.FEC.HARQ {\n\t\tannounceLeft = 3\n\t}\n\thasSentAdapt := false\n\tlastSentR := -1\n\tlastSentDataNS := int64(0)"),
    ("\t\t\tif !announced {\n\t\t\t\tannounced = true\n\t\t\t\t_, _ = s.writeTo(ss, ss.link.EncodeFecCfg(s.cfg.FEC.minR(), 0), peer)\n\t\t\t}",
     "\t\t\tif announceLeft > 0 && !ss.link.PQPending() && ss.link.Received() {\n\t\t\t\tannounceLeft--\n\t\t\t\t_, _ = s.writeTo(ss, ss.link.EncodeFecCfg(s.cfg.FEC.minR(), 0), peer)\n\t\t\t}"),
    ("\t\tcase <-adapt.C:\n\t\t\tpeer, _ := ss.snapshot()\n\t\t\tif peer == nil {\n\t\t\t\tcontinue\n\t\t\t}",
     "\t\tcase <-adapt.C:\n\t\t\tpeer, _ := ss.snapshot()\n\t\t\tif peer == nil || ss.link.PQPending() || !ss.link.Received() {\n\t\t\t\tcontinue\n\t\t\t}"),
    ("\t\t\tr := s.cfg.FEC.redundancyFor(loss, symbols, k, s.cfg.FEC.minR())",
     "\t\t\tvar r int\n"
     "\t\t\tif symbols < 8 {\n"
     "\t\t\t\tr = s.cfg.FEC.minR()\n"
     "\t\t\t} else if symbols < 32 {\n"
     "\t\t\t\tr = min(s.cfg.FEC.redundancyFor(loss, 0, k, s.cfg.FEC.minR()), min(2, s.cfg.FEC.maxR()))\n"
     "\t\t\t} else {\n"
     "\t\t\t\tr = s.cfg.FEC.redundancyFor(loss, symbols, k, s.cfg.FEC.minR())\n"
     "\t\t\t}"),
    ("\t\t\t_, _ = s.writeTo(ss, ss.link.EncodeFecCfg(r, int(loss*1e6)), peer)",
     "\t\t\tlastData := ss.link.LastDataTime()\n\t\t\tidle := lastData.IsZero() || time.Since(lastData) >= serverQuietIdle\n"
     "\t\t\tvar lastDataNS int64\n\t\t\tif !lastData.IsZero() { lastDataNS = lastData.UnixNano() }\n"
     "\t\t\tif hasSentAdapt && idle && r == lastSentR && lastDataNS == lastSentDataNS { continue }\n"
     "\t\t\thasSentAdapt, lastSentR, lastSentDataNS = true, r, lastDataNS\n"
     "\t\t\t_, _ = s.writeTo(ss, ss.link.EncodeFecCfg(r, int(loss*1e6)), peer)"),
])

# 3b. internal/stream/{bbr.go,reorder.go,tail.go,conn.go,stream.go}:
#     - 防止 5G 空闲抖动 (appLimited / 极小轮次) 过早退出 Startup
#     - BDP 比例 foldFate 窗口 + maxRandomLoss=0.40
#     - 温和有界 PROBE_UP (1.25x / cwndGain=2 / probeStreak<3 / roundLost==0)，根除 1.5x/2.5x 超调
#     - 乱序伪丢包回滚 BBR fate + tail lossEWMA + 抖动期 Gap-ACK 节流 + 动态 SendBufferFunc
patch("internal/stream/bbr.go", [
    ("\tcycleIdx      int\n\tcycleAt       time.Time\n\tprobeRTTUntil time.Time",
     "\tcycleIdx      int\n\tcycleAt       time.Time\n\tprobeStartBw  float64\n\tprobeStreak   int\n\tprobeLost     float64\n\tprobeRTTUntil time.Time"),
    ("\troundMinRTT   time.Duration // the shortest sample of the round under way\n\tinflatedRound int",
     "\troundMinRTT     time.Duration\n\tlastRoundMinRTT time.Duration\n\tinflatedRound   int"),
    ("\tmaxRandomLoss = 0.30  // the most random loss the rate makes up for",
     "\tmaxRandomLoss = 0.40  // the most random loss the rate makes up for (1.67x max; still 1.0x when congested)"),
    ("\t\tb.checkFullPipe(rs)\n\t\tb.checkStartupQueue()\n\t\tb.roundMinRTT = 0",
     "\t\tb.checkFullPipe(rs)\n\t\tb.checkStartupQueue(rs, b.roundFate.delivered)\n\t\tb.lastRoundMinRTT = b.roundMinRTT\n\t\tb.roundMinRTT = 0"),
    ("\tif rs.rtt > 0 && (b.minRTT == 0 || rs.rtt <= b.minRTT || now.Sub(b.minAt) > minRTTWindow) {\n"
     "\t\tb.minRTT, b.minAt = rs.rtt, now\n"
     "\t}\n"
     "\tswitch b.mode {",
     "\tprevMinRTT := b.minRTT\n"
     "\tminRTTExpired := b.minRTT > 0 && !b.minAt.IsZero() && now.Sub(b.minAt) > minRTTWindow\n"
     "\tif rs.rtt > 0 && (b.minRTT == 0 || rs.rtt <= b.minRTT || minRTTExpired) {\n"
     "\t\tb.minRTT, b.minAt = rs.rtt, now\n"
     "\t}\n"
     "\twasProbeRTT := b.mode == bbrProbeRTT\n"
     "\tswitch b.mode {"),
    ("\tif b.mode != bbrProbeRTT && b.minRTT > 0 && now.Sub(b.minAt) > minRTTWindow {\n"
     "\t\tb.mode, b.pacingGain, b.cwndGain = bbrProbeRTT, 1, 1\n"
     "\t\tb.probeRTTUntil = time.Time{}\n"
     "\t}",
     "\tif !wasProbeRTT && b.mode != bbrProbeRTT && minRTTExpired && (rs.rtt == 0 || rs.rtt > prevMinRTT) {\n"
     "\t\tb.mode, b.pacingGain, b.cwndGain = bbrProbeRTT, 1, 1\n"
     "\t\tb.probeRTTUntil = time.Time{}\n"
     "\t}"),
    ("func (b *bbr) checkStartupQueue() {\n\tif b.mode != bbrStartup || b.filled || b.hold || b.minRTT == 0 || b.roundMinRTT == 0 {\n\t\treturn\n\t}",
     "func (b *bbr) checkStartupQueue(rs rateSample, roundDelivered float64) {\n\tif b.mode != bbrStartup || b.filled || b.hold || b.minRTT == 0 || b.roundMinRTT == 0 {\n\t\treturn\n\t}\n\tif rs.appLimited || roundDelivered < float64(minCwndPackets*b.mss) {\n\t\tb.inflatedRound = 0\n\t\tb.pacingGain = bbrHighGain\n\t\treturn\n\t}"),
    ("func (b *bbr) fateOf(phase uint8, bytes int, lost bool) {\n"
     "\tif lost {\n"
     "\t\tb.roundFate.lost += float64(bytes)\n"
     "\t} else {\n"
     "\t\tb.roundFate.delivered += float64(bytes)\n"
     "\t}\n"
     "\tif phase > 2 {\n"
     "\t\treturn\n"
     "\t}\n"
     "\tif lost {\n"
     "\t\tb.fate[phase].lost += float64(bytes)\n"
     "\t} else {\n"
     "\t\tb.fate[phase].delivered += float64(bytes)\n"
     "\t}\n"
     "\tb.foldFate()\n"
     "}",
     "func (b *bbr) fateOf(phase uint8, bytes int, lost bool) {\n"
     "\tif lost {\n"
     "\t\tb.roundFate.lost += float64(bytes)\n"
     "\t\tif b.mode == bbrProbeBW && b.pacingGain > 1 {\n"
     "\t\t\tb.probeLost += float64(bytes)\n"
     "\t\t}\n"
     "\t} else {\n"
     "\t\tb.roundFate.delivered += float64(bytes)\n"
     "\t}\n"
     "\tif phase > 2 {\n"
     "\t\treturn\n"
     "\t}\n"
     "\tif lost {\n"
     "\t\tb.fate[phase].lost += float64(bytes)\n"
     "\t} else {\n"
     "\t\tb.fate[phase].delivered += float64(bytes)\n"
     "\t}\n"
     "\tb.foldFate()\n"
     "}\n\n"
     "func (b *bbr) unrecordLoss(phase uint8, bytes int) {\n"
     "\tif bytes <= 0 {\n"
     "\t\treturn\n"
     "\t}\n"
     "\tfb := float64(bytes)\n"
     "\tif b.roundFate.lost > 0 {\n"
     "\t\td := min(b.roundFate.lost, fb)\n"
     "\t\tb.roundFate.lost -= d\n"
     "\t\tb.roundFate.delivered += d\n"
     "\t}\n"
     "\tif b.probeLost > 0 {\n"
     "\t\tb.probeLost = max(0, b.probeLost-fb)\n"
     "\t}\n"
     "\tif phase > 2 {\n"
     "\t\treturn\n"
     "\t}\n"
     "\ttaken := min(b.fate[phase].lost, fb)\n"
     "\tb.fate[phase].lost -= taken\n"
     "\tb.fate[phase].delivered += taken\n"
     "\tif rem := fb - taken; rem > 0 {\n"
     "\t\tminBytes := float64(min(max(64<<10, b.bdp()/2), 512<<10))\n"
     "\t\tdelta := rem / minBytes\n"
     "\t\tswitch phase {\n"
     "\t\tcase 0:\n"
     "\t\t\tif b.fateRuns > 0 {\n"
     "\t\t\t\tw := 0.25\n"
     "\t\t\t\tif b.fateRuns == 1 { w = 1.0 }\n"
     "\t\t\t\tb.lossDown = max(0, b.lossDown-delta*w)\n"
     "\t\t\t}\n"
     "\t\tcase 1:\n"
     "\t\t\tif b.cruiseRuns > 0 {\n"
     "\t\t\t\tw := 0.25\n"
     "\t\t\t\tif b.cruiseRuns == 1 { w = 1.0 }\n"
     "\t\t\t\tb.lossUp = max(0, b.lossUp-delta*w)\n"
     "\t\t\t}\n"
     "\t\t}\n"
     "\t}\n"
     "\tb.foldFate()\n"
     "}"),
    ("func (b *bbr) foldFate() {\n\tconst minBytes = 64 << 10",
     "func (b *bbr) foldFate() {\n\tminBytes := float64(min(max(64<<10, b.bdp()/2), 512<<10))"),
    ("func (b *bbr) enterProbeBW(now time.Time) {\n\tb.mode, b.cwndGain = bbrProbeBW, 2\n\tb.cycleIdx = 2 + b.rng.Intn(6) // start anywhere but the probe and the drain after it\n\tb.pacingGain = probeBWGains[b.cycleIdx]\n\tb.cycleAt = now\n}\n\nfunc (b *bbr) advanceCycle(now time.Time, inflight int) {\n\telapsed := now.Sub(b.cycleAt) > b.minRTT\n\tswitch b.pacingGain {\n\tcase 1.25:\n\t\tif !elapsed || inflight < b.bdpGain(1.25) {\n\t\t\treturn\n\t\t}\n\tcase 0.75:\n\t\tif !elapsed && inflight > b.bdp() {\n\t\t\treturn\n\t\t}\n\tdefault:\n\t\tif !elapsed {\n\t\t\treturn\n\t\t}\n\t}\n\tb.cycleIdx = (b.cycleIdx + 1) % len(probeBWGains)\n\tb.pacingGain = probeBWGains[b.cycleIdx]\n\tb.cycleAt = now\n}",
     "func (b *bbr) enterProbeBW(now time.Time) {\n\tb.mode, b.cwndGain = bbrProbeBW, 2\n\tb.cycleIdx = 5 + b.rng.Intn(3)\n\tb.pacingGain = probeBWGains[b.cycleIdx]\n\tb.probeStartBw = 0\n\tb.probeStreak = 0\n\tb.probeLost = 0\n\tb.cycleAt = now\n}\n\nfunc (b *bbr) advanceCycle(now time.Time, inflight int) {\n\telapsed := now.Sub(b.cycleAt) > b.minRTT\n\tswitch {\n\tcase b.pacingGain > 1:\n\t\tif !elapsed || inflight < b.bdpGain(b.pacingGain) {\n\t\t\treturn\n\t\t}\n\t\trttSample := b.roundMinRTT\n\t\tif rttSample == 0 {\n\t\t\trttSample = b.lastRoundMinRTT\n\t\t}\n\t\tqueueOK := b.minRTT == 0 || rttSample == 0 || rttSample <= time.Duration(float64(b.minRTT)*startupQueueRTT)+2*time.Millisecond\n\t\tif !b.congested && queueOK && b.probeLost == 0 && b.roundFate.lost == 0 && b.probeStartBw > 0 && b.bw.get() >= b.probeStartBw*1.15 && b.probeStreak < 3 {\n\t\t\tb.probeStreak++\n\t\t\tb.probeStartBw = b.bw.get()\n\t\t\tb.probeLost = 0\n\t\t\tb.pacingGain = 1.25\n\t\t\tb.cwndGain = 2\n\t\t\tb.cycleAt = now\n\t\t\treturn\n\t\t}\n\t\tb.probeStreak = 0\n\t\tb.probeStartBw = 0\n\t\tb.probeLost = 0\n\t\tb.cwndGain = 2\n\tcase b.pacingGain < 1:\n\t\tif !elapsed && inflight > b.bdp() {\n\t\t\treturn\n\t\t}\n\tdefault:\n\t\tif !elapsed {\n\t\t\treturn\n\t\t}\n\t}\n\tb.cycleIdx = (b.cycleIdx + 1) % len(probeBWGains)\n\tb.pacingGain = probeBWGains[b.cycleIdx]\n\tb.cwndGain = 2\n\tif b.cycleIdx == 0 {\n\t\tb.probeStartBw = b.bw.get()\n\t\tb.probeStreak = 0\n\t\tb.probeLost = 0\n\t}\n\tb.cycleAt = now\n}"),
])

patch("internal/stream/reorder.go", [
    ("type reorder struct {\n"
     "\twiden     int // the time threshold's extra, in quarters of the minimum round trip\n"
     "\trecent    [64]uint64\n"
     "\tnext      int\n"
     "\tquietFrom time.Time // since when no packet found lost has turned up\n"
     "}\n\n"
     "const (\n"
     "\tmaxReorderWiden  = 4\n"
     "\treorderQuietRTTs = 64\n"
     ")\n\n"
     "// countRule says whether packets acknowledged after one may declare it lost.\n"
     "func (r *reorder) countRule() bool { return r.widen == 0 }\n\n"
     "// extra is how much the time threshold is widened.\n"
     "func (r *reorder) extra(minRTT time.Duration) time.Duration {\n"
     "\treturn minRTT / 4 * time.Duration(r.widen)\n"
     "}\n\n"
     "// declared notes a packet found lost; repairable says a tail repair covers it.\n"
     "func (r *reorder) declared(pn uint64, repairable bool) {\n"
     "\tif repairable {\n"
     "\t\treturn\n"
     "\t}\n"
     "\tr.recent[r.next] = pn + 1 // 0 is an empty slot\n"
     "\tr.next = (r.next + 1) % len(r.recent)\n"
     "}\n\n"
     "// covered notes a packet that a round of tail repairs covers. One found lost\n"
     "// before is forgotten: the repairs went out at the burst's end, after its\n"
     "// loss was known from the packets behind it, and the receiver may rebuild it\n"
     "// from them.\n"
     "func (r *reorder) covered(pn uint64) {\n"
     "\tfor i, v := range r.recent {\n"
     "\t\tif v == pn+1 {\n"
     "\t\t\tr.recent[i] = 0\n"
     "\t\t}\n"
     "\t}\n"
     "}\n\n"
     "// acked looks for packets found lost among those an ACK covers, widens the\n"
     "// time threshold for each, and says how many there were.\n"
     "func (r *reorder) acked(ranges []ackRange, now time.Time) int {\n"
     "\tn := 0\n"
     "\tfor i, v := range r.recent {\n"
     "\t\tif v == 0 || !inRanges(ranges, v-1) {\n"
     "\t\t\tcontinue\n"
     "\t\t}\n"
     "\t\tr.recent[i] = 0\n"
     "\t\tn++\n"
     "\t\tr.widen = min(r.widen+1, maxReorderWiden)\n"
     "\t\tr.quietFrom = now\n"
     "\t}\n"
     "\treturn n\n"
     "}",
     "type lostRecord struct {\n"
     "\tpn     uint64\n"
     "\tphase  uint8\n"
     "\tsize   int\n"
     "\tcopied bool\n"
     "}\n\n"
     "type reorder struct {\n"
     "\twiden     int\n"
     "\trecent    [64]lostRecord\n"
     "\tnext      int\n"
     "\tquietFrom time.Time\n"
     "}\n\n"
     "const (\n"
     "\tmaxReorderWiden  = 4\n"
     "\treorderQuietRTTs = 64\n"
     ")\n\n"
     "func (r *reorder) countRule() bool { return r.widen == 0 }\n\n"
     "func (r *reorder) extra(minRTT time.Duration) time.Duration {\n"
     "\treturn minRTT / 4 * time.Duration(r.widen)\n"
     "}\n\n"
     "func (r *reorder) declared(pn uint64, repairable bool) {\n"
     "\tr.declaredMeta(pn, repairable, phaseUncounted, 0, true)\n"
     "}\n\n"
     "func (r *reorder) declaredMeta(pn uint64, repairable bool, phase uint8, size int, copied bool) {\n"
     "\tif repairable {\n"
     "\t\treturn\n"
     "\t}\n"
     "\tr.recent[r.next] = lostRecord{pn: pn + 1, phase: phase, size: size, copied: copied}\n"
     "\tr.next = (r.next + 1) % len(r.recent)\n"
     "}\n\n"
     "func (r *reorder) covered(pn uint64) {\n"
     "\tfor i := range r.recent {\n"
     "\t\tif r.recent[i].pn == pn+1 {\n"
     "\t\t\tr.recent[i] = lostRecord{}\n"
     "\t\t}\n"
     "\t}\n"
     "}\n\n"
     "func (r *reorder) acked(ranges []ackRange, now time.Time) int {\n"
     "\treturn len(r.ackedRecords(ranges, now))\n"
     "}\n\n"
     "func (r *reorder) ackedRecords(ranges []ackRange, now time.Time) []lostRecord {\n"
     "\tvar out []lostRecord\n"
     "\tfor i, rec := range r.recent {\n"
     "\t\tif rec.pn == 0 || !inRanges(ranges, rec.pn-1) {\n"
     "\t\t\tcontinue\n"
     "\t\t}\n"
     "\t\tr.recent[i] = lostRecord{}\n"
     "\t\trec.pn--\n"
     "\t\tout = append(out, rec)\n"
     "\t\tr.widen = min(r.widen+1, maxReorderWiden)\n"
     "\t\tr.quietFrom = now\n"
     "\t}\n"
     "\treturn out\n"
     "}"),
])

patch("internal/stream/tail.go", [
    ("func (c *Conn) tailOnFate(lost bool) {\n"
     "\tt := &c.tail\n"
     "\tx := 0.0\n"
     "\tif lost {\n"
     "\t\tx = 1\n"
     "\t}\n"
     "\tif t.lossSeen < lossSpan {\n"
     "\t\tt.lossSeen++\n"
     "\t}\n"
     "\tt.lossEWMA += (x - t.lossEWMA) / float64(t.lossSeen)\n"
     "}",
     "func (c *Conn) tailOnFate(lost bool) {\n"
     "\tt := &c.tail\n"
     "\tx := 0.0\n"
     "\tif lost {\n"
     "\t\tx = 1\n"
     "\t}\n"
     "\tif t.lossSeen < lossSpan {\n"
     "\t\tt.lossSeen++\n"
     "\t}\n"
     "\tt.lossEWMA += (x - t.lossEWMA) / float64(t.lossSeen)\n"
     "}\n\n"
     "func (c *Conn) tailOnSpurious() {\n"
     "\tt := &c.tail\n"
     "\tif t.lossSeen <= 0 {\n"
     "\t\treturn\n"
     "\t}\n"
     "\tt.lossEWMA = max(0, t.lossEWMA-1.0/float64(t.lossSeen))\n"
     "}"),
    ("\t\tc.tailRebuilt++\n"
     "\t\tc.rebuiltReport(pns[i])\n"
     "\t\tc.onPacket(append(append([]byte(nil), h[0]...), h[1]...), now)",
     "\t\tc.tailRebuilt++\n"
     "\t\tc.rebuiltReport(pns[i])\n"
     "\t\tc.inTailDecode = true\n"
     "\t\tc.onPacket(append(append([]byte(nil), h[0]...), h[1]...), now)\n"
     "\t\tc.inTailDecode = false"),
])

patch("internal/stream/conn.go", [
    ("\t// SendBuffer bounds the bytes a stream holds that the peer has not yet\n"
     "\t// acknowledged; Write blocks beyond it.\n"
     "\tSendBuffer int",
     "\tSendBuffer     int\n"
     "\tSendBufferFunc func(activeStreams int) int"),
    ("\tmu      sync.Mutex // guards streams, nextID, closed\n"
     "\tstreams map[uint64]*Stream\n"
     "\tnextID  uint64\n"
     "\tclosed  bool",
     "\tmu          sync.Mutex\n"
     "\tstreams     map[uint64]*Stream\n"
     "\tstreamCount atomic.Int32\n"
     "\tnextID      uint64\n"
     "\tclosed      bool"),
    ("\tackDue       time.Time\n\tackNow       bool",
     "\tackDue        time.Time\n\tlastAckAt     time.Time\n\tlastReorderAt time.Time\n\tinTailDecode  bool\n\tackNow        bool"),
    ("func (c *Conn) Open(addr string) (*Stream, error) {\n"
     "\tif len(addr) > 255 {\n"
     "\t\treturn nil, errors.New(\"stream: address too long\")\n"
     "\t}\n"
     "\tc.mu.Lock()\n"
     "\tif c.closed {\n"
     "\t\tc.mu.Unlock()\n"
     "\t\treturn nil, ErrClosed\n"
     "\t}\n"
     "\ts := newStream(c, c.nextID, addr, true)\n"
     "\tc.nextID += 2\n"
     "\tc.streams[s.id] = s\n"
     "\tc.mu.Unlock()",
     "func (c *Conn) sendBufferLimit() int {\n"
     "\tif c.cfg.SendBufferFunc != nil {\n"
     "\t\tif n := c.cfg.SendBufferFunc(int(c.streamCount.Load())); n > 0 {\n"
     "\t\t\treturn n\n"
     "\t\t}\n"
     "\t}\n"
     "\treturn c.cfg.SendBuffer\n"
     "}\n\n"
     "func (c *Conn) Open(addr string) (*Stream, error) {\n"
     "\tif len(addr) > 255 {\n"
     "\t\treturn nil, errors.New(\"stream: address too long\")\n"
     "\t}\n"
     "\tc.mu.Lock()\n"
     "\tif c.closed {\n"
     "\t\tc.mu.Unlock()\n"
     "\t\treturn nil, ErrClosed\n"
     "\t}\n"
     "\ts := newStream(c, c.nextID, addr, true)\n"
     "\tc.nextID += 2\n"
     "\tc.streams[s.id] = s\n"
     "\tc.streamCount.Store(int32(len(c.streams)))\n"
     "\tc.mu.Unlock()"),
    ("\tif pn > c.largestRecv || c.largestAt.IsZero() {\n"
     "\t\tif !c.largestAt.IsZero() && pn != c.largestRecv+1 {\n"
     "\t\t\tc.ackNow = true // a gap: tell the sender at once\n"
     "\t\t\t// and again once enough later packets are in for its rule to\n"
     "\t\t\t// take the missing one for lost, as TCP's duplicate ACKs do\n"
     "\t\t\tif m := c.largestRecv + 1; pn < m+packetThresh {\n"
     "\t\t\t\tc.gapAckAt = m + packetThresh\n"
     "\t\t\t}\n"
     "\t\t} else if c.gapAckAt != 0 && pn >= c.gapAckAt {\n"
     "\t\t\tc.ackNow = true\n"
     "\t\t\tc.gapAckAt = 0\n"
     "\t\t}\n"
     "\t\tc.largestRecv, c.largestAt = pn, now\n"
     "\t} else if eliciting {\n"
     "\t\tc.ackNow = true // late or repeated: the sender may be retransmitting already\n"
     "\t}",
     "\tif pn > c.largestRecv || c.largestAt.IsZero() {\n"
     "\t\tif !c.largestAt.IsZero() && pn != c.largestRecv+1 {\n"
     "\t\t\tc.wantGapAck(now, false)\n"
     "\t\t\tif m := c.largestRecv + 1; pn < m+packetThresh {\n"
     "\t\t\t\tc.gapAckAt = m + packetThresh\n"
     "\t\t\t}\n"
     "\t\t} else if c.gapAckAt != 0 && pn >= c.gapAckAt {\n"
     "\t\t\tc.wantGapAck(now, false)\n"
     "\t\t\tc.gapAckAt = 0\n"
     "\t\t}\n"
     "\t\tc.largestRecv, c.largestAt = pn, now\n"
     "\t} else {\n"
     "\t\treordered := !dup && !c.inTailDecode && pn < c.largestRecv\n"
     "\t\tif reordered {\n"
     "\t\t\tc.lastReorderAt = now\n"
     "\t\t}\n"
     "\t\tif eliciting {\n"
     "\t\t\tc.wantGapAck(now, reordered)\n"
     "\t\t}\n"
     "\t}"),
    ("func (c *Conn) stream(id uint64) *Stream {",
     "func (c *Conn) wantGapAck(now time.Time, reordered bool) {\n"
     "\tif !reordered && (c.lastReorderAt.IsZero() || now.Sub(c.lastReorderAt) >= time.Second) {\n"
     "\t\tc.ackNow = true\n"
     "\t\treturn\n"
     "\t}\n"
     "\tgapMin := min(max(c.ackDelay/2, time.Millisecond), 2*time.Millisecond)\n"
     "\tif c.lastAckAt.IsZero() || now.Sub(c.lastAckAt) >= gapMin || c.elicitedNoAk+1 >= max(2, c.ackThresh/2) {\n"
     "\t\tc.ackNow = true\n"
     "\t\treturn\n"
     "\t}\n"
     "\tdue := c.lastAckAt.Add(gapMin)\n"
     "\tif c.ackDue.IsZero() || due.Before(c.ackDue) {\n"
     "\t\tc.ackDue = due\n"
     "\t}\n"
     "}\n\n"
     "func (c *Conn) stream(id uint64) *Stream {"),
    ("\ts := newStream(c, id, \"\", false)\n\tc.streams[id] = s\n\treturn s",
     "\ts := newStream(c, id, \"\", false)\n\tc.streams[id] = s\n\tc.streamCount.Store(int32(len(c.streams)))\n\treturn s"),
    ("\tif n := c.reo.acked(f.ranges, now); n > 0 {\n"
     "\t\tc.spurious += uint64(n)\n"
     "\t\tc.note(\"%d packet(s) found lost were acknowledged after all: reordering; loss after 9/8 RTT + %d/4 min RTT\", n, c.reo.widen)\n"
     "\t}",
     "\tif sp := c.reo.ackedRecords(f.ranges, now); len(sp) > 0 {\n"
     "\t\tfor _, rec := range sp {\n"
     "\t\t\tif rec.size > 0 {\n"
     "\t\t\t\tc.cc.unrecordLoss(rec.phase, rec.size)\n"
     "\t\t\t\tif c.lostBytes >= uint64(rec.size) {\n"
     "\t\t\t\t\tc.lostBytes -= uint64(rec.size)\n"
     "\t\t\t\t}\n"
     "\t\t\t}\n"
     "\t\t\tif !rec.copied {\n"
     "\t\t\t\tc.tailOnSpurious()\n"
     "\t\t\t}\n"
     "\t\t}\n"
     "\t\tc.spurious += uint64(len(sp))\n"
     "\t\tc.note(\"%d packet(s) found lost were acknowledged after all: reordering; loss after 9/8 RTT + %d/4 min RTT\", len(sp), c.reo.widen)\n"
     "\t}"),
    ("\t\tif !p.copied {\n\t\t\tc.tailOnFate(p.gapSeen || p.rebuilt) // lost on the way, whether rebuilt or not\n\t\t}",
     "\t\tif !p.copied {\n\t\t\tc.tailOnFate((p.gapSeen && !p.repairedAt.IsZero()) || p.rebuilt)\n\t\t}"),
    ("\t\t\tc.reo.declared(p.pn, !p.repairedAt.IsZero())",
     "\t\t\tc.reo.declaredMeta(p.pn, !p.repairedAt.IsZero(), p.phase, p.size, p.copied)"),
    ("\tif hasAck {\n\t\tc.ackNow, c.ackDue, c.elicitedNoAk = false, time.Time{}, 0\n\t\tc.rebuiltSent()",
     "\tif hasAck {\n\t\tc.ackNow, c.ackDue, c.elicitedNoAk = false, time.Time{}, 0\n\t\tc.lastAckAt = now\n\t\tc.rebuiltSent()"),
    ("\t\tif done {\n\t\t\tc.connConsumedBase += consumed\n\t\t\tdelete(c.streams, id)",
     "\t\tif done {\n\t\t\tc.connConsumedBase += consumed\n\t\t\tdelete(c.streams, id)\n\t\t\tc.streamCount.Store(int32(len(c.streams)))"),
])

patch("internal/stream/stream.go", [
    ("\tfor len(p) > 0 {\n"
     "\t\tfor s.err == nil && !s.writeClosed && s.sendQ.len() >= s.c.cfg.SendBuffer {\n"
     "\t\t\ts.cond.Wait()\n"
     "\t\t}\n"
     "\t\tif s.err != nil {\n"
     "\t\t\treturn n, s.err\n"
     "\t\t}\n"
     "\t\tif s.writeClosed {\n"
     "\t\t\treturn n, net.ErrClosed\n"
     "\t\t}\n"
     "\t\ttake := s.c.cfg.SendBuffer - s.sendQ.len()\n"
     "\t\tif take > len(p) {\n"
     "\t\t\ttake = len(p)\n"
     "\t\t}",
     "\tfor len(p) > 0 {\n"
     "\t\tlimit := s.c.sendBufferLimit()\n"
     "\t\tfor s.err == nil && !s.writeClosed && s.sendQ.len() >= limit {\n"
     "\t\t\ts.cond.Wait()\n"
     "\t\t\tlimit = s.c.sendBufferLimit()\n"
     "\t\t}\n"
     "\t\tif s.err != nil {\n"
     "\t\t\treturn n, s.err\n"
     "\t\t}\n"
     "\t\tif s.writeClosed {\n"
     "\t\t\treturn n, net.ErrClosed\n"
     "\t\t}\n"
     "\t\ttake := limit - s.sendQ.len()\n"
     "\t\tif take <= 0 {\n"
     "\t\t\tcontinue\n"
     "\t\t}\n"
     "\t\tif take > len(p) {\n"
     "\t\t\ttake = len(p)\n"
     "\t\t}"),
])

patch("internal/stream/resume.go", [
    ("\t\tif c.minRTT < lo || c.minRTT > hi {\n"
     "\t\t\tcr.state, cr.outcome = crDone, \"not used: the round trip differs\"\n"
     "\t\t\treturn\n"
     "\t\t}\n"
     "\t\tc.cc.jump(cr.hint, c.minRTT)",
     "\t\tif c.minRTT < lo || c.minRTT > hi {\n"
     "\t\t\tcr.state, cr.outcome = crDone, \"not used: the round trip differs\"\n"
     "\t\t\treturn\n"
     "\t\t}\n"
     "\t\tif initRate := float64(c.cc.initCwnd) / c.minRTT.Seconds(); crRetreatShare*cr.hint.Bandwidth <= initRate {\n"
     "\t\t\tcr.state, cr.outcome = crDone, \"not used: remembered rate below initial window\"\n"
     "\t\t\treturn\n"
     "\t\t}\n"
     "\t\tc.cc.jump(cr.hint, c.minRTT, now)"),
    ("\t} else {\n\t\tc.cc.resumeStartup(cr.hint.Bandwidth)\n\t\tcr.outcome = \"validated\"\n\t}",
     "\t} else {\n\t\tc.cc.resumeStartup(0)\n\t\tcr.outcome = \"validated\"\n\t}"),
    ("func (b *bbr) jump(r Resume, rtt time.Duration) {\n"
     "\tb.bw.update(b.round, crRetreatShare*r.Bandwidth)\n"
     "\tif b.minRTT == 0 || rtt < b.minRTT {\n"
     "\t\tb.minRTT = rtt\n"
     "\t}",
     "func (b *bbr) jump(r Resume, rtt time.Duration, now time.Time) {\n"
     "\tb.bw.update(b.round, crRetreatShare*r.Bandwidth)\n"
     "\tif b.minRTT == 0 || rtt < b.minRTT {\n"
     "\t\tb.minRTT, b.minAt = rtt, now\n"
     "\t} else if b.minAt.IsZero() {\n"
     "\t\tb.minAt = now\n"
     "\t}"),
])

patch("relay/pathmemory.go", [
    ("const (\n\tpathMemoryLife = time.Hour // a path's rate is not trusted longer than this\n\tpathMemoryMax  = 4096 * 3  // three widths of up to 4096 clients\n)",
     "const (\n\tpathMemoryLife  = time.Hour\n\tpathMemoryMax   = 4096 * 3\n\tpathMemoryMinBw = 512 << 10\n)"),
    ("func (s *Server) rememberPath(key *serverKey, a netip.Addr, st rstream.Stats, now time.Time) {\n"
     "\tif !st.Filled || st.Bandwidth <= 0 || st.MinRTT <= 0 {\n"
     "\t\treturn\n"
     "\t}\n"
     "\tkeys := pathKeys(key, a)\n"
     "\ts.streamMu.Lock()\n"
     "\tdefer s.streamMu.Unlock()\n"
     "\tif s.pathMem == nil {\n"
     "\t\ts.pathMem = make(map[pathKey]pathMemory)\n"
     "\t}\n"
     "\tfor _, k := range keys {\n"
     "\t\tif _, ok := s.pathMem[k]; !ok && len(s.pathMem) >= pathMemoryMax {\n"
     "\t\t\tfor old, m := range s.pathMem { // full: drop what is past trusting, or one at random\n"
     "\t\t\t\tif now.Sub(m.at) > pathMemoryLife || len(s.pathMem) >= pathMemoryMax {\n"
     "\t\t\t\t\tdelete(s.pathMem, old)\n"
     "\t\t\t\t}\n"
     "\t\t\t\tif len(s.pathMem) < pathMemoryMax {\n"
     "\t\t\t\t\tbreak\n"
     "\t\t\t\t}\n"
     "\t\t\t}\n"
     "\t\t}\n"
     "\t\ts.pathMem[k] = pathMemory{rstream.Resume{Bandwidth: st.Bandwidth, MinRTT: st.MinRTT, Loss: max(st.Loss, 0), Seen: st.PacketLoss}, now}\n"
     "\t}\n"
     "}",
     "func (s *Server) rememberPath(key *serverKey, a netip.Addr, st rstream.Stats, now time.Time) {\n"
     "\tif !st.Filled || st.Bandwidth < pathMemoryMinBw || st.MinRTT <= 0 {\n"
     "\t\treturn\n"
     "\t}\n"
     "\tkeys := pathKeys(key, a)\n"
     "\ts.streamMu.Lock()\n"
     "\tdefer s.streamMu.Unlock()\n"
     "\tif s.pathMem == nil {\n"
     "\t\ts.pathMem = make(map[pathKey]pathMemory)\n"
     "\t}\n"
     "\tfor i, k := range keys {\n"
     "\t\tif prev, ok := s.pathMem[k]; ok {\n"
     "\t\t\tif i > 0 && now.Sub(prev.at) <= pathMemoryLife && st.Bandwidth < prev.r.Bandwidth {\n"
     "\t\t\t\tcontinue\n"
     "\t\t\t}\n"
     "\t\t} else if len(s.pathMem) >= pathMemoryMax {\n"
     "\t\t\tfor old, m := range s.pathMem {\n"
     "\t\t\t\tif now.Sub(m.at) > pathMemoryLife || len(s.pathMem) >= pathMemoryMax {\n"
     "\t\t\t\t\tdelete(s.pathMem, old)\n"
     "\t\t\t\t}\n"
     "\t\t\t\tif len(s.pathMem) < pathMemoryMax {\n"
     "\t\t\t\t\tbreak\n"
     "\t\t\t\t}\n"
     "\t\t\t}\n"
     "\t\t}\n"
     "\t\ts.pathMem[k] = pathMemory{rstream.Resume{Bandwidth: st.Bandwidth, MinRTT: st.MinRTT, Loss: max(st.Loss, 0), Seen: st.PacketLoss}, now}\n"
     "\t}\n"
     "}"),
])

# 3c. relay/streams.go: 按入向 path 绑定流回程 (EncodeStreamOn) + 按活跃流数动态伸缩 SendBuffer
patch("relay/streams.go", [
    ("\t\"os\"\n\t\"strings\"",
     "\t\"os\"\n\t\"runtime/debug\"\n\t\"strings\""),
    ("type serverStreams struct {\n"
     "\tconn *rstream.Conn\n"
     "\tcur  atomic.Pointer[serverSession] // the session the client last sent a stream packet on\n\n"
     "\t// Used by the connection's goroutine alone, for SendBatch.\n"
     "\tbatch *batchWriter\n"
     "\twires [][]byte\n"
     "\taddrs []*net.UDPAddr\n"
     "}\n\n"
     "// onStream hands a stream packet to its client's stream connection, starting\n"
     "// one for a token not seen before.\n"
     "func (s *Server) onStream(ctx context.Context, ss *serverSession, ev link.Event) {\n"
     "\tif !s.cfg.Streams {\n"
     "\t\treturn\n"
     "\t}\n"
     "\tk := streamKey{ss.key, ev.Token}\n"
     "\ts.streamMu.Lock()\n"
     "\tst := s.streamConns[k]\n"
     "\ts.streamMu.Unlock()\n"
     "\tif st == nil {\n"
     "\t\tst = s.newServerStreams(ctx, k, ss, ev.Token)\n"
     "\t}\n"
     "\tst.cur.Store(ss)\n"
     "\tst.conn.Receive(ev.Data)\n"
     "}\n\n"
     "// newServerStreams starts the stream connection for a token not seen before\n"
     "// (or returns the one another packet just started).\n"
     "func (s *Server) newServerStreams(ctx context.Context, k streamKey, ss *serverSession, token uint32) *serverStreams {\n"
     "\tvar addr netip.Addr\n"
     "\tif peer, _ := ss.snapshot(); peer != nil {\n"
     "\t\taddr = peer.AddrPort().Addr().Unmap()\n"
     "\t}\n"
     "\tresume, level := s.recallPath(ss.key, addr, time.Now())\n"
     "\ts.streamMu.Lock()\n"
     "\tdefer s.streamMu.Unlock()\n"
     "\tst := s.streamConns[k]\n"
     "\tif st == nil {\n"
     "\t\tif s.streamConns == nil {\n"
     "\t\t\ts.streamConns = make(map[streamKey]*serverStreams)\n"
     "\t\t}\n"
     "\t\tst = &serverStreams{batch: newBatchWriter(s.conn)}\n"
     "\t\tst.cur.Store(ss)\n"
     "\t\tvar sendBatch func([][]byte) error\n"
     "\t\tif st.batch != nil {\n"
     "\t\t\tsendBatch = func(pkts [][]byte) error { return s.sendStreamBatch(st, token, pkts) }\n"
     "\t\t}\n"
     "\t\tst.conn = rstream.New(rstream.Config{\n"
     "\t\t\tClient:      false,\n"
     "\t\t\tSend:        func(p []byte) error { return s.sendStream(st, token, p) },\n"
     "\t\t\tSendBatch:   sendBatch,\n"
     "\t\t\tMaxPacket:   func() int { return st.cur.Load().link.MaxStreamPayload() },\n"
     "\t\t\tInitialRTT:  ss.link.MinRTT(),\n"
     "\t\t\tIdleTimeout: streamIdle,\n"
     "\t\t\tTailRepair:  !s.cfg.NoTailRepair,\n"
     "\t\t\tResume:      resume,\n"
     "\t\t\tLogf:        s.cfg.logf,\n"
     "\t\t})\n"
     "\t\ts.streamConns[k] = st\n"
     "\t\tgo s.acceptStreams(ctx, k, st)\n"
     "\t\tgo s.watchPath(ss.key, addr, level, st.conn)\n"
     "\t\ttraceStream(s.cfg.logf, fmt.Sprintf(\"to %v\", addr), st.conn)\n"
     "\t}\n"
     "\treturn st\n"
     "}\n\n"
     "func (s *Server) sendStream(st *serverStreams, token uint32, p []byte) error {\n"
     "\tss := st.cur.Load()\n"
     "\tw, err := ss.link.EncodeStream(token, p)\n"
     "\tif err != nil {\n"
     "\t\treturn err\n"
     "\t}\n"
     "\tss.touch(0, nil)\n"
     "\tpeer, _ := ss.snapshot()\n"
     "\t_, err = s.writeTo(ss, w, peer)\n"
     "\treturn err\n"
     "}\n\n"
     "// sendStreamBatch seals stream packets and sends them in one system call.\n"
     "func (s *Server) sendStreamBatch(st *serverStreams, token uint32, pkts [][]byte) error {\n"
     "\tss := st.cur.Load()\n"
     "\tss.touch(0, nil)\n"
     "\tpeer, _ := ss.snapshot()\n"
     "\tst.wires, st.addrs = st.wires[:0], st.addrs[:0]\n"
     "\tvar firstErr error\n"
     "\tfor _, p := range pkts {\n"
     "\t\tw, err := ss.link.EncodeStream(token, p)",
     "type serverStreams struct {\n"
     "\tconn     *rstream.Conn\n"
     "\tcur      atomic.Pointer[serverSession]\n"
     "\tlastPath atomic.Uint32\n"
     "\thasPath  atomic.Bool\n"
     "\tbatch    *batchWriter\n"
     "\twires    [][]byte\n"
     "\taddrs    []*net.UDPAddr\n"
     "}\n\n"
     "func serverSendBuffer(memLimit int64, activeStreams int) int {\n"
     "\tif memLimit > 0 && memLimit <= 256<<20 {\n"
     "\t\tswitch {\n"
     "\t\tcase activeStreams <= 2:\n"
     "\t\t\treturn 4 << 20\n"
     "\t\tcase activeStreams <= 4:\n"
     "\t\t\treturn 2 << 20\n"
     "\t\tdefault:\n"
     "\t\t\treturn 1 << 20\n"
     "\t\t}\n"
     "\t}\n"
     "\tif activeStreams <= 4 {\n"
     "\t\treturn 6 << 20\n"
     "\t}\n"
     "\treturn 4 << 20\n"
     "}\n\n"
     "func (s *Server) onStream(ctx context.Context, ss *serverSession, ev link.Event, path uint8) {\n"
     "\tif !s.cfg.Streams {\n"
     "\t\treturn\n"
     "\t}\n"
     "\tk := streamKey{ss.key, ev.Token}\n"
     "\ts.streamMu.Lock()\n"
     "\tst := s.streamConns[k]\n"
     "\ts.streamMu.Unlock()\n"
     "\tif st == nil {\n"
     "\t\tst = s.newServerStreams(ctx, k, ss, ev.Token, path)\n"
     "\t}\n"
     "\tst.cur.Store(ss)\n"
     "\tst.lastPath.Store(uint32(path))\n"
     "\tst.hasPath.Store(true)\n"
     "\tst.conn.Receive(ev.Data)\n"
     "}\n\n"
     "func (s *Server) newServerStreams(ctx context.Context, k streamKey, ss *serverSession, token uint32, path uint8) *serverStreams {\n"
     "\tvar addr netip.Addr\n"
     "\tif peer, _ := ss.snapshot(); peer != nil {\n"
     "\t\taddr = peer.AddrPort().Addr().Unmap()\n"
     "\t}\n"
     "\tresume, level := s.recallPath(ss.key, addr, time.Now())\n"
     "\ts.streamMu.Lock()\n"
     "\tdefer s.streamMu.Unlock()\n"
     "\tst := s.streamConns[k]\n"
     "\tif st == nil {\n"
     "\t\tif s.streamConns == nil {\n"
     "\t\t\ts.streamConns = make(map[streamKey]*serverStreams)\n"
     "\t\t}\n"
     "\t\tst = &serverStreams{batch: newBatchWriter(s.conn)}\n"
     "\t\tst.cur.Store(ss)\n"
     "\t\tst.lastPath.Store(uint32(path))\n"
     "\t\tst.hasPath.Store(true)\n"
     "\t\tvar sendBatch func([][]byte) error\n"
     "\t\tif st.batch != nil {\n"
     "\t\t\tsendBatch = func(pkts [][]byte) error { return s.sendStreamBatch(st, token, pkts) }\n"
     "\t\t}\n"
     "\t\tmemLimit := debug.SetMemoryLimit(-1)\n"
     "\t\tsendBufFn := func(connStreams int) int {\n"
     "\t\t\tn := max(connStreams, int(s.activeStreams.Load()))\n"
     "\t\t\tif n < 1 { n = 1 }\n"
     "\t\t\treturn serverSendBuffer(memLimit, n)\n"
     "\t\t}\n"
     "\t\tst.conn = rstream.New(rstream.Config{\n"
     "\t\t\tClient:         false,\n"
     "\t\t\tSend:           func(p []byte) error { return s.sendStream(st, token, p) },\n"
     "\t\t\tSendBatch:      sendBatch,\n"
     "\t\t\tMaxPacket:      func() int { return st.cur.Load().link.MaxStreamPayload() },\n"
     "\t\t\tSendBuffer:     sendBufFn(1),\n"
     "\t\t\tSendBufferFunc: sendBufFn,\n"
     "\t\t\tInitialRTT:     ss.link.MinRTT(),\n"
     "\t\t\tIdleTimeout:    streamIdle,\n"
     "\t\t\tTailRepair:     !s.cfg.NoTailRepair,\n"
     "\t\t\tResume:         resume,\n"
     "\t\t\tLogf:           s.cfg.logf,\n"
     "\t\t})\n"
     "\t\ts.streamConns[k] = st\n"
     "\t\tgo s.acceptStreams(ctx, k, st)\n"
     "\t\tgo s.watchPath(ss.key, addr, level, st.conn)\n"
     "\t\ttraceStream(s.cfg.logf, fmt.Sprintf(\"to %v\", addr), st.conn)\n"
     "\t}\n"
     "\treturn st\n"
     "}\n\n"
     "func encodeServerStream(ss *serverSession, st *serverStreams, token uint32, p []byte) ([]byte, error) {\n"
     "\tif st.hasPath.Load() {\n"
     "\t\tif path := uint8(st.lastPath.Load()); path == 0 || ss.pathAddr(path) != nil {\n"
     "\t\t\treturn ss.link.EncodeStreamOn(path, token, p)\n"
     "\t\t}\n"
     "\t}\n"
     "\treturn ss.link.EncodeStream(token, p)\n"
     "}\n\n"
     "func (s *Server) sendStream(st *serverStreams, token uint32, p []byte) error {\n"
     "\tss := st.cur.Load()\n"
     "\tw, err := encodeServerStream(ss, st, token, p)\n"
     "\tif err != nil {\n"
     "\t\treturn err\n"
     "\t}\n"
     "\tss.touch(0, nil)\n"
     "\tpeer, _ := ss.snapshot()\n"
     "\t_, err = s.writeTo(ss, w, peer)\n"
     "\treturn err\n"
     "}\n\n"
     "func (s *Server) sendStreamBatch(st *serverStreams, token uint32, pkts [][]byte) error {\n"
     "\tss := st.cur.Load()\n"
     "\tss.touch(0, nil)\n"
     "\tpeer, _ := ss.snapshot()\n"
     "\tst.wires, st.addrs = st.wires[:0], st.addrs[:0]\n"
     "\tvar firstErr error\n"
     "\tfor _, p := range pkts {\n"
     "\t\tw, err := encodeServerStream(ss, st, token, p)"),
    ("\t\tgo s.serveStream(ctx, str)",
     "\t\ts.activeStreams.Add(1)\n\t\tgo func() {\n\t\t\tdefer s.activeStreams.Add(-1)\n\t\t\ts.serveStream(ctx, str)\n\t\t}()"),
])

# 4. relay/masquerade.go + relay/stream.go + streamconn/streamconn.go + cmd/tsubasa-tun/main.go:
#    TCP/TLS 主动探测伪装 (-tcp-masquerade) 与 HTTP/1.1 ALPN 支持
(root / "relay/masquerade.go").write_text('''// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
\t"context"
\t"io"
\t"log"
\t"net"
\t"net/http"
\t"net/http/httputil"
\t"net/url"
\t"sync"
\t"time"
)

type prefixConn struct {
\tnet.Conn
\tpre  []byte
\tdone chan struct{}
\tonce sync.Once
}

func (c *prefixConn) Read(p []byte) (int, error) {
\tif len(c.pre) > 0 {
\t\tn := copy(p, c.pre)
\t\tc.pre = c.pre[n:]
\t\treturn n, nil
\t}
\treturn c.Conn.Read(p)
}

func (c *prefixConn) Close() error {
\tc.once.Do(func() { close(c.done) })
\treturn c.Conn.Close()
}

type singleConnListener struct {
\tmu   sync.Mutex
\tconn net.Conn
\tdone <-chan struct{}
\tctx  context.Context
\taddr net.Addr
}

func (l *singleConnListener) Accept() (net.Conn, error) {
\tl.mu.Lock()
\tc := l.conn
\tl.conn = nil
\tl.mu.Unlock()
\tif c != nil {
\t\treturn c, nil
\t}
\tselect {
\tcase <-l.done:
\tcase <-l.ctx.Done():
\t}
\treturn nil, net.ErrClosed
}

func (l *singleConnListener) Close() error   { return nil }
func (l *singleConnListener) Addr() net.Addr { return l.addr }

var (
\tmasqCacheMu sync.Mutex
\tmasqProxies = make(map[string]*httputil.ReverseProxy)
)

func getMasqueradeProxy(rawURL string) *httputil.ReverseProxy {
\tmasqCacheMu.Lock()
\tdefer masqCacheMu.Unlock()
\tif p, ok := masqProxies[rawURL]; ok {
\t\treturn p
\t}
\ttarget, err := url.Parse(rawURL)
\tif err != nil || target.Scheme == "" || target.Host == "" {
\t\treturn nil
\t}
\trp := &httputil.ReverseProxy{
\t\tRewrite: func(pr *httputil.ProxyRequest) {
\t\t\tpr.SetURL(target)
\t\t\tpr.Out.Host = target.Host
\t\t},
\t\tTransport: &http.Transport{
\t\t\tProxy:                 http.ProxyFromEnvironment,
\t\t\tDialContext:           (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
\t\t\tTLSHandshakeTimeout:   8 * time.Second,
\t\t\tResponseHeaderTimeout: 10 * time.Second,
\t\t\tMaxIdleConns:          16,
\t\t\tIdleConnTimeout:       30 * time.Second,
\t\t},
\t\tErrorLog: log.New(io.Discard, "", 0),
\t}
\tmasqProxies[rawURL] = rp
\treturn rp
}

func (s *StreamServer) serveMasquerade(ctx context.Context, conn net.Conn, pre []byte) {
\tproxy := getMasqueradeProxy(s.cfg.TCPMasquerade)
\tif proxy == nil {
\t\treturn
\t}
\t_ = conn.SetDeadline(time.Time{})
\tdone := make(chan struct{})
\tpc := &prefixConn{Conn: conn, pre: pre, done: done}
\tln := &singleConnListener{conn: pc, done: done, ctx: ctx, addr: conn.LocalAddr()}
\tsrv := &http.Server{
\t\tHandler:           proxy,
\t\tReadHeaderTimeout: 10 * time.Second,
\t\tIdleTimeout:       15 * time.Second,
\t\tErrorLog:          log.New(io.Discard, "", 0),
\t}
\t_ = srv.Serve(ln)
}
''')

patch("relay/stream.go", [
    ('\t"crypto/tls"\n\t"errors"\n\t"fmt"',
     '\t"crypto/tls"\n\t"encoding/binary"\n\t"errors"\n\t"fmt"\n\t"io"'),
    ('func (s *StreamServer) serve(ctx context.Context, conn net.Conn) {\n\tdefer conn.Close()',
     'func tuneStreamConn(conn net.Conn) {\n'
     '\traw := conn\n'
     '\tif tc, ok := conn.(*tls.Conn); ok { raw = tc.NetConn() }\n'
     '\ttc, ok := raw.(*net.TCPConn)\n'
     '\tif !ok { return }\n'
     '\t_ = tc.SetNoDelay(true)\n'
     '\t_ = tc.SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: 15 * time.Second, Interval: 5 * time.Second, Count: 3})\n'
     '}\n\n'
     'func markIPv4ECN(pkt []byte) bool {\n'
     '\tif len(pkt) < 20 || (pkt[0]>>4) != 4 { return false }\n'
     '\tecn := pkt[1] & 0x03\n'
     '\tif ecn == 0 { return false }\n'
     '\tif ecn == 3 { return true }\n'
     '\toldWord := uint16(pkt[0])<<8 | uint16(pkt[1])\n'
     '\tpkt[1] |= 0x03\n'
     '\tnewWord := uint16(pkt[0])<<8 | uint16(pkt[1])\n'
     '\toldSum := binary.BigEndian.Uint16(pkt[10:12])\n'
     '\tsum := uint32(^oldSum) + uint32(^oldWord) + uint32(newWord)\n'
     '\tfor (sum >> 16) != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }\n'
     '\tbinary.BigEndian.PutUint16(pkt[10:12], ^uint16(sum))\n'
     '\treturn true\n'
     '}\n\n'
     'func (s *StreamServer) serve(ctx context.Context, conn net.Conn) {\n\tdefer conn.Close()\n\ttuneStreamConn(conn)'),
    ('\t// Handshake. On any failure we just close — a prober gets nothing back,\n'
     '\t// exactly like the UDP path.\n'
     '\tif err := conn.SetDeadline(time.Now().Add(streamHandshakeTimeout)); err != nil {\n'
     '\t\treturn\n'
     '\t}\n'
     '\tbuf := make([]byte, maxDatagram)\n'
     '\tn, err := sc.ReadMsg(buf)\n'
     '\tif err != nil {\n'
     '\t\treturn\n'
     '\t}\n'
     '\tresp, sess, key, err := s.keys.accept(s.cfg, buf[:n], -1, conn.RemoteAddr())\n'
     '\tif err != nil {\n'
     '\t\tif n, due := s.keys.failed.count(time.Now()); due {\n'
     '\t\t\ts.cfg.logf("%d stream handshake(s) did not complete, the latest from %v: %v", n, conn.RemoteAddr(), err)\n'
     '\t\t}\n'
     '\t\tif resp != nil { // an answer that says why, for a peer that authenticated\n'
     '\t\t\t_ = sc.WriteMsg(resp)\n'
     '\t\t}\n'
     '\t\treturn\n'
     '\t}',
     '\t// Handshake with optional HTTP reverse-proxy masquerade for non-tsubasa probes.\n'
     '\tif err := conn.SetDeadline(time.Now().Add(streamHandshakeTimeout)); err != nil {\n'
     '\t\treturn\n'
     '\t}\n'
     '\tvar hdr [2]byte\n'
     '\tif _, err := io.ReadFull(conn, hdr[:]); err != nil {\n'
     '\t\treturn\n'
     '\t}\n'
     '\tmsgLen := int(binary.BigEndian.Uint16(hdr[:]))\n'
     '\tif msgLen < 72 || msgLen > 1024 {\n'
     '\t\tif s.cfg.TCPMasquerade != "" {\n'
     '\t\t\ts.serveMasquerade(ctx, conn, hdr[:])\n'
     '\t\t}\n'
     '\t\treturn\n'
     '\t}\n'
     '\tbuf := make([]byte, maxDatagram)\n'
     '\tif _, err := io.ReadFull(conn, buf[:msgLen]); err != nil {\n'
     '\t\treturn\n'
     '\t}\n'
     '\tresp, sess, key, err := s.keys.accept(s.cfg, buf[:msgLen], -1, conn.RemoteAddr())\n'
     '\tif err != nil {\n'
     '\t\tif n, due := s.keys.failed.count(time.Now()); due {\n'
     '\t\t\ts.cfg.logf("%d stream handshake(s) did not complete, the latest from %v: %v", n, conn.RemoteAddr(), err)\n'
     '\t\t}\n'
     '\t\tif resp != nil {\n'
     '\t\t\t_ = sc.WriteMsg(resp)\n'
     '\t\t\treturn\n'
     '\t\t}\n'
     '\t\tif s.cfg.TCPMasquerade != "" {\n'
     '\t\t\tpre := make([]byte, 2+msgLen)\n'
     '\t\t\tcopy(pre[:2], hdr[:])\n'
     '\t\t\tcopy(pre[2:], buf[:msgLen])\n'
     '\t\t\ts.serveMasquerade(ctx, conn, pre)\n'
     '\t\t}\n'
     '\t\treturn\n'
     '\t}'),
    ('\treplies := make(chan []byte, 256)\n'
     '\tdone, writerDone := make(chan struct{}), make(chan struct{})\n'
     '\tpulse := startStreamPulse(s.beat, done, l, sc, func(time.Duration) { _ = sc.Close() })\n'
     '\tdefer func() {\n'
     '\t\tclose(done)\n'
     '\t\t_ = sc.Close()\n'
     '\t\t<-writerDone\n'
     '\t\tpulse.wait()\n'
     '\t}()\n'
     '\tgo func() {\n'
     '\t\tdefer close(writerDone)\n'
     '\t\tfor {\n'
     '\t\t\tselect {\n'
     '\t\t\tcase <-done:\n'
     '\t\t\t\treturn\n'
     '\t\t\tcase reply := <-replies:\n'
     '\t\t\t\twires, err := l.Encode(reply)\n'
     '\t\t\t\tif err != nil {\n'
     '\t\t\t\t\tcontinue\n'
     '\t\t\t\t}\n'
     '\t\t\t\tif err := sc.SetWriteDeadline(time.Now().Add(s.cfg.idle())); err != nil {\n'
     '\t\t\t\t\t_ = sc.Close()\n'
     '\t\t\t\t\treturn\n'
     '\t\t\t\t}\n'
     '\t\t\t\tfor _, w := range wires {\n'
     '\t\t\t\t\tif err := sc.WriteMsg(w); err != nil {\n'
     '\t\t\t\t\t\t_ = sc.Close()\n'
     '\t\t\t\t\t\treturn\n'
     '\t\t\t\t\t}\n'
     '\t\t\t\t}\n'
     '\t\t\t}\n'
     '\t\t}\n'
     '\t}()',
     '\tconst (\n'
     '\t\thubReplyQueueCap  = 1024\n'
     '\t\thubWriteBatchMax  = 48\n'
     '\t\thubWriteBatchByte = 60 * 1024\n'
     '\t\thubECNMarkStart   = 128\n'
     '\t\thubEarlyDropStart = 256\n'
     '\t)\n'
     '\treplies := make(chan []byte, hubReplyQueueCap)\n'
     '\tdone, writerDone := make(chan struct{}), make(chan struct{})\n'
     '\ts.cfg.logf("stream session %d up from %v", l.ID(), sc.RemoteAddr())\n'
     '\tpulse := startStreamPulse(s.beat, done, l, sc, func(silent time.Duration) {\n'
     '\t\ts.cfg.logf("stream session %d silent for %v, closing", l.ID(), silent.Round(time.Millisecond))\n'
     '\t\t_ = sc.Close()\n'
     '\t})\n'
     '\tdefer func() {\n'
     '\t\tclose(done)\n'
     '\t\t_ = sc.Close()\n'
     '\t\t<-writerDone\n'
     '\t\tpulse.wait()\n'
     '\t\ts.cfg.logf("stream session %d closed (%v)", l.ID(), sc.RemoteAddr())\n'
     '\t}()\n'
     '\tgo func() {\n'
     '\t\tdefer close(writerDone)\n'
     '\t\tbatch := make([][]byte, 0, hubWriteBatchMax)\n'
     '\t\tvar lastDeadline time.Time\n'
     '\t\tfor {\n'
     '\t\t\tselect {\n'
     '\t\t\tcase <-done:\n'
     '\t\t\t\treturn\n'
     '\t\t\tcase reply := <-replies:\n'
     '\t\t\t\tbatch = batch[:0]\n'
     '\t\t\t\tbatchBytes := 0\n'
     '\t\t\t\tif wires, err := l.Encode(reply); err == nil {\n'
     '\t\t\t\t\tfor _, w := range wires {\n'
     '\t\t\t\t\t\tbatch = append(batch, w)\n'
     '\t\t\t\t\t\tbatchBytes += 2 + len(w)\n'
     '\t\t\t\t\t}\n'
     '\t\t\t\t}\n'
     '\t\t\tdrain:\n'
     '\t\t\t\tfor len(batch) < hubWriteBatchMax && batchBytes < hubWriteBatchByte {\n'
     '\t\t\t\t\tselect {\n'
     '\t\t\t\t\tcase <-done:\n'
     '\t\t\t\t\t\treturn\n'
     '\t\t\t\t\tcase more := <-replies:\n'
     '\t\t\t\t\t\tif wires, err := l.Encode(more); err == nil {\n'
     '\t\t\t\t\t\t\tfor _, w := range wires {\n'
     '\t\t\t\t\t\t\t\tbatch = append(batch, w)\n'
     '\t\t\t\t\t\t\t\tbatchBytes += 2 + len(w)\n'
     '\t\t\t\t\t\t\t}\n'
     '\t\t\t\t\t\t}\n'
     '\t\t\t\t\tdefault:\n'
     '\t\t\t\t\t\tbreak drain\n'
     '\t\t\t\t\t}\n'
     '\t\t\t\t}\n'
     '\t\t\t\tif len(batch) == 0 {\n'
     '\t\t\t\t\tcontinue\n'
     '\t\t\t\t}\n'
     '\t\t\t\tnow := time.Now()\n'
     '\t\t\t\tif now.Sub(lastDeadline) >= time.Second {\n'
     '\t\t\t\t\tif err := sc.SetWriteDeadline(now.Add(s.cfg.idle())); err != nil {\n'
     '\t\t\t\t\t\t_ = sc.Close()\n'
     '\t\t\t\t\t\treturn\n'
     '\t\t\t\t\t}\n'
     '\t\t\t\t\tlastDeadline = now\n'
     '\t\t\t\t}\n'
     '\t\t\t\tif err := sc.WriteMsgs(batch); err != nil {\n'
     '\t\t\t\t\ts.cfg.logf("stream session %d write error: %v", l.ID(), err)\n'
     '\t\t\t\t\t_ = sc.Close()\n'
     '\t\t\t\t\treturn\n'
     '\t\t\t\t}\n'
     '\t\t\t\tclear(batch)\n'
     '\t\t\t}\n'
     '\t\t}\n'
     '\t}()'),
    ('\tdeliver := func(reply []byte) {\n'
     '\t\tselect {\n'
     '\t\tcase <-done:\n'
     '\t\tcase replies <- reply:\n'
     '\t\tdefault: // shed excess inner datagrams, as on the UDP/middle path\n'
     '\t\t}\n'
     '\t}',
     '\tvar aqmSeq uint32\n'
     '\tdeliver := func(reply []byte) {\n'
     '\t\tif len(reply) > 100 {\n'
     '\t\t\tqlen := len(replies)\n'
     '\t\t\tif qlen >= hubECNMarkStart {\n'
     '\t\t\t\taqmSeq++\n'
     '\t\t\t\tif !markIPv4ECN(reply) && qlen >= hubEarlyDropStart {\n'
     '\t\t\t\t\tvar stride uint32 = 32\n'
     '\t\t\t\t\tif qlen >= 768 { stride = 4 } else if qlen >= 512 { stride = 8 } else if qlen >= 384 { stride = 16 }\n'
     '\t\t\t\t\tif aqmSeq%stride == 0 { return }\n'
     '\t\t\t\t}\n'
     '\t\t\t}\n'
     '\t\t}\n'
     '\t\tselect {\n'
     '\t\tcase <-done:\n'
     '\t\tcase replies <- reply:\n'
     '\t\tdefault:\n'
     '\t\t}\n'
     '\t}'),
])

patch("streamconn/streamconn.go", [
    ('return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil',
     'return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}, nil'),
    ('\tfor len(b) > 0 {\n'
     '\t\tn, err := s.c.Write(b)\n'
     '\t\tif n > 0 {\n'
     '\t\t\tb = b[n:]\n'
     '\t\t}\n'
     '\t\tif err != nil {\n'
     '\t\t\treturn err\n'
     '\t\t}\n'
     '\t\tif n == 0 {\n'
     '\t\t\treturn io.ErrShortWrite\n'
     '\t\t}\n'
     '\t}\n'
     '\treturn nil\n'
     '}',
     '\treturn s.writeAllLocked(b)\n'
     '}\n\n'
     'func (s *Conn) WriteMsgs(msgs [][]byte) error {\n'
     '\tif len(msgs) == 0 { return nil }\n'
     '\tif len(msgs) == 1 { return s.WriteMsg(msgs[0]) }\n'
     '\tfor _, p := range msgs {\n'
     '\t\tif len(p) > s.max { return fmt.Errorf("streamconn: message %d exceeds max %d", len(p), s.max) }\n'
     '\t}\n'
     '\ts.wmu.Lock()\n'
     '\tdefer s.wmu.Unlock()\n'
     '\tconst maxChunk = 64 * 1024\n'
     '\tbuf := s.wbuf[:0]\n'
     '\tfor _, p := range msgs {\n'
     '\t\tneed := 2 + len(p)\n'
     '\t\tif len(buf) > 0 && len(buf)+need > maxChunk {\n'
     '\t\t\tif err := s.writeAllLocked(buf); err != nil { s.wbuf = buf[:0]; return err }\n'
     '\t\t\tbuf = buf[:0]\n'
     '\t\t}\n'
     '\t\toff := len(buf)\n'
     '\t\tif cap(buf) < off+need {\n'
     '\t\t\tgrown := make([]byte, off+need, max(off+need, maxChunk))\n'
     '\t\t\tcopy(grown, buf)\n'
     '\t\t\tbuf = grown\n'
     '\t\t} else {\n'
     '\t\t\tbuf = buf[:off+need]\n'
     '\t\t}\n'
     '\t\tbinary.BigEndian.PutUint16(buf[off:], uint16(len(p)))\n'
     '\t\tcopy(buf[off+2:], p)\n'
     '\t}\n'
     '\ts.wbuf = buf[:0]\n'
     '\tif len(buf) > 0 { return s.writeAllLocked(buf) }\n'
     '\treturn nil\n'
     '}\n\n'
     'func (s *Conn) writeAllLocked(b []byte) error {\n'
     '\tfor len(b) > 0 {\n'
     '\t\tn, err := s.c.Write(b)\n'
     '\t\tif n > 0 { b = b[n:] }\n'
     '\t\tif err != nil { return err }\n'
     '\t\tif n == 0 { return io.ErrShortWrite }\n'
     '\t}\n'
     '\treturn nil\n'
     '}'),
])

patch("cmd/tsubasa-tun/main.go", [
    ('\ttcpKey := flag.String("tcp-key", "", "server: PEM private key for the TCP listener")',
     '\ttcpKey := flag.String("tcp-key", "", "server: PEM private key for the TCP listener")\n'
     '\ttcpMasquerade := flag.String("tcp-masquerade", "", "server: reverse-proxy non-tsubasa TCP/TLS probes to this URL (e.g. https://news.ycombinator.com/)")'),
    ('\t\tAutotune: *autotune, Obfs: *obfsOn, ObfsPrefix: *obfsPrefix,',
     '\t\tAutotune: *autotune, Obfs: *obfsOn, ObfsPrefix: *obfsPrefix, TCPMasquerade: *tcpMasquerade,'),
    ('\t\tlog.Printf("tsubasa-tun dual server: UDP %s + TCP %s (tls=%v) | %s -> kernel | gateway=%v",\n'
     '\t\t\tudpConn.LocalAddr(), opts.tcpListen, opts.tcpCert != "", dev.Name(), opts.gateway)',
     '\t\tlog.Printf("tsubasa-tun dual server: UDP %s + TCP %s (tls=%v masquerade=%q) | %s -> kernel | gateway=%v",\n'
     '\t\t\tudpConn.LocalAddr(), opts.tcpListen, opts.tcpCert != "", cfg.TCPMasquerade, dev.Name(), opts.gateway)'),
])

print("Idle-quiesce + TCP/TLS masquerade patches applied cleanly.")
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
