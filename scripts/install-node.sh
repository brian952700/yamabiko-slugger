#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)
# Upstream source: https://github.com/AFK-in-RL/tsubasa (PolyForm Noncommercial License 1.0.0)
# ==============================================================================
# Yamabiko / Tsubasa 自建节点一键部署脚本 (v310.34-yamabiko / 纯净原版 310.34 + Wire Protocol v2 + 双栈 TLS)
#
# 功能特性:
#   - 严格基于上游 AFK-in-RL/tsubasa v310.34 正式版（锁定上游 Commit SHA，Wire Protocol v2、VAES/AVX-512 加解密与 4-way FEC、Linux UDP GRO、每路径统一 BBR/CarefulResume、-conn-window 窗口限幅、-control 控制面），零改动协议栈核心，仅附加 QUIC/DTLS 混淆与限流受控 TCP/TLS 伪装兼容层
#   - 开启 -streams (端到端流 BBR + Stripe-FEC + 精简 TALLY)、-multi (多设备)、-fec (VAES/AVX-512/GFNI/AVX2/NEON HARQ)、-obfs (QUIC 混淆) 或 -look quic (Chrome 158 QUIC/TLS 1.3 拟态)、-control (本地控制面)
#   - 自动配置持久化 nftables IPv4/IPv6 双栈 UDP 端口跳跃 (默认 15000-15999 -> :15300)
#   - 默认自动生成自签 ECDSA P-256 证书 (/etc/tsubasa/tls/server.{crt,key}，0700 目录 + umask 077 无竞态创建)，开箱即用 UDP + TCP/TLS 双栈回落 + 限流 HTTP 伪装；启用 --look quic 时免本地证书直接模拟 --look-site 的 Chrome 158 QUIC/TLS 1.3 握手
#   - 可选 --faketcp-port 开启 UDP + TCP/TLS + Fake-TCP 三栈共存 (共享同一 TUN 网卡)
#   - 可选 --domain 自动申请 Let's Encrypt 证书并开启续签自动重启，或 --cert/--key 复用已有证书
#   - 自动放行本机已启用的 UFW (含 tsub0 -> WAN 转发规则) / firewalld / iptables 的 UDP 与 TCP 端口
#   - 自动适配低内存 VPS (编译降并发/临时 swap + 运行期 LZ4 zram + GOMEMLIMIT + -conn-window 16M)
#   - 供应链与输入安全加固：严格 CLI 参数校验、Go 工具链 SHA-256 校验、上游 Git Commit SHA 校验、GOTOOLCHAIN=local、无预测 /tmp 路径、无 shell 展开 systemd ExecStart
#   - 部署完毕自动验收并输出可直接导入全平台 Yamabiko 客户端的 tsubasa:// 链接
#
# 用法示例:
#   bash install-node.sh                                              # 默认一键安装 (UDP + TCP/TLS 双栈 + 端口跳跃)
#   bash install-node.sh --look quic                                  # 启用 Chrome 158 QUIC/TLS 拟态 (默认伪装 www.cloudflare.com:443，免证书)
#   bash install-node.sh --look quic --faketcp-port 15301             # Chrome 拟态 + UDP/TLS/Fake-TCP 三栈同服
#   bash install-node.sh --name 香港节点                               # 指定客户端显示备注名
#   bash install-node.sh --domain vpn.example.com                     # 使用 Let's Encrypt 证书开启 CA 认证 TCP/TLS 回落
#   bash install-node.sh --port 25300 --hop 25000-25999               # 自定义端口与跳跃段
#   bash install-node.sh --no-hop                                     # 关闭端口跳跃
#   TSUBASA_PSK='YourStrongSecretKey' bash install-node.sh            # 通过环境变量传入密钥 (避免出现在 ps 进程列表)
#   bash install-node.sh --upgrade                                    # 无损升级二进制 (保留密钥与配置)
#   bash install-node.sh --upgrade --allow-protocol-upgrade           # 确认从 Wire v1 跨代升级至 Wire v2
#   bash install-node.sh --show-link                                  # 重新打印 tsubasa:// 分享链接
#   bash install-node.sh --status                                     # 查看运行状态、在线用户/流统计、网卡与跳跃计数
#   bash install-node.sh --uninstall                                  # 完整卸载节点服务、zram/swap 与配置
# ==============================================================================

set -euo pipefail
export PYTHONUTF8=1

# ---------- 默认参数 ----------
TSUBASA_REPO="https://github.com/AFK-in-RL/tsubasa.git"
DEFAULT_TSUBASA_REF="v310.34"
TSUBASA_REF="${DEFAULT_TSUBASA_REF}"
TSUBASA_COMMIT="433632ed64f58ce201035d7445dec2baaca8c0c4"
BUILD_VERSION="310.34-yamabiko"
FALLBACK_GO_VER="go1.27.5"

BIN_PATH="/usr/local/bin/tsubasa-tun"
DOC_DIR="/usr/local/share/doc/tsubasa"
CONF_DIR="/etc/tsubasa"
TLS_DIR="${CONF_DIR}/tls"
DEFAULT_TLS_CERT="${TLS_DIR}/server.crt"
DEFAULT_TLS_KEY="${TLS_DIR}/server.key"
ENV_FILE="${CONF_DIR}/tun.env"
SWAP_MARKER_FILE="${CONF_DIR}/created-swapfile"
HOP_NFT_FILE="${CONF_DIR}/porthop.nft"
CONTROL_SOCK="/run/tsubasa/control.sock"
TUN_SERVICE="/etc/systemd/system/tsubasa-tun.service"
HOP_SERVICE="/etc/systemd/system/tsubasa-porthop.service"
ZRAM_SERVICE="/etc/systemd/system/yamabiko-zram.service"
ZRAM_SCRIPT="/usr/local/sbin/setup-zram.sh"
SWAP_SYSCTL_FILE="/etc/sysctl.d/99-yamabiko-swap.conf"
SYSCTL_FILE="/etc/sysctl.d/99-tsubasa.conf"
CERTBOT_HOOK="/etc/letsencrypt/renewal-hooks/deploy/restart-tsubasa.sh"

ACTION="install"
PORT="15300"
TCP_PORT=""
FAKETCP_PORT=""
HOP_RANGE="15000-15999"
ENABLE_HOP="1"
LOOK="none"
LOOK_SITE=""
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
ALLOW_PROTOCOL_UPGRADE="0"
REF_EXPLICIT="0"
COMMIT_EXPLICIT="0"

WORK_TMP_DIR=""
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

ensure_work_tmp_dir() {
    if [[ -z "${WORK_TMP_DIR}" || ! -d "${WORK_TMP_DIR}" ]]; then
        WORK_TMP_DIR="$(umask 077 && mktemp -d "${TMPDIR:-/tmp}/tsubasa-install.XXXXXXXXXX")"
        chmod 0700 "${WORK_TMP_DIR}"
    fi
}

cleanup() {
    if [[ -n "${TEMP_SWAP_FILE}" && -f "${TEMP_SWAP_FILE}" ]]; then
        swapoff "${TEMP_SWAP_FILE}" 2>/dev/null || true
        rm -f "${TEMP_SWAP_FILE}" 2>/dev/null || true
    fi
    if [[ -n "${BUILD_TMP_DIR}" && -d "${BUILD_TMP_DIR}" ]]; then
        rm -rf "${BUILD_TMP_DIR}" 2>/dev/null || true
    fi
    if [[ -n "${WORK_TMP_DIR}" && -d "${WORK_TMP_DIR}" ]]; then
        rm -rf "${WORK_TMP_DIR}" 2>/dev/null || true
    fi
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Yamabiko / Tsubasa 自建节点一键部署脚本 (v310.34-yamabiko)

用法:
  bash install-node.sh [选项]

安装 / 配置选项:
  --port <端口>            主监听 UDP 端口 (默认: 15300)
  --tcp-port <端口>        TCP/TLS 回落监听端口 (默认与 --port 相同，默认开启双栈)
  --faketcp-port <端口|段> 可选 Fake-TCP 监听端口或范围 (如 15301 或 15400-15463，最多 64 端口，须与 --port/--tcp-port 不同，开启三栈共存)
  --look <none|quic>       浏览器拟态模式 (默认: none；quic 启用 Chrome 158 QUIC/TLS 1.3 拟态，替代 -obfs 且免本地证书)
  --look-site <host:port>  配合 --look quic 使用的伪装目标站点 (默认: www.cloudflare.com:443)
  --hop <起始-结束>        UDP 端口跳跃范围 (默认: 15000-15999)
  --no-hop                 禁用 UDP 端口跳跃
  --domain <域名>          通过 Certbot 自动签发 Let's Encrypt 证书 (不传则自动生成自签 ECDSA P-256 证书)
  --cert <路径>            复用已有 TLS 证书链绝对路径 (需配合 --key)
  --key <路径>             复用已有 TLS 私钥绝对路径 (需配合 --cert)
  --masquerade <URL>       非 tsubasa TCP/TLS 主动探测伪装反代目标 (默认: https://news.ycombinator.com/；传空串可禁用)
  --psk <密钥>             指定连接密钥 (推荐使用环境变量 TSUBASA_PSK 避免暴露在 ps 中；默认自动生成 32 位强密钥)
  --reset-psk              重装时强制重新生成连接密钥
  --name <备注名>          分享链接 #后的节点名称 (默认自动检测地区/主机名)
  --tun-addr <CIDR>        服务端 TUN 网段 (默认: 10.9.0.1/24)
  --wan-if <网卡名>        手动指定公网出口网卡 (默认自动识别默认路由网卡)
  --ref <tag/branch>       上游 tsubasa 源码版本 (默认: v310.34；自定义时需同时指定 --commit)
  --commit <40位SHA>       锁定上游 tsubasa Git Commit SHA (默认锁定 v310.34 正式提交)
  --binary <路径>          直接使用预编译好的 tsubasa-tun 二进制 (跳过 Go 编译)

运维动作:
  --upgrade                无损升级服务端二进制并平滑重启 (保留原配置与密钥)
  --allow-protocol-upgrade 配合 --upgrade 使用，确认从 Wire Protocol v1 跨代升级至 v2 (将断开旧版 v1 客户端)
  --show-link              打印当前节点的 tsubasa:// 导入链接
  --status                 查看服务状态、控制面用户/流统计、虚拟网卡、端口跳跃计数与近期日志
  --uninstall              完整卸载 tsubasa-tun、端口跳跃服务、zram/swap 与配置文件
  -h, --help               显示本帮助信息
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --port)       [[ $# -ge 2 ]] || die "--port 需要参数"; PORT="$2"; shift 2 ;;
            --tcp-port)   [[ $# -ge 2 ]] || die "--tcp-port 需要参数"; TCP_PORT="$2"; shift 2 ;;
            --faketcp-port) [[ $# -ge 2 ]] || die "--faketcp-port 需要参数"; FAKETCP_PORT="$2"; shift 2 ;;
            --look)       [[ $# -ge 2 ]] || die "--look 需要参数"; LOOK="$2"; shift 2 ;;
            --look-site)  [[ $# -ge 2 ]] || die "--look-site 需要参数"; LOOK_SITE="$2"; shift 2 ;;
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
            --ref)        [[ $# -ge 2 ]] || die "--ref 需要参数"; TSUBASA_REF="$2"; REF_EXPLICIT="1"; shift 2 ;;
            --commit)     [[ $# -ge 2 ]] || die "--commit 需要参数"; TSUBASA_COMMIT="$2"; COMMIT_EXPLICIT="1"; shift 2 ;;
            --binary)     [[ $# -ge 2 ]] || die "--binary 需要参数"; PREBUILT_BIN="$2"; shift 2 ;;
            --upgrade)    ACTION="upgrade"; shift ;;
            --allow-protocol-upgrade) ALLOW_PROTOCOL_UPGRADE="1"; shift ;;
            --show-link)  ACTION="show-link"; shift ;;
            --status)     ACTION="status"; shift ;;
            --uninstall)  ACTION="uninstall"; shift ;;
            -h|--help)    usage; exit 0 ;;
            *)            die "未知参数: $1 (使用 --help 查看帮助)" ;;
        esac
    done

    # 优先使用 --psk，否则从环境变量 TSUBASA_PSK 读取，避免密钥出现在 ps 进程参数中
    if [[ -z "${CUSTOM_PSK}" && -n "${TSUBASA_PSK:-}" ]]; then
        CUSTOM_PSK="${TSUBASA_PSK}"
    fi
}

# ---------- 基础检查与严格输入校验 ----------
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

match_strict() {
    local val="$1" re="$2"
    [[ "${val}" != *$'\n'* && "${val}" != *$'\r'* && ! "${val}" =~ [[:cntrl:]] && "${val}" =~ ${re} ]]
}

validate_no_traversal() {
    local val="$1"
    [[ "${val}" != *".."* ]]
}

validate_port() {
    local p="$1"
    match_strict "${p}" '^[0-9]{1,5}$' && (( 10#${p} >= 1 && 10#${p} <= 65535 ))
}

validate_faketcp_port() {
    local v="$1"
    if match_strict "${v}" '^([0-9]{1,5})$'; then
        validate_port "${v}"
        return $?
    fi
    if match_strict "${v}" '^([0-9]{1,5})-([0-9]{1,5})$'; then
        local lo="${BASH_REMATCH[1]}" hi="${BASH_REMATCH[2]}"
        (( 10#${lo} >= 1 && 10#${hi} <= 65535 && 10#${lo} <= 10#${hi} && (10#${hi} - 10#${lo} + 1) <= 64 ))
        return $?
    fi
    return 1
}

port_overlaps_spec() {
    local p="$1" spec="$2"
    if [[ "${spec}" == *-* ]]; then
        local lo="${spec%-*}" hi="${spec#*-}"
        (( 10#${p} >= 10#${lo} && 10#${p} <= 10#${hi} ))
    else
        (( 10#${p} == 10#${spec} ))
    fi
}

validate_look_site() {
    local s="$1"
    match_strict "${s}" '^([A-Za-z0-9.-]+):([0-9]{1,5})$' || return 1
    local host="${BASH_REMATCH[1]}" port="${BASH_REMATCH[2]}"
    [[ ! "${host}" =~ ^[0-9.]+$ ]] && validate_domain "${host}" && validate_port "${port}"
}

validate_domain() {
    local d="$1"
    (( ${#d} >= 3 && ${#d} <= 253 )) \
        && validate_no_traversal "${d}" \
        && match_strict "${d}" '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$'
}

validate_abs_path() {
    local p="$1"
    validate_no_traversal "${p}" && match_strict "${p}" '^/[A-Za-z0-9_./+@-]+$'
}

validate_bin_path() {
    local p="$1"
    validate_no_traversal "${p}" && match_strict "${p}" '^[A-Za-z0-9_./+@-]+$'
}

validate_masquerade_url() {
    local u="$1"
    validate_no_traversal "${u}" \
        && match_strict "${u}" '^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$'
}

validate_tun_addr() {
    local cidr_list="$1"
    match_strict "${cidr_list}" '^[0-9a-fA-F.:]+/[0-9]{1,3}(,[0-9a-fA-F.:]+/[0-9]{1,3})*$' || return 1
    local part
    local -a parts
    IFS=',' read -r -a parts <<< "${cidr_list}"
    for part in "${parts[@]}"; do
        if [[ "${part}" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/([0-9]{1,2})$ ]]; then
            local o1="${BASH_REMATCH[1]}" o2="${BASH_REMATCH[2]}" o3="${BASH_REMATCH[3]}" o4="${BASH_REMATCH[4]}" pfx="${BASH_REMATCH[5]}"
            (( 10#${o1} <= 255 && 10#${o2} <= 255 && 10#${o3} <= 255 && 10#${o4} <= 255 && 10#${pfx} >= 1 && 10#${pfx} <= 32 )) || return 1
        elif [[ "${part}" == *:* ]]; then
            if command -v python3 >/dev/null 2>&1; then
                python3 - "${part}" <<'PY' >/dev/null 2>&1 || return 1
import ipaddress, sys
ipaddress.ip_interface(sys.argv[1])
PY
            else
                [[ "${part}" =~ ^[0-9a-fA-F:]+/([0-9]{1,3})$ ]] || return 1
                (( 10#${BASH_REMATCH[1]} >= 1 && 10#${BASH_REMATCH[1]} <= 128 )) || return 1
            fi
        else
            return 1
        fi
    done
    return 0
}

validate_psk() {
    local p="$1"
    match_strict "${p}" '^[A-Za-z0-9._~+-]{8,128}$'
}

validate_wan_if() {
    local dev="$1"
    validate_no_traversal "${dev}" && match_strict "${dev}" '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,14}$'
}

validate_git_ref() {
    local r="$1"
    validate_no_traversal "${r}" && match_strict "${r}" '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$'
}

validate_git_commit() {
    local c="$1"
    match_strict "${c}" '^[0-9a-fA-F]{40}$'
}

validate_node_name() {
    local n="$1"
    [[ "${n}" != *$'\n'* && "${n}" != *$'\r'* && ! "${n}" =~ [[:cntrl:]] ]] \
        && [[ ! "${n}" =~ [\$\`\"\'\\\%\#\?\&/\;\|\<\>] ]] \
        && (( ${#n} <= 128 ))
}

validate_exec_token() {
    local tok="$1"
    validate_no_traversal "${tok}" && match_strict "${tok}" '^[A-Za-z0-9._:/+@=,-]+$'
}

validate_supply_chain_inputs() {
    validate_git_ref "${TSUBASA_REF}" || die "无效上游 Git ref: ${TSUBASA_REF}"
    if [[ "${REF_EXPLICIT}" == "1" && "${TSUBASA_REF}" != "${DEFAULT_TSUBASA_REF}" && "${COMMIT_EXPLICIT}" != "1" ]]; then
        die "自定义 --ref (${TSUBASA_REF}) 时必须同时通过 --commit <40位SHA> 锁定上游提交哈希"
    fi
    validate_git_commit "${TSUBASA_COMMIT}" || die "无效上游提交哈希 (--commit 须为 40 位十六进制 SHA): ${TSUBASA_COMMIT}"
    if [[ -n "${PREBUILT_BIN}" ]]; then
        validate_bin_path "${PREBUILT_BIN}" || die "无效 --binary 路径 (禁止空白/特殊字符/..): ${PREBUILT_BIN}"
        [[ -f "${PREBUILT_BIN}" ]] || die "预编译二进制不存在: ${PREBUILT_BIN}"
    fi
}

validate_inputs() {
    validate_port "${PORT}" || die "无效监听端口: ${PORT}"
    if [[ -n "${TCP_PORT}" ]]; then
        validate_port "${TCP_PORT}" || die "无效 TCP 端口: ${TCP_PORT}"
    else
        TCP_PORT="${PORT}"
    fi
    if [[ "${LOOK}" != "none" && "${LOOK}" != "quic" ]]; then
        die "无效拟态模式 (--look 仅支持 none 或 quic): ${LOOK}"
    fi
    if [[ "${LOOK}" == "quic" ]]; then
        if [[ -z "${LOOK_SITE}" ]]; then
            LOOK_SITE="www.cloudflare.com:443"
        fi
        validate_look_site "${LOOK_SITE}" || die "无效伪装站点 (--look-site 须为合法域名:端口，如 www.cloudflare.com:443): ${LOOK_SITE}"
        if [[ -n "${DOMAIN}" || -n "${CERT_PATH}" || -n "${KEY_PATH}" ]]; then
            die "--look quic 模式下不可同时指定 --domain/--cert/--key（TCP 回落直接模拟 --look-site 的 TLS 1.3 证书与握手）"
        fi
    elif [[ -n "${LOOK_SITE}" ]]; then
        die "--look-site 仅可配合 --look quic 使用"
    fi
    if [[ -n "${FAKETCP_PORT}" ]]; then
        validate_faketcp_port "${FAKETCP_PORT}" || die "无效 Fake-TCP 端口 (--faketcp-port 须为 1-65535 单端口或不超过 64 个端口的 FIRST-LAST 区间): ${FAKETCP_PORT}"
        if port_overlaps_spec "${PORT}" "${FAKETCP_PORT}" || port_overlaps_spec "${TCP_PORT}" "${FAKETCP_PORT}"; then
            die "--faketcp-port (${FAKETCP_PORT}) 不能与 --port (${PORT}) 或 --tcp-port (${TCP_PORT}) 重叠"
        fi
    fi
    if [[ "${ENABLE_HOP}" == "1" ]]; then
        if ! match_strict "${HOP_RANGE}" '^([0-9]{1,5})-([0-9]{1,5})$'; then
            die "无效端口跳跃区间: ${HOP_RANGE} (格式示例: 15000-15999)"
        fi
        local lo="${BASH_REMATCH[1]}"
        local hi="${BASH_REMATCH[2]}"
        if (( 10#${lo} < 1 || 10#${hi} > 65535 || 10#${lo} >= 10#${hi} )); then
            die "无效端口跳跃范围: ${HOP_RANGE}"
        fi
    fi
    if [[ -n "${DOMAIN}" ]]; then
        validate_domain "${DOMAIN}" || die "无效域名 (--domain 拒绝非法字符或路径穿越): ${DOMAIN}"
    fi
    if [[ -n "${CERT_PATH}" || -n "${KEY_PATH}" ]]; then
        [[ -n "${CERT_PATH}" && -n "${KEY_PATH}" ]] || die "--cert 与 --key 必须同时提供"
        validate_abs_path "${CERT_PATH}" || die "无效证书绝对路径 (--cert): ${CERT_PATH}"
        validate_abs_path "${KEY_PATH}" || die "无效私钥绝对路径 (--key): ${KEY_PATH}"
        [[ -f "${CERT_PATH}" ]] || die "证书文件不存在: ${CERT_PATH}"
        [[ -f "${KEY_PATH}" ]] || die "私钥文件不存在: ${KEY_PATH}"
    fi
    if [[ -n "${TCP_MASQUERADE}" ]]; then
        validate_masquerade_url "${TCP_MASQUERADE}" || die "无效伪装反代目标 URL (--masquerade 须为合法 http(s):// URL 且不含空白/特殊字符): ${TCP_MASQUERADE}"
    fi
    validate_tun_addr "${TUN_ADDR}" || die "无效 TUN 网段 (--tun-addr): ${TUN_ADDR}"
    if [[ -n "${CUSTOM_PSK}" ]]; then
        validate_psk "${CUSTOM_PSK}" || die "无效连接密钥 (--psk/TSUBASA_PSK 须为 8-128 位且仅含字母、数字或 ._~+-)"
    fi
    if [[ -n "${WAN_IF}" ]]; then
        validate_wan_if "${WAN_IF}" || die "无效出口网卡名 (--wan-if): ${WAN_IF}"
    fi
    if [[ -n "${NODE_NAME}" ]]; then
        validate_node_name "${NODE_NAME}" || die "无效节点备注名 (--name 禁止换行、控制字符及特殊符号)"
    fi
    validate_supply_chain_inputs
}

validate_upgrade_inputs() {
    if [[ -n "${TCP_PORT}" ]]; then
        validate_port "${TCP_PORT}" || die "无效 TCP 端口: ${TCP_PORT}"
    fi
    if [[ "${LOOK}" != "none" && "${LOOK}" != "quic" ]]; then
        die "无效拟态模式 (--look 仅支持 none 或 quic): ${LOOK}"
    fi
    if [[ -n "${LOOK_SITE}" ]]; then
        validate_look_site "${LOOK_SITE}" || die "无效伪装站点 (--look-site): ${LOOK_SITE}"
    fi
    if [[ -n "${FAKETCP_PORT}" ]]; then
        validate_faketcp_port "${FAKETCP_PORT}" || die "无效 Fake-TCP 端口 (--faketcp-port): ${FAKETCP_PORT}"
    fi
    if [[ -n "${TCP_MASQUERADE}" ]]; then
        validate_masquerade_url "${TCP_MASQUERADE}" || die "无效伪装反代目标 URL (--masquerade): ${TCP_MASQUERADE}"
    fi
    if [[ -n "${WAN_IF}" ]]; then
        validate_wan_if "${WAN_IF}" || die "无效出口网卡名 (--wan-if): ${WAN_IF}"
    fi
    if [[ -n "${NODE_NAME}" ]]; then
        validate_node_name "${NODE_NAME}" || die "无效节点备注名 (--name)"
    fi
    validate_supply_chain_inputs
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
        validate_wan_if "${WAN_IF}" || die "无效出口网卡名: ${WAN_IF}"
        ip link show dev "${WAN_IF}" >/dev/null 2>&1 || die "指定网卡不存在: ${WAN_IF}"
        return
    fi
    WAN_IF="$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    if [[ -z "${WAN_IF}" ]]; then
        WAN_IF="$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    fi
    [[ -n "${WAN_IF}" ]] || die "无法自动识别公网出口网卡，请通过 --wan-if 手动指定"
    validate_wan_if "${WAN_IF}" || die "识别到的出口网卡名异常: ${WAN_IF}"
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
    # 去除空白、换行与影响 URI/env 解析的特殊字符，保持中文/字母/数字可读性
    printf '%s' "$1" | tr -d '\r\n' | tr '[:space:]' '-' | tr -d '#?&/$`"'\''\\%|;<>'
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

detect_wire_protocol() {
    local bin="$1"
    [[ -x "${bin}" ]] || return 0
    local out
    if ! out="$("${bin}" -version 2>&1)"; then
        return 0
    fi
    if [[ "${out}" =~ wire[[:space:]]+protocol[[:space:]]+([0-9]+) ]]; then
        echo "${BASH_REMATCH[1]}"
    elif [[ "${out}" == *"tsubasa-tun"* ]]; then
        echo "1"
    fi
}

abort_protocol_upgrade() {
    local cur_ver="$1"
    local target_desc="$2"
    printf '\n' >&2
    printf "${C_RED}======================================================================${C_RESET}\n" >&2
    printf "${C_RED}${C_BOLD}  [安全拦截] 检测到跨代 Wire Protocol 升级 (v1 -> v2)，已中止操作！${C_RESET}\n" >&2
    printf "${C_RED}======================================================================${C_RESET}\n" >&2
    printf "${C_RED}  当前服务端 : %s${C_RESET}\n" "${cur_ver}" >&2
    printf "${C_RED}  目标版本   : %s (wire protocol 2)${C_RESET}\n" "${target_desc}" >&2
    printf '\n' >&2
    printf "${C_RED}  警告: Wire Protocol v2 与旧版 v1 客户端不兼容！${C_RESET}\n" >&2
    printf "${C_RED}  直接升级后，所有尚未升级到 v3.1.0+ (Wire v2) 的客户端将被立即断开且无法重连。${C_RESET}\n" >&2
    printf '\n' >&2
    printf "  如确认已准备好同步升级客户端并执行跨代升级，请显式附加 ${C_BOLD}--allow-protocol-upgrade${C_RESET} 重新运行:\n" >&2
    printf "    ${C_CYAN}sudo bash %s --upgrade --allow-protocol-upgrade${C_RESET}\n" "$0" >&2
    printf "${C_RED}======================================================================${C_RESET}\n\n" >&2
    exit 1
}

check_protocol_upgrade_guardrail() {
    local stage="$1"
    local candidate_bin="${2:-}"
    [[ -x "${BIN_PATH}" ]] || return 0

    local cur_proto cur_ver target_proto="" target_desc=""
    cur_proto="$(detect_wire_protocol "${BIN_PATH}")"
    cur_ver="$("${BIN_PATH}" -version 2>&1 || echo "${BIN_PATH}")"

    if [[ "${stage}" == "pre" ]]; then
        if [[ -n "${PREBUILT_BIN}" ]]; then
            target_proto="$(detect_wire_protocol "${PREBUILT_BIN}")"
            target_desc="$("${PREBUILT_BIN}" -version 2>&1 || echo "${PREBUILT_BIN}")"
        else
            target_desc="${TSUBASA_REF} / ${BUILD_VERSION}"
            if [[ "${TSUBASA_REF}" =~ ^v?30[0-9] || "${TSUBASA_REF}" =~ ^v?[12]\. ]]; then
                target_proto="1"
            else
                target_proto="2"
            fi
        fi
    else
        [[ -n "${candidate_bin}" && -x "${candidate_bin}" ]] || return 0
        target_proto="$(detect_wire_protocol "${candidate_bin}")"
        target_desc="$("${candidate_bin}" -version 2>&1 || echo "${candidate_bin}")"
    fi

    if [[ "${cur_proto}" == "1" && "${target_proto}" == "2" ]]; then
        if [[ "${ALLOW_PROTOCOL_UPGRADE}" != "1" ]]; then
            abort_protocol_upgrade "${cur_ver}" "${target_desc}"
        fi
        if [[ "${stage}" == "pre" ]]; then
            warn "已传入 --allow-protocol-upgrade，允许从 Wire Protocol v1 跨代升级至 v2（旧版 v1 客户端将断开，需同步升级至 v3.1.0+）"
        fi
    fi
}

extract_control_sock() {
    local flags="${1:-}"
    local sock=""
    if [[ -n "${flags}" ]]; then
        sock="$(printf '%s' "${flags}" | sed -nE 's/.*-control[[:space:]]+unix:([^[:space:]]+).*/\1/p')"
    fi
    echo "${sock:-${CONTROL_SOCK}}"
}

compute_gateway_nft_tables() {
    local tun_addr="$1"
    [[ -n "${tun_addr}" ]] || return 0
    if command -v python3 >/dev/null 2>&1; then
        python3 - "${tun_addr}" <<'PY'
import ipaddress, sys
for part in sys.argv[1].split(","):
    part = part.strip()
    if not part:
        continue
    try:
        net = ipaddress.ip_network(part, strict=False)
    except ValueError:
        continue
    fam = "ip6" if net.version == 6 else "ip"
    tbl = "tsubasa_gw_" + net.with_prefixlen.replace(".", "_").replace("/", "_").replace(":", "_")
    print(f"{fam} {tbl}")
PY
    else
        local part a b c d prefix tbl
        local -a _parts
        IFS=',' read -r -a _parts <<< "${tun_addr}"
        for part in "${_parts[@]}"; do
            part="${part// /}"
            if [[ "${part}" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)/([0-9]+)$ ]]; then
                a="${BASH_REMATCH[1]}"; b="${BASH_REMATCH[2]}"; c="${BASH_REMATCH[3]}"; d="${BASH_REMATCH[4]}"; prefix="${BASH_REMATCH[5]}"
                if (( prefix == 24 )); then d=0
                elif (( prefix == 16 )); then c=0; d=0
                elif (( prefix == 8 )); then b=0; c=0; d=0
                fi
                tbl="tsubasa_gw_${a}_${b}_${c}_${d}_${prefix}"
                echo "ip ${tbl}"
            fi
        done
    fi
}

write_env_file_atomic() {
    install -d -m 0700 "${CONF_DIR}"
    local tmp_env
    tmp_env="$(umask 077 && mktemp "${CONF_DIR}/.tun.env.XXXXXX")"
    chmod 0600 "${tmp_env}"
    cat > "${tmp_env}"
    mv -f "${tmp_env}" "${ENV_FILE}"
    chmod 0600 "${ENV_FILE}"
}

write_tun_service() {
    local -a args=("$@")
    local tok exec_args=""
    for tok in "${args[@]}"; do
        validate_exec_token "${tok}" || die "拒绝写入不安全的 systemd 启动参数: ${tok}"
        exec_args="${exec_args} ${tok}"
    done
    [[ -n "${exec_args}" ]] || die "systemd 启动参数为空"

    cat > "${TUN_SERVICE}" <<EOF
[Unit]
Description=Tsubasa TUN VPN Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
RuntimeDirectory=tsubasa
RuntimeDirectoryMode=0750
EnvironmentFile=${ENV_FILE}
ExecStart=${BIN_PATH}${exec_args}
Restart=on-failure
RestartSec=5s
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "${TUN_SERVICE}"
}

install_upstream_docs() {
    local src_dir="${1:-}"
    install -d -m 0755 "${DOC_DIR}"
    if [[ -n "${src_dir}" && -f "${src_dir}/LICENSE" ]]; then
        install -m 0644 "${src_dir}/LICENSE" "${DOC_DIR}/LICENSE"
    fi
    if [[ -n "${src_dir}" && -f "${src_dir}/NOTICE" ]]; then
        install -m 0644 "${src_dir}/NOTICE" "${DOC_DIR}/NOTICE"
    elif [[ ! -f "${DOC_DIR}/NOTICE" ]]; then
        cat > "${DOC_DIR}/NOTICE" <<'EOF'
Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)
License: PolyForm Noncommercial License 1.0.0 (https://polyformproject.org/licenses/noncommercial/1.0.0)
EOF
        chmod 0644 "${DOC_DIR}/NOTICE"
    fi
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

# ---------- 2. 安装/校验 Go 工具链 (强制校验 go.dev/dl/?mode=json SHA-256) ----------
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

    ensure_work_tmp_dir
    local arch dl_json dl_meta go_ver filename expected_sha tgz_url tmp_tgz actual_sha
    arch="$(detect_arch)"

    info "从 go.dev/dl/?mode=json 查询 Go 工具链版本与 SHA-256 校验和 (${arch}, >= ${min_ver})..."
    dl_json="$(curl -fsSL --retry 3 --retry-delay 2 --max-time 15 "https://go.dev/dl/?mode=json" 2>/dev/null || true)"
    dl_meta=""
    if [[ -n "${dl_json}" ]]; then
        dl_meta="$(printf '%s' "${dl_json}" | python3 - "${min_ver}" "${arch}" <<'PY' 2>/dev/null || true
import json, re, sys

min_ver_str, arch = sys.argv[1], sys.argv[2]

def parse_ver(v):
    v = v.lstrip("go")
    m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?$", v)
    return tuple(int(x or 0) for x in m.groups()) if m else None

min_tuple = parse_ver(min_ver_str)
if min_tuple is None:
    sys.exit(2)

releases = json.load(sys.stdin)
candidates = []
for rel in releases:
    if not rel.get("stable"):
        continue
    ver = rel.get("version", "")
    vt = parse_ver(ver)
    if vt is None or vt < min_tuple:
        continue
    for f in rel.get("files", []):
        if f.get("os") == "linux" and f.get("arch") == arch and f.get("kind") == "archive":
            fn = f.get("filename", "")
            sha = (f.get("sha256") or "").lower()
            if re.fullmatch(r"go\d+\.\d+(?:\.\d+)?\.linux-(?:amd64|arm64)\.tar\.gz", fn) and re.fullmatch(r"[0-9a-f]{64}", sha):
                candidates.append((vt, ver, fn, sha))

if not candidates:
    sys.exit(1)
candidates.sort(key=lambda x: x[0], reverse=True)
_, ver, fn, sha = candidates[0]
print(f"{ver}\t{fn}\t{sha}")
PY
)"
    fi

    if [[ -z "${dl_meta}" ]]; then
        dl_json="$(curl -fsSL --retry 3 --retry-delay 2 --max-time 20 "https://go.dev/dl/?mode=json&include=all" 2>/dev/null || true)"
        if [[ -n "${dl_json}" ]]; then
            dl_meta="$(printf '%s' "${dl_json}" | python3 - "${min_ver}" "${arch}" "${FALLBACK_GO_VER}" <<'PY' 2>/dev/null || true
import json, re, sys

min_ver_str, arch, fallback = sys.argv[1], sys.argv[2], sys.argv[3]

def parse_ver(v):
    v = v.lstrip("go")
    m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?$", v)
    return tuple(int(x or 0) for x in m.groups()) if m else None

min_tuple = parse_ver(min_ver_str)
if min_tuple is None:
    sys.exit(2)

releases = json.load(sys.stdin)
candidates = []
for rel in releases:
    if not rel.get("stable"):
        continue
    ver = rel.get("version", "")
    vt = parse_ver(ver)
    if vt is None or vt < min_tuple:
        continue
    for f in rel.get("files", []):
        if f.get("os") == "linux" and f.get("arch") == arch and f.get("kind") == "archive":
            fn = f.get("filename", "")
            sha = (f.get("sha256") or "").lower()
            if re.fullmatch(r"go\d+\.\d+(?:\.\d+)?\.linux-(?:amd64|arm64)\.tar\.gz", fn) and re.fullmatch(r"[0-9a-f]{64}", sha):
                candidates.append((vt, ver, fn, sha))

if not candidates:
    sys.exit(1)
candidates.sort(key=lambda x: x[0], reverse=True)
_, ver, fn, sha = candidates[0]
print(f"{ver}\t{fn}\t{sha}")
PY
)"
        fi
    fi

    [[ -n "${dl_meta}" ]] || die "无法从 go.dev/dl/?mode=json 获取满足 >= ${min_ver} (${arch}) 的官方 Go 工具链 SHA-256，已拒绝未校验下载"

    IFS=$'\t' read -r go_ver filename expected_sha <<< "${dl_meta}"
    if ! match_strict "${filename}" '^go[0-9]+\.[0-9]+(\.[0-9]+)?\.linux-(amd64|arm64)\.tar\.gz$' \
       || ! match_strict "${expected_sha}" '^[0-9a-f]{64}$'; then
        die "go.dev/dl/?mode=json 返回的元数据格式异常，已中止安装"
    fi

    tgz_url="https://go.dev/dl/${filename}"
    tmp_tgz="${WORK_TMP_DIR}/${filename}"
    info "下载官方 Go 工具链: ${go_ver} (${arch})..."
    curl -fSL --retry 3 --retry-delay 2 "${tgz_url}" -o "${tmp_tgz}"

    actual_sha="$(python3 - "${tmp_tgz}" <<'PY'
import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
print(h.hexdigest())
PY
)"
    if [[ "${actual_sha}" != "${expected_sha}" ]]; then
        rm -f "${tmp_tgz}"
        die "Go 工具链 SHA-256 校验失败！期望: ${expected_sha}，实际: ${actual_sha}"
    fi
    ok "Go 工具链 SHA-256 校验通过: ${actual_sha}"

    rm -rf /usr/local/go
    tar -C /usr/local -xzf "${tmp_tgz}"
    rm -f "${tmp_tgz}"
    export PATH="/usr/local/go/bin:${PATH}"
    ok "Go 安装完成: $(go version)"
}

# ---------- 3. 拉取源码、校验 Commit SHA、打 Yamabiko 兼容补丁并编译 ----------
build_or_install_binary() {
    if [[ -n "${PREBUILT_BIN}" ]]; then
        info "使用本地预编译二进制: ${PREBUILT_BIN}"
        if [[ "${ACTION}" == "upgrade" ]]; then
            check_protocol_upgrade_guardrail "post" "${PREBUILT_BIN}"
        fi
        if [[ -f "${BIN_PATH}" ]]; then
            cp -a "${BIN_PATH}" "${BIN_PATH}.bak"
        fi
        install -m 0755 "${PREBUILT_BIN}" "${BIN_PATH}"
        install_upstream_docs "$(dirname "${PREBUILT_BIN}")"
        ok "已安装二进制: $("${BIN_PATH}" -version 2>&1 || echo "${BIN_PATH}")"
        return
    fi

    command -v git >/dev/null 2>&1 || die "缺少 git，无法拉取源码"
    ensure_work_tmp_dir
    BUILD_TMP_DIR="${WORK_TMP_DIR}/build"
    mkdir -p -m 0700 "${BUILD_TMP_DIR}"

    info "拉取 tsubasa 源码 (${TSUBASA_REF})..."
    git clone --depth 1 --branch "${TSUBASA_REF}" "${TSUBASA_REPO}" "${BUILD_TMP_DIR}/src"

    local actual_commit expected_commit
    actual_commit="$(git -C "${BUILD_TMP_DIR}/src" rev-parse HEAD 2>/dev/null | tr '[:upper:]' '[:lower:]')"
    expected_commit="$(printf '%s' "${TSUBASA_COMMIT}" | tr '[:upper:]' '[:lower:]')"
    if [[ ! "${actual_commit}" =~ ^[0-9a-f]{40}$ || "${actual_commit}" != "${expected_commit}" ]]; then
        die "上游仓库 ${TSUBASA_REF} 提交哈希校验失败！期望: ${expected_commit}，实际: ${actual_commit:-unknown}"
    fi
    ok "已验证上游 ${TSUBASA_REF} 提交 SHA: ${actual_commit}"

    local req_go
    req_go="$(awk '/^go[[:space:]]+[0-9]/ {print $2; exit}' "${BUILD_TMP_DIR}/src/go.mod" || echo "1.27.3")"
    ensure_go "${req_go}"

    info "应用 Yamabiko ${BUILD_VERSION} 兼容补丁（QUIC/DTLS 混淆 + 限流受控 TCP/TLS 伪装 + GOMEMLIMIT 缓冲 + DisablePQ + 三栈 -faketcp-listen，协议栈 100% 原版 v310.34）..."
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

(root / "relay/masquerade.go").write_text(r'''// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"
	"time"
)

const (
	masqueradeMaxConcurrent  = 64
	masqueradeConnTimeout    = 30 * time.Second
	masqueradeReadTimeout    = 10 * time.Second
	masqueradeWriteTimeout   = 15 * time.Second
	masqueradeIdleTimeout    = 10 * time.Second
	masqueradeMaxHeaderBytes = 8 << 10
	masqueradeMaxReqBody     = 64 << 10
)

var (
	masqSemMu     sync.RWMutex
	masqueradeSem = make(chan struct{}, masqueradeMaxConcurrent)
)

func acquireMasqueradeSlot() (func(), bool) {
	masqSemMu.RLock()
	sem := masqueradeSem
	masqSemMu.RUnlock()
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, true
	default:
		return nil, false
	}
}

// prefixConn replays pre-read bytes before reading from the underlying net.Conn,
// clamps deadlines to hardDeadline so http.Server cannot extend a probe beyond
// the connection budget, and signals done when closed so a single-connection
// HTTP server exits cleanly.
type prefixConn struct {
	net.Conn
	pre          []byte
	done         chan struct{}
	once         sync.Once
	hardDeadline time.Time
}

func (c *prefixConn) clamp(t time.Time) time.Time {
	if c.hardDeadline.IsZero() {
		return t
	}
	if t.IsZero() || t.After(c.hardDeadline) {
		return c.hardDeadline
	}
	return t
}

func (c *prefixConn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(c.clamp(t)) }
func (c *prefixConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(c.clamp(t)) }
func (c *prefixConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(c.clamp(t)) }

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.pre) > 0 {
		n := copy(p, c.pre)
		c.pre = c.pre[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *prefixConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

// singleConnListener yields one net.Conn to http.Server.Serve and then blocks
// until that connection closes (or ctx cancels), so Serve stays alive for the
// full lifetime of the proxied HTTP/1.1 connection.
type singleConnListener struct {
	mu   sync.Mutex
	conn net.Conn
	done <-chan struct{}
	ctx  context.Context
	addr net.Addr
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	c := l.conn
	l.conn = nil
	l.mu.Unlock()
	if c != nil {
		return c, nil
	}
	select {
	case <-l.done:
	case <-l.ctx.Done():
	}
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error   { return nil }
func (l *singleConnListener) Addr() net.Addr { return l.addr }

var (
	masqCacheMu sync.Mutex
	masqProxies = make(map[string]*httputil.ReverseProxy)
)

func getMasqueradeProxy(rawURL string) *httputil.ReverseProxy {
	masqCacheMu.Lock()
	defer masqCacheMu.Unlock()
	if p, ok := masqProxies[rawURL]; ok {
		return p
	}
	target, err := url.Parse(rawURL)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		return nil
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
		},
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 8 * time.Second,
			MaxConnsPerHost:       masqueradeMaxConcurrent,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       15 * time.Second,
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	masqProxies[rawURL] = rp
	return rp
}

// serveMasquerade hands a non-tsubasa TCP/TLS connection (with its already-read
// prefix bytes) to a bounded HTTP/1.1 reverse proxy targeting s.cfg.TCPMasquerade.
// Concurrency and connection lifetimes are strictly capped so unauthenticated
// probes cannot abuse outbound bandwidth or exhaust file descriptors.
func (s *StreamServer) serveMasquerade(ctx context.Context, conn net.Conn, pre []byte) {
	proxy := getMasqueradeProxy(s.cfg.TCPMasquerade)
	if proxy == nil {
		return
	}
	release, ok := acquireMasqueradeSlot()
	if !ok {
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		var discard [4096]byte
		_, _ = conn.Read(discard[:])
		_ = conn.Close()
		return
	}
	defer release()

	masqCtx, cancel := context.WithTimeout(ctx, masqueradeConnTimeout)
	defer cancel()

	hardDeadline := time.Now().Add(masqueradeConnTimeout)
	done := make(chan struct{})
	pc := &prefixConn{Conn: conn, pre: pre, done: done, hardDeadline: hardDeadline}
	_ = pc.SetDeadline(hardDeadline)
	stopClose := context.AfterFunc(masqCtx, func() { _ = pc.Close() })
	defer stopClose()

	ln := &singleConnListener{conn: pc, done: done, ctx: masqCtx, addr: conn.LocalAddr()}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, masqueradeMaxReqBody)
		proxy.ServeHTTP(w, r)
	})
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: masqueradeReadTimeout,
		ReadTimeout:       masqueradeReadTimeout,
		WriteTimeout:      masqueradeWriteTimeout,
		IdleTimeout:       masqueradeIdleTimeout,
		MaxHeaderBytes:    masqueradeMaxHeaderBytes,
		BaseContext:       func(net.Listener) context.Context { return masqCtx },
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	srv.SetKeepAlivesEnabled(false)
	defer func() {
		_ = pc.Close()
		_ = srv.Close()
	}()
	_ = srv.Serve(ln)
}
''')

patch('internal/obfs/obfs.go', [
    ('\tModePlain Mode = iota // random prefix: the whole datagram uniformly random\n\tModeTLS               // a TLS application-data record header\n)\n\n',
     '\tModePlain Mode = iota // random prefix: the whole datagram uniformly random\n\tModeTLS               // a TLS application-data record header\n\tModeQUIC              // RFC 9000 QUIC 1-RTT short header (01xxxxxx + 4-byte pseudo-DCID)\n\tModeDTLS              // DTLS 1.2 application-data record header (17 fe fd 00 01)\n)\n\n'),
    ('\tcase ModeTLS:\n\t\treturn "tls"\n\tdefault:\n\t\treturn "mode?"\n',
     '\tcase ModeTLS:\n\t\treturn "tls"\n\tcase ModeQUIC:\n\t\treturn "quic"\n\tcase ModeDTLS:\n\t\treturn "dtls"\n\tdefault:\n\t\treturn "mode?"\n'),
    ('// may be changed concurrently with Wrap/Unwrap.\ntype Obfuscator struct {\n\tctr  *vaes.CTR\n\tmode atomic.Int32 // Mode\n}\n\n',
     '// may be changed concurrently with Wrap/Unwrap.\ntype Obfuscator struct {\n\tctr     *vaes.CTR\n\tcidMask [4]byte // PSK-derived mask turning session IDs into opaque QUIC DCIDs\n\tmode    atomic.Int32 // Mode\n}\n\n'),
    ('func New(psk []byte, mode Mode) *Obfuscator {\n\tkey := sha256.Sum256(append([]byte("tsubasa-obfs-v1\\x00"), psk...))\n\to := &Obfuscator{ctr: vaes.NewCTR(key[:])}\n\to.mode.Store(int32(mode))\n\treturn o\n}\n',
     'func New(psk []byte, mode Mode) *Obfuscator {\n\tkey := sha256.Sum256(append([]byte("tsubasa-obfs-v1\\x00"), psk...))\n\tcidHash := sha256.Sum256(append([]byte("tsubasa-cid-v1\\x00"), psk...))\n\to := &Obfuscator{ctr: vaes.NewCTR(key[:])}\n\tcopy(o.cidMask[:], cidHash[:4])\n\to.mode.Store(int32(mode))\n\treturn o\n}\n'),
    ('\tnonce := out[prefixLen : prefixLen+nonceLen]\n\tbody := out[prefixLen+nonceLen:]\n\tif Mode(o.mode.Load()) == ModeTLS {\n\t\t// Fake TLS application-data record header; length covers everything\n\t\t// after the 5-byte header (nonce + body), matching a real record.\n',
     '\tnonce := out[prefixLen : prefixLen+nonceLen]\n\tbody := out[prefixLen+nonceLen:]\n\tswitch Mode(o.mode.Load()) {\n\tcase ModeTLS:\n\t\t// Fake TLS application-data record header; length covers everything\n\t\t// after the 5-byte header (nonce + body), matching a real record.\n'),
    ('\t\tout[3], out[4] = byte(rlen>>8), byte(rlen)\n\t\tmustRand(nonce)\n\t} else {\n\t\t// Random prefix + nonce in one draw: no fixed bytes anywhere.\n\t\tmustRand(out[:prefixLen+nonceLen])\n',
     '\t\tout[3], out[4] = byte(rlen>>8), byte(rlen)\n\t\tmustRand(nonce)\n\tcase ModeQUIC:\n\t\t// RFC 9000 QUIC 1-RTT Short Header: Header Form=0, Fixed Bit=1,\n\t\t// remaining 6 bits protected/random, followed by a 4-byte DCID.\n\t\tmustRand(out[:prefixLen+nonceLen])\n\t\tout[0] = 0x40 | (out[0] & 0x3F)\n\t\tif len(pkt) >= 4 && (pkt[0]|pkt[1]|pkt[2]|pkt[3]) != 0 {\n\t\t\tout[1] = pkt[0] ^ o.cidMask[0]\n\t\t\tout[2] = pkt[1] ^ o.cidMask[1]\n\t\t\tout[3] = pkt[2] ^ o.cidMask[2]\n\t\t\tout[4] = pkt[3] ^ o.cidMask[3]\n\t\t}\n\tcase ModeDTLS:\n\t\t// DTLS 1.2 Application Data magic + version + epoch 1.\n\t\tout[0], out[1], out[2], out[3], out[4] = 0x17, 0xfe, 0xfd, 0x00, 0x01\n\t\tmustRand(nonce)\n\tdefault:\n\t\t// Random prefix + nonce in one draw: no fixed bytes anywhere.\n\t\tmustRand(out[:prefixLen+nonceLen])\n'),
])

patch('streamconn/streamconn.go', [
    ('\t"io"\n\t"net"\n\t"sync"\n\t"time"\n',
     '\t"io"\n\t"net"\n\t"os"\n\t"sync"\n\t"time"\n'),
    ('\t\treturn nil, err\n\t}\n\treturn &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil\n}\n',
     '\t\treturn nil, err\n\t}\n\treturn &tls.Config{\n\t\tCertificates: []tls.Certificate{cert},\n\t\tMinVersion:   tls.VersionTLS12,\n\t\tNextProtos:   []string{"http/1.1"},\n\t}, nil\n}\n\n// ServerTLSConfigFiles builds a server TLS config from cert/key file paths that\n// automatically hot-reloads whenever the certificate file\'s mtime changes (e.g.\n// when Hysteria2 / Certbot / acme.sh renews a Let\'s Encrypt certificate).\nfunc ServerTLSConfigFiles(certFile, keyFile string) (*tls.Config, error) {\n\tinitial, err := tls.LoadX509KeyPair(certFile, keyFile)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tvar initMod time.Time\n\tif fi, serr := os.Stat(certFile); serr == nil {\n\t\tinitMod = fi.ModTime()\n\t}\n\tvar (\n\t\tmu       sync.RWMutex\n\t\tcur      = &initial\n\t\tlastMod  = initMod\n\t\tlastStat = time.Now()\n\t)\n\tgetCert := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {\n\t\tmu.RLock()\n\t\tc := cur\n\t\tstale := time.Since(lastStat) >= time.Minute\n\t\tmu.RUnlock()\n\t\tif !stale {\n\t\t\treturn c, nil\n\t\t}\n\t\tmu.Lock()\n\t\tdefer mu.Unlock()\n\t\tif time.Since(lastStat) < time.Minute {\n\t\t\treturn cur, nil\n\t\t}\n\t\tlastStat = time.Now()\n\t\tfi, err := os.Stat(certFile)\n\t\tif err == nil && !fi.ModTime().Equal(lastMod) {\n\t\t\tif fresh, lerr := tls.LoadX509KeyPair(certFile, keyFile); lerr == nil {\n\t\t\t\tcur = &fresh\n\t\t\t\tlastMod = fi.ModTime()\n\t\t\t}\n\t\t}\n\t\treturn cur, nil\n\t}\n\treturn &tls.Config{\n\t\tGetCertificate: getCert,\n\t\tMinVersion:     tls.VersionTLS12,\n\t\tNextProtos:     []string{"http/1.1"},\n\t}, nil\n}\n'),
])

patch('relay/config.go', [
    ('\t\treturn fmt.Errorf("relay config: several paths need the UDP transport, not %q", c.Transport)\n\t}\n\tif c.ObfsPrefix != "" && c.ObfsPrefix != "none" && c.ObfsPrefix != "tls" {\n\t\treturn fmt.Errorf("relay config: invalid obfs prefix %q", c.ObfsPrefix)\n\t}\n',
     '\t\treturn fmt.Errorf("relay config: several paths need the UDP transport, not %q", c.Transport)\n\t}\n\tif c.ObfsPrefix != "" && c.ObfsPrefix != "none" && c.ObfsPrefix != "tls" && c.ObfsPrefix != "quic" && c.ObfsPrefix != "dtls" {\n\t\treturn fmt.Errorf("relay config: invalid obfs prefix %q", c.ObfsPrefix)\n\t}\n'),
])

patch('relay/obfswire.go', [
    ('// obfsMode maps Config.ObfsPrefix to an obfs.Mode.\nfunc (c Config) obfsMode() obfs.Mode {\n\tif c.ObfsPrefix == "tls" {\n\t\treturn obfs.ModeTLS\n\t}\n\treturn obfs.ModePlain\n}\n\n',
     '// obfsMode maps Config.ObfsPrefix to an obfs.Mode.\nfunc (c Config) obfsMode() obfs.Mode {\n\tswitch c.ObfsPrefix {\n\tcase "tls":\n\t\treturn obfs.ModeTLS\n\tcase "quic":\n\t\treturn obfs.ModeQUIC\n\tcase "dtls":\n\t\treturn obfs.ModeDTLS\n\tdefault:\n\t\treturn obfs.ModePlain\n\t}\n}\n\n'),
])

patch('relay/relay.go', [
    ('\tInner      []netip.Prefix\n\tWorkers    int           // Server: parallel receive workers via SO_REUSEPORT (Linux; <=1 -> single)\n\tAutotune   time.Duration // Client: try the obfuscation\'s prefixes and keep the one that loses less, this often (0 = off)\n\tObfs       bool          // wrap the wire in the PSK-keyed obfuscation layer (set on both ends)\n\tObfsPrefix string        // obfs prefix: "" / "none" (random) or "tls" (each datagram begins like a TLS record)\n\t// Look is how the wire looks to someone watching it. "": as Obfs says. "quic":\n\t// a session opens as a browser\'s QUIC handshake and every packet after is a\n',
     '\tInner         []netip.Prefix\n\tWorkers       int           // Server: parallel receive workers via SO_REUSEPORT (Linux; <=1 -> single)\n\tAutotune      time.Duration // Client: try the obfuscation\'s prefixes and keep the one that loses less, this often (0 = off)\n\tObfs          bool          // wrap the wire in the PSK-keyed obfuscation layer (set on both ends)\n\tObfsPrefix    string        // obfs prefix: "" / "none" (random), "tls", "quic", or "dtls"\n\tTCPMasquerade string        // Server (TCP/TLS): optional HTTP reverse-proxy target URL for non-tsubasa probes\n\t// Look is how the wire looks to someone watching it. "": as Obfs says. "quic":\n\t// a session opens as a browser\'s QUIC handshake and every packet after is a\n'),
    ('\tHop      time.Duration\n\tnoPQ     bool                                      // tests: do not announce the post-quantum exchange\n\tjudgeOn  int                                       // tests: packets a path is judged on (link.JudgeOn); 0 for the link\'s own\n\twayOutOf func(server *net.UDPAddr) (net.IP, error) // tests: the local address a socket to server would have\n\tcarry    *CarryPort                                // the session\'s wire is a channel of a chain, not a socket (NewCarriedClient)\n\tbare     bool                                      // this end carries for others, and takes bare payloads to carry (crypto.CapCarry)\n\trelays   bool                                      // this end is a chain\'s relay: it says how the hops beyond it are doing (crypto.CapHops)\n\tnoBare   bool                                      // tests: it carries, but does not announce crypto.CapCarry\n\tRouter   PacketRouter                              // Client (VPN): optional per-app router; nil = plain split tunnel (unchanged path)\n',
     '\tHop       time.Duration\n\tDisablePQ bool                                      // do not announce the post-quantum exchange (crypto.CapPQ)\n\tnoPQ      bool                                      // tests: do not announce the post-quantum exchange\n\tjudgeOn   int                                       // tests: packets a path is judged on (link.JudgeOn); 0 for the link\'s own\n\twayOutOf  func(server *net.UDPAddr) (net.IP, error) // tests: the local address a socket to server would have\n\tcarry     *CarryPort                                // the session\'s wire is a channel of a chain, not a socket (NewCarriedClient)\n\tbare      bool                                      // this end carries for others, and takes bare payloads to carry (crypto.CapCarry)\n\trelays    bool                                      // this end is a chain\'s relay: it says how the hops beyond it are doing (crypto.CapHops)\n\tnoBare    bool                                      // tests: it carries, but does not announce crypto.CapCarry\n\tRouter    PacketRouter                              // Client (VPN): optional per-app router; nil = plain split tunnel (unchanged path)\n'),
])

patch('relay/pq.go', [
    ('func (c Config) announced(caps crypto.Caps) crypto.Caps {\n\tif c.noPQ {\n\t\tcaps &^= crypto.CapPQ\n\t}\n',
     'func (c Config) announced(caps crypto.Caps) crypto.Caps {\n\tif c.noPQ || c.DisablePQ {\n\t\tcaps &^= crypto.CapPQ\n\t}\n'),
    ('func (c Config) newInitiator() (*crypto.Initiator, error) {\n\ti, err := crypto.NewInitiator(c.PSK)\n\tif err == nil && (c.noPQ || c.bare) {\n',
     'func (c Config) newInitiator() (*crypto.Initiator, error) {\n\ti, err := crypto.NewInitiator(c.PSK)\n\tif err == nil && (c.noPQ || c.DisablePQ || c.bare) {\n'),
])

patch('relay/faketcp_wire.go', [
    ('\talsoCarried(runCtx, hub, udpCfg)\n\treturn runServerPair(runCtx, "UDP", udpSrv.Run, "fake-TCP", ftSrv.Run)\n}\n',
     '\talsoCarried(runCtx, hub, udpCfg)\n\treturn runServerPair(runCtx, "UDP", udpSrv.Run, "fake-TCP", ftSrv.Run)\n}\n\n// RunTripleTunServer serves VPN clients over UDP, TCP/TLS stream, and fake-TCP\n// listeners simultaneously, sharing one TUN device through a single\n// demultiplexing hub. Each listener runs with its own transport-specific config\n// (including SYN-gate + gVisor sitestack on fake-TCP when cfg.Look is set),\n// while sharing the hub, Config.Users peer reload group, and optional carried chain.\nfunc RunTripleTunServer(ctx context.Context, udp packetWire, tcpLn net.Listener, ftcp packetWire, dev tunDevice, cfg Config) error {\n\thub := newTunHub(dev)\n\trunCtx, cancel := context.WithCancel(ctx)\n\tdefer cancel()\n\tudpCfg := cfg\n\tudpCfg.Transport = "udp"\n\tstrCfg := cfg\n\tstrCfg.Transport = "udp"\n\tftCfg := cfg\n\tftCfg.Transport = "faketcp"\n\tudpSrv := newMultiTunServerHub(udp, hub, udpCfg)\n\tstrSrv := newStreamServerHub(tcpLn, hub, strCfg)\n\tftSrv := newMultiTunServerHub(ftcp, hub, ftCfg)\n\talsoCarried(runCtx, hub, udpCfg)\n\terrs := make(chan namedRunError, 4)\n\tgo func() { errs <- namedRunError{"TUN hub", hub.run(runCtx)} }()\n\tgo func() { errs <- namedRunError{"UDP", udpSrv.Run(runCtx)} }()\n\tgo func() { errs <- namedRunError{"stream", strSrv.Run(runCtx)} }()\n\tgo func() { errs <- namedRunError{"fake-TCP", ftSrv.Run(runCtx)} }()\n\tvar first namedRunError\n\treceived := 0\n\tselect {\n\tcase <-ctx.Done():\n\tcase first = <-errs:\n\t\treceived = 1\n\t}\n\tcancel()\n\tfor received < 4 {\n\t\t<-errs\n\t\treceived++\n\t}\n\tif ctx.Err() != nil {\n\t\treturn ctx.Err()\n\t}\n\tif first.err == nil {\n\t\treturn fmt.Errorf("%s stopped unexpectedly", first.name)\n\t}\n\treturn fmt.Errorf("%s: %w", first.name, first.err)\n}\n'),
])

patch('relay/stream.go', [
    ('\t"crypto/rand"\n\t"crypto/tls"\n\t"errors"\n\t"fmt"\n\t"net"\n\t"net/netip"\n',
     '\t"crypto/rand"\n\t"crypto/tls"\n\t"encoding/binary"\n\t"errors"\n\t"fmt"\n\t"io"\n\t"net"\n\t"net/netip"\n'),
    ('\tif sc == nil {\n\t\tsc = streamconn.New(conn, maxDatagram)\n\t\t// Handshake. On any failure we just close — a prober gets nothing back,\n\t\t// exactly like the UDP path.\n\t\tn, err := sc.ReadMsg(buf)\n\t\tif err != nil {\n\t\t\treturn\n\t\t}\n\t\tresp, se, k, err := s.keys.accept(s.cfg, buf[:n], -1, conn.RemoteAddr())\n\t\tif err != nil {\n\t\t\tif n, due := s.keys.failed.count(time.Now()); due {\n',
     '\tif sc == nil {\n\t\tsc = streamconn.New(conn, maxDatagram)\n\t\t// Handshake with optional HTTP reverse-proxy masquerade for non-tsubasa probes.\n\t\tvar hdr [2]byte\n\t\tif _, err := io.ReadFull(conn, hdr[:]); err != nil {\n\t\t\treturn\n\t\t}\n\t\tmsgLen := int(binary.BigEndian.Uint16(hdr[:]))\n\t\tif msgLen < 72 || msgLen > 1024 {\n\t\t\tif s.cfg.TCPMasquerade != "" {\n\t\t\t\ts.serveMasquerade(ctx, conn, hdr[:])\n\t\t\t}\n\t\t\treturn\n\t\t}\n\t\tif _, err := io.ReadFull(conn, buf[:msgLen]); err != nil {\n\t\t\treturn\n\t\t}\n\t\tresp, se, k, err := s.keys.accept(s.cfg, buf[:msgLen], -1, conn.RemoteAddr())\n\t\tif err != nil {\n\t\t\tif n, due := s.keys.failed.count(time.Now()); due {\n'),
    ('\t\t\tif resp != nil { // an answer that says why, for a peer that authenticated\n\t\t\t\t_ = sc.WriteMsg(resp)\n\t\t\t}\n\t\t\treturn\n',
     '\t\t\tif resp != nil { // an answer that says why, for a peer that authenticated\n\t\t\t\t_ = sc.WriteMsg(resp)\n\t\t\t\treturn\n\t\t\t}\n\t\t\tif s.cfg.TCPMasquerade != "" {\n\t\t\t\tpre := make([]byte, 2+msgLen)\n\t\t\t\tcopy(pre[:2], hdr[:])\n\t\t\t\tcopy(pre[2:], buf[:msgLen])\n\t\t\t\ts.serveMasquerade(ctx, conn, pre)\n\t\t\t}\n\t\t\treturn\n'),
])

patch('cmd/tsubasa-tun/main.go', [
    ('\t"os"\n\t"os/signal"\n\t"strings"\n\t"syscall"\n',
     '\t"os"\n\t"os/signal"\n\t"runtime/debug"\n\t"strconv"\n\t"strings"\n\t"syscall"\n'),
    ('\tlookName := flag.String("look-name", "", "client: "+"with -look quic: the server name the handshake asks for, the name of the site the server\'s -look-site is")\n\tlookSite := flag.String("look-site", "", "server: "+"with -look quic: the real site, host:port (UDP, as for HTTP/3), that flights which are not handshakes of this build are carried to, so that whoever probes the port talks to that site; it is sent at most three times what it sent. Over fake-TCP the same host:port over TCP, where a stranger\'s connection, its SYN not a client\'s, is carried. Empty: such flights get no answer, and a stranger\'s SYN none")\n\tobfsPrefix := flag.String("obfs-prefix", "none", "obfs prefix for this node\'s egress: none|tls (the peer decodes either, so it need NOT match)")\n\tpaths := flag.Int("paths", 1, "client: sockets to open to the server, each a path of the one session with a source port of its own. Routers send different source ports over different links, which lose differently: each end measures every path and sends on those that lose least. 1 = one path. UDP transport only")\n\treorder := flag.Bool("reorder", true, "resequence the received inner stream so path reordering doesn\'t make the inner TCP false-retransmit (each end, for what it receives; in-order traffic is unaffected)")\n',
     '\tlookName := flag.String("look-name", "", "client: "+"with -look quic: the server name the handshake asks for, the name of the site the server\'s -look-site is")\n\tlookSite := flag.String("look-site", "", "server: "+"with -look quic: the real site, host:port (UDP, as for HTTP/3), that flights which are not handshakes of this build are carried to, so that whoever probes the port talks to that site; it is sent at most three times what it sent. Over fake-TCP the same host:port over TCP, where a stranger\'s connection, its SYN not a client\'s, is carried. Empty: such flights get no answer, and a stranger\'s SYN none")\n\tobfsPrefix := flag.String("obfs-prefix", "none", "obfs prefix for this node\'s egress: none|tls|quic|dtls (the peer decodes any, so it need NOT match)")\n\tpaths := flag.Int("paths", 1, "client: sockets to open to the server, each a path of the one session with a source port of its own. Routers send different source ports over different links, which lose differently: each end measures every path and sends on those that lose least. 1 = one path. UDP transport only")\n\treorder := flag.Bool("reorder", true, "resequence the received inner stream so path reordering doesn\'t make the inner TCP false-retransmit (each end, for what it receives; in-order traffic is unaffected)")\n'),
    ('\ttcpListen := flag.String("tcp-listen", "", "server: also accept the TCP/TLS stream transport here (e.g. :443) — the UDP-blocked fallback, sharing one TUN (implies multi)")\n',
     '\ttcpListen := flag.String("tcp-listen", "", "server: also accept the TCP/TLS stream transport here (e.g. :443) — the UDP-blocked fallback, sharing one TUN (implies multi)")\n\tfaketcpListen := flag.String("faketcp-listen", "", "server: also accept fake-TCP flows here (e.g. :15301 or :15400-15463), sharing one TUN with UDP and optional -tcp-listen (implies -multi; must not overlap -tcp-listen port)")\n'),
    ('\ttcpCert := flag.String("tcp-cert", "", "server: PEM certificate for the TCP listener (with -tcp-key enables TLS; omit for plain TCP)")\n\ttcpKey := flag.String("tcp-key", "", "server: PEM private key for the TCP listener")\n\troutes := flag.String("routes", "", "client: route these CIDRs through the tunnel, comma-separated (auto-reverted; \'0.0.0.0/0\' = full tunnel, pins the server IPs via the old gateway first; IPv6 ones too, \'::/0\' for all of it)")\n',
     '\ttcpCert := flag.String("tcp-cert", "", "server: PEM certificate for the TCP listener (with -tcp-key enables TLS; omit for plain TCP)")\n\ttcpKey := flag.String("tcp-key", "", "server: PEM private key for the TCP listener")\n\ttcpMasquerade := flag.String("tcp-masquerade", "", "server: reverse-proxy non-tsubasa TCP/TLS probes to this URL (e.g. https://news.ycombinator.com/)")\n\troutes := flag.String("routes", "", "client: route these CIDRs through the tunnel, comma-separated (auto-reverted; \'0.0.0.0/0\' = full tunnel, pins the server IPs via the old gateway first; IPv6 ones too, \'::/0\' for all of it)")\n'),
    ('\tif err := validateTransportFlags(*mode, *transport, *tcpListen); err != nil {\n\t\tlog.Fatal("tsubasa-tun: " + err.Error())\n\t}\n',
     '\tif err := validateTransportFlags(*mode, *transport, *tcpListen); err != nil {\n\t\tlog.Fatal("tsubasa-tun: " + err.Error())\n\t}\n\tif err := validateFakeTCPListenFlags(*mode, *transport, *tcpListen, *faketcpListen); err != nil {\n\t\tlog.Fatal("tsubasa-tun: " + err.Error())\n\t}\n'),
    ('\t\tcfg.NoTailRepair = !*tailRepair\n\t\tcfg.LookTarget = *lookSite\n\t\tif cfg.MaxRate, err = relay.ParseRate(*maxRate); err != nil {\n\t\t\tlog.Fatalf("tsubasa-tun: -max-rate: %v", err)\n',
     '\t\tcfg.NoTailRepair = !*tailRepair\n\t\tcfg.LookTarget = *lookSite\n\t\tcfg.TCPMasquerade = *tcpMasquerade\n\t\tif lim := debug.SetMemoryLimit(-1); lim/32 < (8 << 20) {\n\t\t\tcfg.StreamSendBuffer = int(max(lim/32, 64<<10))\n\t\t}\n\t\tif cfg.MaxRate, err = relay.ParseRate(*maxRate); err != nil {\n\t\t\tlog.Fatalf("tsubasa-tun: -max-rate: %v", err)\n'),
    ('\tif err := cfg.Validate(); err != nil {\n\t\tlog.Fatalf("tsubasa-tun: %v", err)\n\t}\n',
     '\tif err := cfg.Validate(); err != nil {\n\t\tlog.Fatalf("tsubasa-tun: %v", err)\n\t}\n\tif *mode == "server" && *faketcpListen != "" {\n\t\tftCfg := cfg\n\t\tftCfg.Transport = "faketcp"\n\t\tif err := ftCfg.Validate(); err != nil {\n\t\t\tlog.Fatalf("tsubasa-tun: -faketcp-listen: %v", err)\n\t\t}\n\t}\n'),
    ('\t\terr := runTunServer(ctx, dev, cfg, tunServerOptions{\n\t\t\tlisten: *listen, transport: *transport, idle: *idle, gateway: *gateway,\n\t\t\ttunSubnet: tunSubnet, multi: *multi, tcpListen: *tcpListen,\n\t\t\ttcpCert: *tcpCert, tcpKey: *tcpKey,\n\t\t})\n',
     '\t\terr := runTunServer(ctx, dev, cfg, tunServerOptions{\n\t\t\tlisten: *listen, transport: *transport, idle: *idle, gateway: *gateway,\n\t\t\ttunSubnet: tunSubnet, multi: *multi, tcpListen: *tcpListen,\n\t\t\ttcpCert: *tcpCert, tcpKey: *tcpKey, faketcpListen: *faketcpListen,\n\t\t})\n'),
    ('\ttcpListen, tcpCert, tcpKey   string\n}\n\nfunc runTunServer(ctx context.Context, dev *tun.Device, cfg relay.Config, opts tunServerOptions) error {\n\tcfg.Idle = opts.idle\n\tif opts.gateway {\n\t\trevert, err := netcfg.SetupGateway(opts.tunSubnet)\n\t\tif err != nil {\n\t\t\treturn fmt.Errorf("gateway setup: %w", err)\n\t\t}\n\t\tdefer revert() // runs before main reports any later listener/runtime error\n\t}\n\tif !cfg.ClientToClient && (opts.multi || opts.tcpListen != "" || opts.transport == "auto") {\n\t\tlog.Print("tsubasa-tun: clients of this server are kept apart; -client-to-client lets them reach each other")\n\t}\n\tif opts.tcpListen != "" {\n\t\tudpConn, err := relay.ListenPorts(opts.listen, false)\n\t\tif err != nil {\n\t\t\treturn fmt.Errorf("UDP listen: %w", err)\n\t\t}\n\t\tdefer udpConn.Close()\n\t\tvar tcpLn net.Listener\n\t\tif opts.tcpCert != "" {\n\t\t\tcertPEM, readErr := os.ReadFile(opts.tcpCert)\n\t\t\tif readErr != nil {\n\t\t\t\treturn fmt.Errorf("read TCP certificate: %w", readErr)\n\t\t\t}\n\t\t\tkeyPEM, readErr := os.ReadFile(opts.tcpKey)\n\t\t\tif readErr != nil {\n\t\t\t\treturn fmt.Errorf("read TCP key: %w", readErr)\n\t\t\t}\n\t\t\ttlsConf, tlsErr := streamconn.ServerTLSConfig(certPEM, keyPEM)\n\t\t\tif tlsErr != nil {\n\t\t\t\treturn fmt.Errorf("TCP TLS: %w", tlsErr)\n\t\t\t}\n\t\t\ttcpLn, err = tls.Listen("tcp", opts.tcpListen, tlsConf)\n\t\t} else {\n\t\t\ttcpLn, err = net.Listen("tcp", opts.tcpListen)\n\t\t}\n\t\tif err != nil {\n\t\t\treturn fmt.Errorf("TCP listen: %w", err)\n\t\t}\n\t\tdefer tcpLn.Close()\n\t\tlog.Printf("tsubasa-tun dual server: UDP %s + TCP %s (tls=%v) | %s -> kernel | gateway=%v",\n\t\t\topts.listen, opts.tcpListen, opts.tcpCert != "", dev.Name(), opts.gateway)\n\t\treturn relay.RunDualTunServer(ctx, udpConn, tcpLn, dev, cfg)\n\t}\n',
     '\ttcpListen, tcpCert, tcpKey   string\n\tfaketcpListen                string\n}\n\nfunc runTunServer(ctx context.Context, dev *tun.Device, cfg relay.Config, opts tunServerOptions) error {\n\tcfg.Idle = opts.idle\n\tif opts.gateway {\n\t\trevert, err := netcfg.SetupGateway(opts.tunSubnet)\n\t\tif err != nil {\n\t\t\treturn fmt.Errorf("gateway setup: %w", err)\n\t\t}\n\t\tdefer revert() // runs before main reports any later listener/runtime error\n\t}\n\tif !cfg.ClientToClient && (opts.multi || opts.tcpListen != "" || opts.faketcpListen != "" || opts.transport == "auto") {\n\t\tlog.Print("tsubasa-tun: clients of this server are kept apart; -client-to-client lets them reach each other")\n\t}\n\tif opts.tcpListen != "" {\n\t\tudpConn, err := relay.ListenPorts(opts.listen, false)\n\t\tif err != nil {\n\t\t\treturn fmt.Errorf("UDP listen: %w", err)\n\t\t}\n\t\tdefer udpConn.Close()\n\t\tvar tcpLn net.Listener\n\t\tif opts.tcpCert != "" {\n\t\t\ttlsConf, tlsErr := streamconn.ServerTLSConfigFiles(opts.tcpCert, opts.tcpKey)\n\t\t\tif tlsErr != nil {\n\t\t\t\treturn fmt.Errorf("TCP TLS: %w", tlsErr)\n\t\t\t}\n\t\t\ttcpLn, err = tls.Listen("tcp", opts.tcpListen, tlsConf)\n\t\t} else {\n\t\t\ttcpLn, err = net.Listen("tcp", opts.tcpListen)\n\t\t}\n\t\tif err != nil {\n\t\t\treturn fmt.Errorf("TCP listen: %w", err)\n\t\t}\n\t\tdefer tcpLn.Close()\n\t\tif opts.faketcpListen != "" {\n\t\t\tftConn, err := relay.ListenFakeTCP(opts.faketcpListen)\n\t\t\tif err != nil {\n\t\t\t\treturn fmt.Errorf("fake-TCP listen: %w", err)\n\t\t\t}\n\t\t\tdefer ftConn.Close()\n\t\t\tlog.Printf("tsubasa-tun triple server: UDP %s + TCP %s (tls=%v masquerade=%q) + fake-TCP %s | %s -> kernel | gateway=%v",\n\t\t\t\topts.listen, opts.tcpListen, opts.tcpCert != "", cfg.TCPMasquerade, opts.faketcpListen, dev.Name(), opts.gateway)\n\t\t\treturn relay.RunTripleTunServer(ctx, udpConn, tcpLn, ftConn, dev, cfg)\n\t\t}\n\t\tlog.Printf("tsubasa-tun dual server: UDP %s + TCP %s (tls=%v masquerade=%q) | %s -> kernel | gateway=%v",\n\t\t\topts.listen, opts.tcpListen, opts.tcpCert != "", cfg.TCPMasquerade, dev.Name(), opts.gateway)\n\t\treturn relay.RunDualTunServer(ctx, udpConn, tcpLn, dev, cfg)\n\t}\n\tif opts.faketcpListen != "" {\n\t\tudpConn, err := relay.ListenPorts(opts.listen, false)\n\t\tif err != nil {\n\t\t\treturn fmt.Errorf("UDP listen: %w", err)\n\t\t}\n\t\tdefer udpConn.Close()\n\t\tftConn, err := relay.ListenFakeTCP(opts.faketcpListen)\n\t\tif err != nil {\n\t\t\treturn fmt.Errorf("fake-TCP listen: %w", err)\n\t\t}\n\t\tdefer ftConn.Close()\n\t\tlog.Printf("tsubasa-tun dual UDP+faketcp server: UDP %s + fake-TCP %s | %s -> kernel | gateway=%v",\n\t\t\topts.listen, opts.faketcpListen, dev.Name(), opts.gateway)\n\t\treturn relay.RunDualUDPFakeTCPServer(ctx, udpConn, ftConn, dev, cfg)\n\t}\n'),
    ('\tif mode == "server" && tcpListen != "" && transport != "udp" {\n\t\treturn fmt.Errorf("-transport %s cannot be combined with -tcp-listen (use -transport udp for UDP+TCP stream, or -transport auto for UDP+fake-TCP)", transport)\n\t}\n\treturn nil\n}\n',
     '\tif mode == "server" && tcpListen != "" && transport != "udp" {\n\t\treturn fmt.Errorf("-transport %s cannot be combined with -tcp-listen (use -transport udp for UDP+TCP stream, or -transport auto for UDP+fake-TCP)", transport)\n\t}\n\treturn nil\n}\n\nfunc parseFakeTCPPortRange(addr string) (first, last int, err error) {\n\thost, ports, err := net.SplitHostPort(addr)\n\tif err != nil {\n\t\treturn 0, 0, fmt.Errorf("invalid -faketcp-listen %q: %w", addr, err)\n\t}\n\tif host != "" {\n\t\tip, perr := netip.ParseAddr(host)\n\t\tif perr != nil {\n\t\t\treturn 0, 0, fmt.Errorf("invalid -faketcp-listen %q: %w", addr, perr)\n\t\t}\n\t\tif !ip.Is4() {\n\t\t\treturn 0, 0, fmt.Errorf("invalid -faketcp-listen %q: IPv4 only", addr)\n\t\t}\n\t}\n\tif a, b, ranged := strings.Cut(ports, "-"); ranged {\n\t\tfirst, err1 := strconv.Atoi(a)\n\t\tlast, err2 := strconv.Atoi(b)\n\t\tif err1 != nil || err2 != nil || first < 1 || last > 65535 || first > last {\n\t\t\treturn 0, 0, fmt.Errorf("invalid -faketcp-listen %q: port range must be FIRST-LAST within 1..65535", addr)\n\t\t}\n\t\tif last-first+1 > 64 {\n\t\t\treturn 0, 0, fmt.Errorf("invalid -faketcp-listen %q: %d ports exceeds maximum of 64", addr, last-first+1)\n\t\t}\n\t\treturn first, last, nil\n\t}\n\tp, err := strconv.Atoi(ports)\n\tif err != nil || p < 1 || p > 65535 {\n\t\treturn 0, 0, fmt.Errorf("invalid -faketcp-listen %q: port must be in 1..65535", addr)\n\t}\n\treturn p, p, nil\n}\n\nfunc validateFakeTCPListenFlags(mode, transport, tcpListen, faketcpListen string) error {\n\tif mode != "server" || faketcpListen == "" {\n\t\treturn nil\n\t}\n\tif transport != "udp" {\n\t\treturn fmt.Errorf("-transport %s cannot be combined with -faketcp-listen (use -transport udp with -faketcp-listen, or omit -faketcp-listen for -transport %s)", transport, transport)\n\t}\n\tftFirst, ftLast, err := parseFakeTCPPortRange(faketcpListen)\n\tif err != nil {\n\t\treturn err\n\t}\n\tif tcpListen != "" {\n\t\t_, tcpPortStr, err := net.SplitHostPort(tcpListen)\n\t\tif err == nil {\n\t\t\tif tcpPort, perr := net.LookupPort("tcp", tcpPortStr); perr == nil && tcpPort >= ftFirst && tcpPort <= ftLast {\n\t\t\t\treturn fmt.Errorf("-faketcp-listen %q overlaps -tcp-listen %q (fake-TCP raw sockets and RST-drop rules must use distinct TCP port(s))", faketcpListen, tcpListen)\n\t\t\t}\n\t\t}\n\t}\n\treturn nil\n}\n'),
])

patch('cmd/tsubasa-tun/modeflags.go', [
    ('var (\n\tclientOnlyFlags = []string{"server", "calibrate", "pmtu", "paths", "keepalive", "hop", "metrics", "routes", "look-name", "via", "via-password"}\n\tserverOnlyFlags = []string{"listen", "streams", "tail-repair", "gateway", "multi", "tcp-listen", "tcp-cert", "tcp-key", "idle", "look-site", "carry-listen", "carry-password", "max-rate", "client-to-client", "link"}\n',
     'var (\n\tclientOnlyFlags = []string{"server", "calibrate", "pmtu", "paths", "keepalive", "hop", "metrics", "routes", "look-name", "via", "via-password"}\n\tserverOnlyFlags = []string{"listen", "streams", "tail-repair", "gateway", "multi", "tcp-listen", "tcp-cert", "tcp-key", "tcp-masquerade", "faketcp-listen", "idle", "look-site", "carry-listen", "carry-password", "max-rate", "client-to-client", "link"}\n'),
])

patch('link/paths.go', [
    ('\tlastEval time.Time\n\tlastData atomic.Int64 // unix nanoseconds of the last application datagram\n\n\t// What carrying the session\'s traffic costs a path, as it was last seen\n',
     '\tlastEval time.Time\n\tlastData atomic.Int64 // unix nanoseconds of the last application datagram\n\n\t// Steady-path stability state (all under mu): prevents a loaded stream\n\t// path (carrying BBR traffic) from being evicted by idle keepalive-only\n\t// paths before load-induced loss is measured, and carries the learned rate\n\t// over via Careful Resume when steady does switch.\n\tsteadyAt       time.Time\n\tsteadyOnTrust  bool\n\tsteadyPromised float64\n\n\t// What carrying the session\'s traffic costs a path, as it was last seen\n'),
    ('// steadyLocked chooses the steady path again from the candidates and the new\n// active set: the one in use while it is still active, else the active one\n// that loses least, then has the shortest round trip.\nfunc (ps *pathSet) steadyLocked(cands []candidate, active []uint8) {\n\tif isActive(active, uint8(ps.steady.Load())) {\n\t\treturn\n\t}\n\tbest, found := active[0], false\n\tvar bc candidate\n\tfor _, c := range cands {\n\t\tif !isActive(active, c.id) || !c.known {\n\t\t\tcontinue\n\t\t}\n\t\tif !found || c.loss < bc.loss || (c.loss == bc.loss && c.rtt < bc.rtt) {\n\t\t\tbest, bc, found = c.id, c, true\n\t\t}\n\t}\n\tps.steady.Store(uint32(best))\n}\n',
     '// steadyLocked chooses the steady path again from the candidates and the new\n// active set: the one in use while it is still active (or while carrying stream\n// traffic and not dead / not clearly beaten after load-loss compensation), else\n// the best active candidate, carrying its learned rate over via Careful Resume.\n// Caller holds l.ps.mu.\nfunc (l *Link) steadyLocked(cands []candidate, active []uint8, now time.Time) {\n\tps := &l.ps\n\tcur := uint8(ps.steady.Load())\n\tvar curCand candidate\n\thaveCur := false\n\tfor _, c := range cands {\n\t\tif c.id == cur {\n\t\t\tcurCand = c\n\t\t\thaveCur = true\n\t\t\tbreak\n\t\t}\n\t}\n\tcurEst := l.paths[cur].est\n\tcurView := curEst.View()\n\tcarryingStream := curView.Told && (curView.Bandwidth > 0 || curView.Delivered > 0)\n\tif carryingStream && ps.steadyAt.IsZero() {\n\t\tps.steadyAt = now\n\t}\n\tif ps.steadyOnTrust {\n\t\tif with, n := curEst.LossSince(int(cur)); n >= ps.judge() {\n\t\t\tps.load, ps.loadRate = max(1-(1-with)/max(1-ps.steadyPromised, 1e-9), 0), ps.rate\n\t\t\tps.steadyOnTrust = false\n\t\t}\n\t}\n\tif isActive(active, cur) {\n\t\treturn\n\t}\n\tif haveCur && !curCand.dead && carryingStream {\n\t\tconst (\n\t\t\tsteadyStartupGrace = 8 * time.Second\n\t\t\tsteadyDwellMin     = 4 * time.Second\n\t\t\tsteadyCatastrophic = 0.35\n\t\t)\n\t\tage := now.Sub(ps.steadyAt)\n\t\tcatastrophic := curCand.known && curCand.loss >= steadyCatastrophic\n\t\tif !catastrophic {\n\t\t\tif (!curView.Filled && age < steadyStartupGrace) || ps.steadyOnTrust || age < steadyDwellMin {\n\t\t\t\treturn\n\t\t\t}\n\t\t\tload := ps.loadNow()\n\t\t\tif curView.LossKnown && curCand.known && curCand.loss > curView.LossBelow {\n\t\t\t\tinferred := max(1-(1-curCand.loss)/max(1-curView.LossBelow, 1e-9), 0)\n\t\t\t\tif inferred > load {\n\t\t\t\t\tload = inferred\n\t\t\t\t}\n\t\t\t}\n\t\t\tvar bestChallenger candidate\n\t\t\thaveChallenger := false\n\t\t\tfor _, c := range cands {\n\t\t\t\tif c.id == cur || !isActive(active, c.id) || !c.known || c.dead {\n\t\t\t\t\tcontinue\n\t\t\t\t}\n\t\t\t\tadj := c\n\t\t\t\tif load > 0 && l.paths[c.id].est.View().Bandwidth < curView.Bandwidth*0.25 {\n\t\t\t\t\tadj = c.loaded(load)\n\t\t\t\t}\n\t\t\t\tif clearlyBetter(adj, curCand) && (!haveChallenger || adj.loss < bestChallenger.loss || (adj.loss == bestChallenger.loss && adj.rtt < bestChallenger.rtt)) {\n\t\t\t\t\tbestChallenger = c\n\t\t\t\t\thaveChallenger = true\n\t\t\t\t}\n\t\t\t}\n\t\t\tif !haveChallenger {\n\t\t\t\treturn\n\t\t\t}\n\t\t\tl.switchSteadyLocked(cur, bestChallenger, curView, now)\n\t\t\treturn\n\t\t}\n\t}\n\tbest, found := active[0], false\n\tvar bc candidate\n\tfor _, c := range cands {\n\t\tif !isActive(active, c.id) || !c.known {\n\t\t\tcontinue\n\t\t}\n\t\tif !found || c.loss < bc.loss || (c.loss == bc.loss && c.rtt < bc.rtt) {\n\t\t\tbest, bc, found = c.id, c, true\n\t\t}\n\t}\n\tif !found {\n\t\tbc = candidate{id: best}\n\t}\n\tl.switchSteadyLocked(cur, bc, curView, now)\n}\n\nfunc (l *Link) switchSteadyLocked(old uint8, next candidate, oldView cc.View, now time.Time) {\n\tps := &l.ps\n\tif next.id == old {\n\t\treturn\n\t}\n\tps.steady.Store(uint32(next.id))\n\tps.steadyAt = now\n\tif next.known && l.paths[next.id].est.View().Bandwidth < oldView.Bandwidth*0.25 {\n\t\tps.steadyOnTrust = true\n\t\tps.steadyPromised = next.loss\n\t\tl.paths[next.id].est.Mark(int(next.id))\n\t} else {\n\t\tps.steadyOnTrust = false\n\t}\n\tif oldView.Bandwidth > 0 && oldView.MinRTT > 0 && l.paths[next.id].est.View().Bandwidth < oldView.Bandwidth*0.5 {\n\t\tr, ok := l.paths[old].est.Retained()\n\t\tif !ok {\n\t\t\tseen, _ := l.paths[old].est.Loss()\n\t\t\tr = cc.Resume{Bandwidth: oldView.Bandwidth, MinRTT: oldView.MinRTT, Seen: seen}\n\t\t\tif oldView.LossKnown {\n\t\t\t\tr.Loss = oldView.LossBelow\n\t\t\t}\n\t\t}\n\t\tl.paths[next.id].est.Resume(r)\n\t}\n}\n'),
    ('\tout := []uint8{best.id}\n\tfor _, c := range measured[1:] {\n\t\tlossLimit, rttLimit := margin, LeastDelay\n\t\tif isCurrent(c.id) {\n\t\t\tlossLimit, rttLimit = 2*margin, rttStay\n\t\t}\n\t\tif c.atBest() <= best.loss+lossLimit && c.rtt <= best.rtt+rttLimit {\n\t\t\tout = append(out, c.id)\n\t\t}\n\t}\n',
     '\tbaseLoss := best.loss\n\tif !isCurrent(best.id) && load > 0 {\n\t\tbaseLoss = best.loaded(load).loss\n\t\tif m := lossMarginRel * baseLoss; m > margin {\n\t\t\tmargin = m\n\t\t}\n\t}\n\tout := []uint8{best.id}\n\tfor _, c := range measured[1:] {\n\t\tlossLimit, rttLimit := margin, LeastDelay\n\t\trefLoss := best.loss\n\t\tif isCurrent(c.id) {\n\t\t\tlossLimit, rttLimit = 2*margin, rttStay\n\t\t\trefLoss = baseLoss\n\t\t\tif c.onTrust {\n\t\t\t\tout = append(out, c.id)\n\t\t\t\tcontinue\n\t\t\t}\n\t\t}\n\t\tif c.atBest() <= refLoss+lossLimit && c.rtt <= best.rtt+rttLimit {\n\t\t\tout = append(out, c.id)\n\t\t}\n\t}\n'),
    ('\tps.active.Store(&next)\n\tps.steadyLocked(cands, next)\n}\n',
     '\tps.active.Store(&next)\n\tl.steadyLocked(cands, next, now)\n\tif curSteady := uint8(ps.steady.Load()); !isActive(next, curSteady) {\n\t\tkept := append(append([]uint8(nil), next...), curSteady)\n\t\tsort.Slice(kept, func(i, j int) bool { return kept[i] < kept[j] })\n\t\tps.active.Store(&kept)\n\t}\n}\n'),
    ('\t\tif uint8(ps.steady.Load()) == path {\n\t\t\tps.steady.Store(uint32(next[0]))\n\t\t}\n',
     '\t\tif uint8(ps.steady.Load()) == path {\n\t\t\tps.steady.Store(uint32(next[0]))\n\t\t\tps.steadyOnTrust = false\n\t\t\tps.steadyAt = time.Time{}\n\t\t}\n'),
])

print("Yamabiko 310.34-yamabiko (pure upstream v310.34) compat patches applied cleanly.")
PY

    # 低内存 VPS 编译保护 (避免 512M 内存机编译 OOM；临时 swap 位于 0700 私有 mktemp 目录)
    local ram_mb swap_mb build_env=()
    ram_mb="$(get_ram_mb)"
    swap_mb="$(get_swap_mb)"
    if (( ram_mb < 1024 )); then
        info "检测到低内存环境 (${ram_mb} MiB RAM, ${swap_mb} MiB Swap)，启用低内存编译模式..."
        build_env+=(GOMAXPROCS=1 GOGC=50)
        if (( ram_mb + swap_mb < 1024 )); then
            TEMP_SWAP_FILE="${WORK_TMP_DIR}/build-swap"
            if (umask 077 && (fallocate -l 768M "${TEMP_SWAP_FILE}" 2>/dev/null || dd if=/dev/zero of="${TEMP_SWAP_FILE}" bs=1M count=768 status=none)) \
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
        env ${build_env[@]+"${build_env[@]}"} CGO_ENABLED=0 GOTOOLCHAIN=local \
            go build -trimpath \
            -ldflags "-s -w -X github.com/AFK-in-RL/tsubasa/version.Version=${BUILD_VERSION}" \
            -o "${BUILD_TMP_DIR}/tsubasa-tun" ./cmd/tsubasa-tun
    )

    if [[ "${ACTION}" == "upgrade" ]]; then
        check_protocol_upgrade_guardrail "post" "${BUILD_TMP_DIR}/tsubasa-tun"
    fi

    if [[ -f "${BIN_PATH}" ]]; then
        cp -a "${BIN_PATH}" "${BIN_PATH}.bak"
    fi
    install -m 0755 "${BUILD_TMP_DIR}/tsubasa-tun" "${BIN_PATH}"
    install_upstream_docs "${BUILD_TMP_DIR}/src"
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
    if [[ "${LOOK}" == "quic" ]]; then
        SELF_SIGNED_CERT="0"
        CERT_PATH=""
        KEY_PATH=""
        ok "已启用 --look quic (${LOOK_SITE})，跳过本地 TLS 证书生成（TCP 回落直接模拟 ${LOOK_SITE} TLS 1.3 握手）"
        return
    fi

    if [[ -n "${CERT_PATH}" && -n "${KEY_PATH}" ]]; then
        SELF_SIGNED_CERT="0"
        ok "复用已有 TLS 证书: ${CERT_PATH}"
        return
    fi

    if [[ -n "${DOMAIN}" ]]; then
        validate_domain "${DOMAIN}" || die "无效域名: ${DOMAIN}"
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

        install -d -m 0755 "$(dirname "${CERTBOT_HOOK}")"
        cat > "${CERTBOT_HOOK}" <<'EOF'
#!/usr/bin/env bash
systemctl restart tsubasa-tun.service 2>/dev/null || true
EOF
        chmod 0755 "${CERTBOT_HOOK}"
        return
    fi

    # 默认：0700 目录 + umask 077 无竞态创建自签 ECDSA P-256 证书
    install -d -m 0700 "${CONF_DIR}" "${TLS_DIR}"
    if [[ -s "${DEFAULT_TLS_CERT}" && -s "${DEFAULT_TLS_KEY}" ]]; then
        chmod 0600 "${DEFAULT_TLS_KEY}"
        ok "检测到已有自签 TLS 证书，直接复用: ${DEFAULT_TLS_CERT}"
    else
        info "未指定 --domain/--cert，自动生成自签 ECDSA P-256 证书以启用 UDP + TCP/TLS 双栈回落..."
        (
            umask 077
            if ! openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
                -sha256 -nodes -days 3650 \
                -subj "/CN=cdn.cloudflare.net" \
                -keyout "${DEFAULT_TLS_KEY}" \
                -out "${DEFAULT_TLS_CERT}" >/dev/null 2>&1; then
                openssl ecparam -name prime256v1 -genkey -noout -out "${DEFAULT_TLS_KEY}"
                openssl req -new -x509 -sha256 -key "${DEFAULT_TLS_KEY}" \
                    -out "${DEFAULT_TLS_CERT}" -days 3650 -subj "/CN=cdn.cloudflare.net" >/dev/null 2>&1
            fi
        )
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
    if [[ -n "${FAKETCP_PORT}" ]]; then
        local ft_lo="${FAKETCP_PORT%-*}" ft_hi="${FAKETCP_PORT#*-}" ft_p
        for (( ft_p = 10#${ft_lo}; ft_p <= 10#${ft_hi}; ft_p++ )); do
            if ss -H -tlnp 2>/dev/null | grep -E "(:|\])${ft_p}[[:space:]]" | grep -vq "tsubasa-tun"; then
                warn "Fake-TCP 端口 TCP :${ft_p} 似乎已被其他进程监听，请确认是否存在冲突 (可用 --faketcp-port 修改)"
                break
            fi
        done
    fi
}

configure_low_ram_swap() {
    local ram_mb="$1"
    local swap_mb avail_mb cur_zram_bytes=0

    install -d -m 0700 "${CONF_DIR}"

    # 先确保低优先级 1 GiB 磁盘 /swapfile 就绪 (pri=-2)，再调整 zram，避免 swapoff 迁移页时触发 OOM
    swap_mb="$(get_swap_mb)"
    if (( swap_mb < 512 )) && [[ ! -f /swapfile ]]; then
        avail_mb="$(df -Pm / 2>/dev/null | awk 'NR==2{print $4}' || echo 0)"
        if [[ "${avail_mb}" =~ ^[0-9]+$ ]] && (( avail_mb >= 2048 )); then
            if (umask 077 && (fallocate -l 1G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=1024 status=none)) \
               && chmod 600 /swapfile \
               && mkswap /swapfile >/dev/null 2>&1 \
               && swapon -p -2 /swapfile 2>/dev/null; then
                grep -q '^/swapfile ' /etc/fstab 2>/dev/null || echo '/swapfile none swap sw,pri=-2 0 0' >> /etc/fstab
                printf '# Managed by yamabiko-node-install.sh\nvm.swappiness=10\nvm.page-cluster=0\n' > "${SWAP_SYSCTL_FILE}"
                sysctl -p "${SWAP_SYSCTL_FILE}" >/dev/null 2>&1 || true
                (umask 077 && printf 'created-by=install-node.sh\n' > "${SWAP_MARKER_FILE}")
                ok "已挂载 1 GiB 兜底 /swapfile (pri=-2) 防 OOM"
            else
                rm -f /swapfile 2>/dev/null || true
            fi
        fi
    fi

    # 挂载/收紧受限 128 MiB LZ4 zram (物理内存硬封顶 96 MiB)
    if modprobe zram num_devices=1 2>/dev/null; then
        cat > "${ZRAM_SCRIPT}" <<'ZEOF'
#!/usr/bin/env bash
set -euo pipefail
modprobe zram num_devices=1
if ! swapon --show | grep -q '/dev/zram0'; then
    echo 1 > /sys/block/zram0/reset 2>/dev/null || true
    echo lz4 > /sys/block/zram0/comp_algorithm 2>/dev/null || true
    echo 128M > /sys/block/zram0/disksize
    echo 96M > /sys/block/zram0/mem_limit 2>/dev/null || true
    mkswap /dev/zram0 >/dev/null
    swapon -p 100 /dev/zram0
fi
ZEOF
        chmod 0755 "${ZRAM_SCRIPT}"
        cat > "${ZRAM_SERVICE}" <<EOF
[Unit]
Description=LZ4 ZRAM compressed RAM swap for Yamabiko
DefaultDependencies=no
Before=swap.target
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${ZRAM_SCRIPT}

[Install]
WantedBy=swap.target
EOF
        chmod 0644 "${ZRAM_SERVICE}"
        systemctl daemon-reload 2>/dev/null || true
        systemctl enable yamabiko-zram.service >/dev/null 2>&1 || true

        if swapon --show 2>/dev/null | grep -q '/dev/zram0'; then
            cur_zram_bytes="$(cat /sys/block/zram0/disksize 2>/dev/null || echo 0)"
            if [[ "${cur_zram_bytes}" =~ ^[0-9]+$ ]] && (( cur_zram_bytes > 134217728 )); then
                info "检测到旧版超大 zram0 ($(( cur_zram_bytes / 1048576 )) MiB)，收紧为 128 MiB (物理上限 96 MiB) 防测速 OOM..."
                if swapoff /dev/zram0 2>/dev/null && "${ZRAM_SCRIPT}" >/dev/null 2>&1; then
                    ok "已将 /dev/zram0 收紧为 128 MiB LZ4 zram (物理上限 96 MiB, pri=100)"
                else
                    echo 96M > /sys/block/zram0/mem_limit 2>/dev/null || true
                    warn "在线卸载旧 zram0 失败，已直接施加 96M mem_limit 封顶，重启后将按 128M/96M 生效"
                fi
            else
                echo 96M > /sys/block/zram0/mem_limit 2>/dev/null || true
            fi
        elif "${ZRAM_SCRIPT}" >/dev/null 2>&1; then
            ok "检测到小内存 VPS (${ram_mb} MiB RAM)，已启用 128 MiB LZ4 zram (物理上限 96 MiB, pri=100)"
        fi
    fi
}

# ---------- 7. 写入配置与 systemd 服务 ----------
configure_services() {
    install -d -m 0700 "${CONF_DIR}"

    # 密钥决策：优先 --psk / TSUBASA_PSK -> 已有密钥 (除非 --reset-psk) -> 随机生成 32 位
    local psk=""
    if [[ -n "${CUSTOM_PSK}" ]]; then
        psk="${CUSTOM_PSK}"
    elif [[ "${RESET_PSK}" != "1" && -f "${ENV_FILE}" ]]; then
        psk="$(read_env_var TSUBASA_PASSWORD)"
        if [[ -n "${psk}" ]]; then
            info "保留已有连接密钥 (如需更换请传 --reset-psk 或设置 TSUBASA_PSK)"
        fi
    fi
    if [[ -z "${psk}" ]]; then
        psk="$(python3 -c 'import secrets, string; a = string.ascii_letters + string.digits; print("".join(secrets.choice(a) for _ in range(32)))')"
    fi
    validate_psk "${psk}" || die "连接密钥包含非法字符，已拒绝写入配置"

    # 节点备注名决策
    local final_name="${NODE_NAME}"
    if [[ -z "${final_name}" && -f "${ENV_FILE}" ]]; then
        final_name="$(read_env_var YAMABIKO_NODE_NAME)"
    fi
    if [[ -z "${final_name}" ]]; then
        final_name="$(detect_default_node_name)"
    fi
    final_name="$(sanitize_name "${final_name}")"

    # 组装严格校验的服务端启动参数数组 (直接写入 systemd ExecStart，不经过 /bin/sh 词法展开)
    local bin_help=""
    bin_help="$("${BIN_PATH}" -h 2>&1 || true)"
    local -a flag_args=(
        -mode server
        -listen ":${PORT}"
        -tcp-listen ":${TCP_PORT}"
    )
    if [[ -n "${FAKETCP_PORT}" ]]; then
        if printf '%s' "${bin_help}" | grep -q -- '-faketcp-listen'; then
            flag_args+=(-faketcp-listen ":${FAKETCP_PORT}")
        else
            die "当前 tsubasa-tun 二进制不支持 -faketcp-listen，请升级或重新编译"
        fi
    fi

    local sni_val=""
    if [[ "${LOOK}" == "quic" ]]; then
        if ! printf '%s' "${bin_help}" | grep -q -- '-look-site'; then
            die "当前 tsubasa-tun 二进制不支持 -look / -look-site，请升级或重新编译"
        fi
        flag_args+=(-tun-addr "${TUN_ADDR}" -gateway -multi -streams -fec -look quic -look-site "${LOOK_SITE}")
        sni_val="${LOOK_SITE%:*}"
    else
        flag_args+=(-tcp-cert "${CERT_PATH}" -tcp-key "${KEY_PATH}")
        if [[ -n "${TCP_MASQUERADE}" ]] && printf '%s' "${bin_help}" | grep -q -- '-tcp-masquerade'; then
            flag_args+=(-tcp-masquerade "${TCP_MASQUERADE}")
        fi
        flag_args+=(-tun-addr "${TUN_ADDR}" -gateway -multi -streams -fec -obfs -obfs-prefix quic)
        # 自签证书保持 SNI 为空，仅使用 --domain 或自定义 --cert 时写入真实 SNI
        if [[ "${SELF_SIGNED_CERT}" != "1" ]]; then
            sni_val="${DOMAIN}"
            if [[ -z "${sni_val}" && -n "${CERT_PATH}" ]]; then
                sni_val="$(openssl x509 -in "${CERT_PATH}" -noout -subject 2>/dev/null | sed -n 's/.*CN[[:space:]]*=[[:space:]]*\([^,/]*\).*/\1/p' | tr -d '[:space:]' || true)"
            fi
            if [[ -n "${sni_val}" ]] && ! validate_domain "${sni_val}"; then
                sni_val=""
            fi
        fi
    fi
    if printf '%s' "${bin_help}" | grep -q -- '-control'; then
        flag_args+=(-control "unix:${CONTROL_SOCK}")
    fi

    # 按主机内存自动配置 GOMEMLIMIT + GOGC + -conn-window
    local ram_mb gomem="768MiB" gogc="100"
    ram_mb="$(get_ram_mb)"
    if (( ram_mb <= 600 )); then
        gomem="140MiB"
        gogc="50"
        if printf '%s' "${bin_help}" | grep -q -- '-conn-window'; then
            flag_args+=(-conn-window 16M)
            info "检测到小内存 VPS (${ram_mb} MiB RAM)，自动附加 -conn-window 16M（单客户端 recvCap 上限 68 MiB -> 36 MiB）"
        fi
        configure_low_ram_swap "${ram_mb}"
    elif (( ram_mb <= 1200 )); then
        gomem="400MiB"
    fi

    local hop_meta="off"
    if [[ "${ENABLE_HOP}" == "1" ]]; then
        hop_meta="${HOP_RANGE}"
    fi

    local flags_str="${flag_args[*]}"
    write_env_file_atomic <<EOF
TSUBASA_PASSWORD=${psk}
GOMEMLIMIT=${gomem}
GOGC=${gogc}
TSUBASA_FLAGS=${flags_str}
YAMABIKO_PORT=${PORT}
YAMABIKO_TCP_PORT=${TCP_PORT}
YAMABIKO_FAKETCP_PORT=${FAKETCP_PORT}
YAMABIKO_HOP=${hop_meta}
YAMABIKO_LOOK=${LOOK}
YAMABIKO_LOOK_SITE=${LOOK_SITE}
YAMABIKO_TUN_ADDR=${TUN_ADDR}
YAMABIKO_SNI=${sni_val}
YAMABIKO_NODE_NAME=${final_name}
YAMABIKO_WAN_IF=${WAN_IF}
EOF

    write_tun_service "${flag_args[@]}"

    systemctl daemon-reload
    systemctl enable tsubasa-tun.service >/dev/null
    systemctl restart tsubasa-tun.service

    # 端口跳跃服务 (优先 table inet 支持 IPv4+IPv6 双栈，旧内核自动回落 ip+ip6/ip)
    if [[ "${ENABLE_HOP}" == "1" ]]; then
        local nft_bin
        nft_bin="$(command -v nft)"
        validate_abs_path "${nft_bin}" || die "异常 nft 路径: ${nft_bin}"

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
        chmod 0600 "${HOP_NFT_FILE}"

        cat > "${HOP_SERVICE}" <<EOF
[Unit]
Description=Tsubasa UDP Port Hopping (${HOP_RANGE} -> ${PORT})
After=network-online.target tsubasa-tun.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=-${nft_bin} delete table inet tsubasa_hop
ExecStart=-${nft_bin} delete table ip tsubasa_hop
ExecStart=-${nft_bin} delete table ip6 tsubasa_hop
ExecStart=${nft_bin} -f ${HOP_NFT_FILE}
ExecStop=-${nft_bin} delete table inet tsubasa_hop
ExecStop=-${nft_bin} delete table ip tsubasa_hop
ExecStop=-${nft_bin} delete table ip6 tsubasa_hop

[Install]
WantedBy=multi-user.target
EOF
        chmod 0644 "${HOP_SERVICE}"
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
        info "检测到 UFW 防火墙已启用，放行节点 UDP/TCP 端口及 TUN 转发..."
        if [[ "${ENABLE_HOP}" == "1" ]]; then
            ufw allow "${HOP_RANGE/-/:}/udp" comment "Yamabiko Tsubasa Hop" >/dev/null 2>&1 || true
        fi
        ufw allow "${PORT}/udp" comment "Yamabiko Tsubasa UDP" >/dev/null 2>&1 || true
        ufw allow "${TCP_PORT}/tcp" comment "Yamabiko Tsubasa TLS" >/dev/null 2>&1 || true
        if [[ -n "${FAKETCP_PORT}" ]]; then
            ufw allow "${FAKETCP_PORT/-/:}/tcp" comment "Yamabiko Tsubasa FakeTCP" >/dev/null 2>&1 || true
        fi
        if [[ -n "${WAN_IF}" ]]; then
            ufw route allow in on tsub0 out on "${WAN_IF}" comment "Yamabiko Tsubasa Forward" >/dev/null 2>&1 || true
        fi
        ok "UFW 规则已放行 (UDP ${PORT}, TCP ${TCP_PORT}${FAKETCP_PORT:+, Fake-TCP TCP ${FAKETCP_PORT}}, route tsub0 -> ${WAN_IF:-auto})"
    elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        info "检测到 firewalld 已启用，放行节点 UDP/TCP 端口..."
        if [[ "${ENABLE_HOP}" == "1" ]]; then
            firewall-cmd --permanent --add-port="${HOP_RANGE}/udp" >/dev/null 2>&1 || true
        fi
        firewall-cmd --permanent --add-port="${PORT}/udp" >/dev/null 2>&1 || true
        firewall-cmd --permanent --add-port="${TCP_PORT}/tcp" >/dev/null 2>&1 || true
        if [[ -n "${FAKETCP_PORT}" ]]; then
            firewall-cmd --permanent --add-port="${FAKETCP_PORT}/tcp" >/dev/null 2>&1 || true
        fi
        firewall-cmd --reload >/dev/null 2>&1 || true
        ok "firewalld 规则已放行 (UDP ${PORT}, TCP ${TCP_PORT}${FAKETCP_PORT:+, Fake-TCP TCP ${FAKETCP_PORT}})"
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
            if [[ -n "${FAKETCP_PORT}" ]]; then
                iptables_allow_rule iptables -p tcp --dport "${FAKETCP_PORT/-/:}" -j ACCEPT
            fi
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
            ok "iptables 规则已放行 (UDP ${PORT}, TCP ${TCP_PORT}${FAKETCP_PORT:+, Fake-TCP TCP ${FAKETCP_PORT}})"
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
    local udp_ok="no" tcp_ok="no" ft_info="" ctl_info="" ctl_sock
    if ss -H -ulnp 2>/dev/null | grep -qE "(:|\])${PORT}[[:space:]]"; then udp_ok="yes"; fi
    if ss -H -tlnp 2>/dev/null | grep -qE "(:|\])${TCP_PORT}[[:space:]]"; then tcp_ok="yes"; fi
    if [[ -n "${FAKETCP_PORT}" ]]; then ft_info=", FakeTCP:${FAKETCP_PORT}=raw"; fi
    ctl_sock="$(extract_control_sock "$(read_env_var TSUBASA_FLAGS)")"
    if [[ -S "${ctl_sock}" ]]; then ctl_info=", control=${ctl_sock}"; fi
    ok "服务验收通过: tsubasa-tun=active, tsub0=$(ip -4 -o addr show dev tsub0 | awk '{print $4; exit}'), UDP:${PORT}=${udp_ok}, TCP:${TCP_PORT}=${tcp_ok}${ft_info}${ctl_info}"
}

# ---------- 10. 输出 tsubasa:// 分享链接 ----------
print_share_link() {
    [[ -f "${ENV_FILE}" ]] || die "未找到配置文件 ${ENV_FILE}，请先执行安装"

    local psk port tcp_port faketcp_port hop sni name pub_ip query link flags="" has_tcp="0" masq="" look="" look_site="" look_host="" faketcp_link=""
    psk="$(read_env_var TSUBASA_PASSWORD)"
    port="$(read_env_var YAMABIKO_PORT)"
    tcp_port="$(read_env_var YAMABIKO_TCP_PORT)"
    faketcp_port="$(read_env_var YAMABIKO_FAKETCP_PORT)"
    hop="$(read_env_var YAMABIKO_HOP)"
    look="$(read_env_var YAMABIKO_LOOK)"
    look_site="$(read_env_var YAMABIKO_LOOK_SITE)"
    sni="$(read_env_var YAMABIKO_SNI)"
    name="${NODE_NAME:-$(read_env_var YAMABIKO_NODE_NAME)}"
    flags="$(read_env_var TSUBASA_FLAGS)"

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
    if [[ -z "${faketcp_port}" ]]; then
        faketcp_port="$(printf '%s' "${flags}" | sed -nE 's/.*-faketcp-listen[[:space:]]+[^[:space:]]*:([0-9]+(-[0-9]+)?).*/\1/p')"
    fi
    if [[ -z "${look}" ]]; then
        look="$(printf '%s' "${flags}" | sed -nE 's/.*-look[[:space:]]+([^[:space:]]+).*/\1/p')"
        look="${look:-none}"
    fi
    if [[ -z "${look_site}" ]]; then
        look_site="$(printf '%s' "${flags}" | sed -nE 's/.*-look-site[[:space:]]+([^[:space:]]+).*/\1/p')"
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

    if [[ "${look}" == "quic" ]]; then
        look_host="${look_site%:*}"
        look_host="${look_host:-${sni:-www.cloudflare.com}}"
        query="look=quic&sni=${look_host}&hop=${hop}"
    else
        query="obfs=quic&hop=${hop}"
        if [[ -n "${sni}" ]]; then
            query="${query}&sni=${sni}"
        fi
    fi
    if [[ -n "${faketcp_port}" ]]; then
        query="${query}&faketcp=${faketcp_port}"
        local ft_first="${faketcp_port%-*}"
        if [[ "${look}" == "quic" ]]; then
            faketcp_link="tsubasa://${psk}@${pub_ip}:${ft_first}?transport=faketcp&look=quic&sni=${look_host}#${name}-FakeTCP"
        else
            faketcp_link="tsubasa://${psk}@${pub_ip}:${ft_first}?transport=faketcp&obfs=quic#${name}-FakeTCP"
        fi
    fi
    link="tsubasa://${psk}@${pub_ip}:${port}?${query}#${name}"

    printf '\n'
    printf "${C_GREEN}======================================================================${C_RESET}\n"
    printf "${C_BOLD}  Yamabiko / Tsubasa 节点部署完成！${C_RESET}\n"
    printf "${C_GREEN}======================================================================${C_RESET}\n"
    printf "  服务端版本 : %s\n" "$("${BIN_PATH}" -version 2>&1 || echo "unknown")"
    printf "  公网地址   : %s:%s (网卡: %s)\n" "${pub_ip}" "${port}" "${WAN_IF:-auto}"
    printf "  端口跳跃   : %s\n" "${hop}"
    if [[ "${look}" == "quic" ]]; then
        printf "  拟态模式   : Chrome 158 QUIC/TLS 1.3 (-look quic, 伪装站点: %s)\n" "${look_site:-${look_host}:443}"
    else
        printf "  混淆模式   : PSK-QUIC (-obfs -obfs-prefix quic)\n"
    fi
    if [[ "${has_tcp}" == "1" ]]; then
        if [[ "${look}" == "quic" ]]; then
            printf "  TCP/TLS    : 已开启 (TCP :%s, Chrome TLS 1.3 拟态 -> %s，免本地证书)\n" "${tcp_port}" "${look_site:-${look_host}:443}"
        elif [[ -n "${sni}" ]]; then
            printf "  TCP/TLS    : 已开启 (TCP :%s, SNI: %s%s)\n" "${tcp_port}" "${sni}" "${masq:+, 伪装: ${masq}}"
        else
            printf "  TCP/TLS    : 已开启 (TCP :%s, 自签 ECDSA P-256 证书，UDP/TLS 双栈自动回落%s)\n" "${tcp_port}" "${masq:+, 伪装: ${masq}}"
        fi
    else
        printf "  TCP/TLS    : 未开启 (纯 UDP 模式)\n"
    fi
    if [[ -n "${faketcp_port}" ]]; then
        if [[ "${look}" == "quic" ]]; then
            printf "  Fake-TCP   : 已开启 (TCP :%s, SYN-ISN 令牌 + Chrome TLS 分段拟态 + gVisor 主动探测转接，与 UDP/TLS 三栈共享 TUN)\n" "${faketcp_port}"
        else
            printf "  Fake-TCP   : 已开启 (TCP :%s, raw socket + obfs，与 UDP/TLS 三栈共享 TUN)\n" "${faketcp_port}"
        fi
    fi
    if printf '%s' "${flags}" | grep -qE '(^|[[:space:]])-control([[:space:]]|$)'; then
        printf "  控制接口   : unix:%s (--status 可查 /v1/users 与 /v1/flows)\n" "$(extract_control_sock "${flags}")"
    fi
    printf "  连接密钥   : %s\n" "${psk}"
    printf '\n'
    printf "${C_CYAN}  一键导入链接 (iOS / macOS / Android / Windows 通用):${C_RESET}\n"
    printf "  %s\n" "${link}"
    if [[ -n "${faketcp_link}" ]]; then
        printf '\n'
        printf "${C_CYAN}  Fake-TCP 专用直连链接 (Windows 管理员/WinDivert、macOS Root 守护进程、Linux Root):${C_RESET}\n"
        printf "  %s\n" "${faketcp_link}"
        printf "  说明: 主链接已附带 faketcp=%s，桌面端开启 Fake-TCP 时自动使用该端口；iOS 与非 Root Android 自动走 UDP/TCP-TLS。\n" "${faketcp_port}"
    fi
    printf '\n'
    printf "${C_YELLOW}  提示:${C_RESET} 请确认云厂商安全组已放行 UDP %s" "$([[ "${hop}" != "off" ]] && echo "${hop}" || echo "${port}")"
    if [[ "${has_tcp}" == "1" ]]; then
        printf "、TCP %s" "${tcp_port}"
    fi
    if [[ -n "${faketcp_port}" ]]; then
        printf " 与 TCP %s (Fake-TCP)" "${faketcp_port}"
    fi
    printf "。\n"
    printf "  常用管理: --status (查状态) | --show-link (查链接) | --upgrade (无损升级) | --uninstall (卸载)\n"
    printf "${C_GREEN}======================================================================${C_RESET}\n\n"
}

# ---------- 11. 运维动作: upgrade / status / uninstall ----------
do_upgrade() {
    require_root
    require_linux_systemd
    validate_upgrade_inputs
    [[ -f "${ENV_FILE}" ]] || die "未检测到已安装的配置 ${ENV_FILE}，请直接执行安装命令"

    # 跨代 Wire Protocol 升级门禁 (v1 -> v2 必须显式传入 --allow-protocol-upgrade)
    check_protocol_upgrade_guardrail "pre"

    install_deps 0
    detect_wan_if 2>/dev/null || true
    build_or_install_binary
    configure_sysctl

    # 收紧历史安装目录权限，防止后续秘钥/配置暴露
    install -d -m 0700 "${CONF_DIR}"
    [[ -d "${TLS_DIR}" ]] && chmod 0700 "${TLS_DIR}" 2>/dev/null || true

    local cur_flags existing_port existing_tcp_port existing_faketcp_port existing_hop existing_tun_addr existing_look existing_look_site is_look="0" need_fw="0" bin_help="" ram_mb
    cur_flags="$(read_env_var TSUBASA_FLAGS)"
    bin_help="$("${BIN_PATH}" -h 2>&1 || true)"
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

    existing_faketcp_port="$(read_env_var YAMABIKO_FAKETCP_PORT)"
    if [[ -z "${existing_faketcp_port}" ]]; then
        existing_faketcp_port="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-faketcp-listen[[:space:]]+[^[:space:]]*:([0-9]+(-[0-9]+)?).*/\1/p')"
    fi
    if [[ -n "${FAKETCP_PORT}" ]]; then
        if port_overlaps_spec "${PORT}" "${FAKETCP_PORT}" || port_overlaps_spec "${TCP_PORT}" "${FAKETCP_PORT}"; then
            die "--faketcp-port (${FAKETCP_PORT}) 不能与 --port (${PORT}) 或 --tcp-port (${TCP_PORT}) 重叠"
        fi
        if ! printf '%s' "${bin_help}" | grep -q -- '-faketcp-listen'; then
            die "当前 tsubasa-tun 二进制不支持 -faketcp-listen"
        fi
        if printf '%s' "${cur_flags}" | grep -qE '(^|[[:space:]])-faketcp-listen([[:space:]]|$)'; then
            cur_flags="$(printf '%s' "${cur_flags}" | sed -E "s/((^|[[:space:]])-faketcp-listen[[:space:]]+)[^[:space:]]+/\\1:${FAKETCP_PORT}/g")"
        elif [[ -n "${cur_flags}" ]]; then
            cur_flags="${cur_flags} -faketcp-listen :${FAKETCP_PORT}"
        fi
        need_fw="1"
    else
        FAKETCP_PORT="${existing_faketcp_port}"
    fi

    existing_look="$(read_env_var YAMABIKO_LOOK)"
    existing_look_site="$(read_env_var YAMABIKO_LOOK_SITE)"
    if [[ "${existing_look}" == "quic" ]] || printf '%s' "${cur_flags}" | grep -qE '(^|[[:space:]])-look([[:space:]]|$)'; then
        is_look="1"
        if [[ -z "${existing_look}" || "${existing_look}" == "none" ]]; then
            existing_look="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-look[[:space:]]+([^[:space:]]+).*/\1/p')"
            existing_look="${existing_look:-quic}"
        fi
        if [[ -z "${existing_look_site}" ]]; then
            existing_look_site="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-look-site[[:space:]]+([^[:space:]]+).*/\1/p')"
        fi
    else
        existing_look="none"
    fi

    existing_tun_addr="$(read_env_var YAMABIKO_TUN_ADDR)"
    if [[ -z "${existing_tun_addr}" ]]; then
        existing_tun_addr="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-tun-addr[[:space:]]+([^[:space:]]+).*/\1/p')"
    fi
    existing_tun_addr="${existing_tun_addr:-${TUN_ADDR}}"

    existing_hop="$(read_env_var YAMABIKO_HOP)"
    if [[ -n "${existing_hop}" && "${existing_hop}" != "off" ]]; then
        HOP_RANGE="${existing_hop}"
        ENABLE_HOP="1"
    elif [[ -f "${HOP_SERVICE}" ]]; then
        ENABLE_HOP="1"
    else
        ENABLE_HOP="0"
    fi

    if [[ -n "${cur_flags}" ]] && ! printf '%s' "${cur_flags}" | grep -qE '(^|[[:space:]])-streams([[:space:]]|$)'; then
        info "检测到旧版配置未包含 -streams，自动追加端到端 BBR + Tail-FEC 流加速参数..."
        cur_flags="${cur_flags} -streams"
    fi

    if [[ "${is_look}" != "1" && -n "${cur_flags}" ]] && printf '%s' "${cur_flags}" | grep -qE '(^|[[:space:]])-obfs-prefix[[:space:]]+none([[:space:]]|$)'; then
        info "检测到旧版配置使用 -obfs-prefix none，自动升级为双向对称 -obfs-prefix quic 混淆..."
        cur_flags="$(printf '%s' "${cur_flags}" | sed -E 's/((^|[[:space:]])-obfs-prefix[[:space:]]+)none(([[:space:]]|$))/\1quic\3/g')"
    fi

    if [[ -n "${cur_flags}" ]] && ! printf '%s' "${cur_flags}" | grep -qE '(^|[[:space:]])-tcp-listen([[:space:]]|$)'; then
        if [[ "${is_look}" == "1" ]]; then
            info "检测到 -look 节点未开启 TCP 回落，自动追加 -tcp-listen :${TCP_PORT}（Chrome TLS 1.3 拟态，不写入 -tcp-cert）..."
            cur_flags="${cur_flags} -tcp-listen :${TCP_PORT}"
        else
            info "检测到旧版配置未开启 TCP/TLS 双栈，自动配置自签 ECDSA P-256 证书并启用双栈回落..."
            setup_tls_cert
            cur_flags="${cur_flags} -tcp-listen :${TCP_PORT} -tcp-cert ${CERT_PATH} -tcp-key ${KEY_PATH}"
            if [[ -n "${TCP_MASQUERADE}" ]] && printf '%s' "${bin_help}" | grep -q -- '-tcp-masquerade'; then
                cur_flags="${cur_flags} -tcp-masquerade ${TCP_MASQUERADE}"
            fi
        fi
        need_fw="1"
    fi

    if [[ -n "${cur_flags}" ]] && printf '%s' "${bin_help}" | grep -q -- '-control'; then
        if ! printf '%s' "${cur_flags}" | grep -qE '(^|[[:space:]])-control([[:space:]]|$)'; then
            info "自动开启本地控制面接口 (-control unix:${CONTROL_SOCK})..."
            cur_flags="${cur_flags} -control unix:${CONTROL_SOCK}"
        fi
    fi

    ram_mb="$(get_ram_mb)"
    local low_ram_flag="0"
    if (( ram_mb <= 600 )); then
        low_ram_flag="1"
        if [[ -n "${cur_flags}" ]] \
           && ! printf '%s' "${cur_flags}" | grep -qE '(^|[[:space:]])-conn-window([[:space:]]|$)' \
           && printf '%s' "${bin_help}" | grep -q -- '-conn-window'; then
            info "检测到小内存 VPS (${ram_mb} MiB RAM)，自动追加 -conn-window 16M（单客户端 recvCap 上限 68 MiB -> 36 MiB）..."
            cur_flags="${cur_flags} -conn-window 16M"
        fi
        configure_low_ram_swap "${ram_mb}"
        if [[ -f /etc/systemd/system/tsubasa-tun.service.d/mem.conf ]]; then
            cat > /etc/systemd/system/tsubasa-tun.service.d/mem.conf <<'MEOF'
[Service]
Environment=GOMEMLIMIT=140MiB
Environment=GOGC=50
MEOF
            systemctl daemon-reload 2>/dev/null || true
        fi
    fi

    if [[ -n "${cur_flags}" ]]; then
        local -a upgrade_args=()
        local tok
        # 关闭通配符展开后按空白切分，并严格校验每一个启动参数 token
        set -f
        read -r -a upgrade_args <<< "${cur_flags}"
        set +f
        for tok in "${upgrade_args[@]}"; do
            validate_exec_token "${tok}" || die "现有配置 TSUBASA_FLAGS 含不安全参数: ${tok}"
        done
        cur_flags="${upgrade_args[*]}"

        python3 - "${ENV_FILE}" "${cur_flags}" "${TCP_PORT}" "${existing_tun_addr}" "${low_ram_flag}" "${WAN_IF}" "${existing_look}" "${existing_look_site}" "${FAKETCP_PORT}" <<'PY'
import os, sys, tempfile
from pathlib import Path

p = Path(sys.argv[1])
new_flags = sys.argv[2]
tcp_port = sys.argv[3]
tun_addr = sys.argv[4]
low_ram = sys.argv[5] == "1"
wan_if = sys.argv[6]
look = sys.argv[7]
look_site = sys.argv[8]
faketcp_port = sys.argv[9]

lines = p.read_text().splitlines()
out = []
has_tcp_port = False
has_tun_addr = False
has_wan_if = False
has_look = False
has_look_site = False
has_faketcp = False
has_gomem = False
has_gogc = False
for line in lines:
    if line.startswith("TSUBASA_FLAGS="):
        out.append("TSUBASA_FLAGS=" + new_flags)
    elif line.startswith("YAMABIKO_TCP_PORT="):
        out.append("YAMABIKO_TCP_PORT=" + tcp_port)
        has_tcp_port = True
    elif line.startswith("YAMABIKO_TUN_ADDR="):
        out.append("YAMABIKO_TUN_ADDR=" + tun_addr)
        has_tun_addr = True
    elif wan_if and line.startswith("YAMABIKO_WAN_IF="):
        out.append("YAMABIKO_WAN_IF=" + wan_if)
        has_wan_if = True
    elif line.startswith("YAMABIKO_LOOK="):
        out.append("YAMABIKO_LOOK=" + look)
        has_look = True
    elif line.startswith("YAMABIKO_LOOK_SITE="):
        out.append("YAMABIKO_LOOK_SITE=" + look_site)
        has_look_site = True
    elif line.startswith("YAMABIKO_FAKETCP_PORT="):
        out.append("YAMABIKO_FAKETCP_PORT=" + faketcp_port)
        has_faketcp = True
    elif low_ram and line.startswith("GOMEMLIMIT="):
        out.append("GOMEMLIMIT=140MiB")
        has_gomem = True
    elif low_ram and line.startswith("GOGC="):
        out.append("GOGC=50")
        has_gogc = True
    else:
        out.append(line)
if not has_tcp_port:
    out.append("YAMABIKO_TCP_PORT=" + tcp_port)
if not has_tun_addr:
    out.append("YAMABIKO_TUN_ADDR=" + tun_addr)
if wan_if and not has_wan_if:
    out.append("YAMABIKO_WAN_IF=" + wan_if)
if not has_look:
    out.append("YAMABIKO_LOOK=" + look)
if not has_look_site:
    out.append("YAMABIKO_LOOK_SITE=" + look_site)
if not has_faketcp:
    out.append("YAMABIKO_FAKETCP_PORT=" + faketcp_port)
if low_ram and not has_gomem:
    out.append("GOMEMLIMIT=140MiB")
if low_ram and not has_gogc:
    out.append("GOGC=50")

fd, tmp_path = tempfile.mkstemp(prefix=".tun.env.", dir=str(p.parent))
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    os.replace(tmp_path, p)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
PY
        chmod 0600 "${ENV_FILE}"

        # 迁移/重写为无 /bin/sh 词法展开的直接 ExecStart 单元文件
        write_tun_service "${upgrade_args[@]}"
        systemctl daemon-reload
    fi

    if [[ "${need_fw}" == "1" ]]; then
        configure_firewall
    elif [[ -n "${WAN_IF}" ]] && command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw route allow in on tsub0 out on "${WAN_IF}" comment "Yamabiko Tsubasa Forward" >/dev/null 2>&1 || true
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
    local udp_listen tcp_listen ctl_sock cur_flags
    cur_flags="$(read_env_var TSUBASA_FLAGS)"
    ctl_sock="$(extract_control_sock "${cur_flags}")"
    udp_listen="$(ss -H -ulnp 2>/dev/null | awk '/tsubasa-tun/ {print $4}' | paste -sd, - || true)"
    tcp_listen="$(ss -H -tlnp 2>/dev/null | awk '/tsubasa-tun/ {print $4}' | paste -sd, - || true)"
    printf "UDP 监听  : %s\n" "${udp_listen:-无}"
    printf "TCP 监听  : %s\n" "${tcp_listen:-无}"
    local st_look st_look_site st_faketcp
    st_look="$(read_env_var YAMABIKO_LOOK)"
    st_look_site="$(read_env_var YAMABIKO_LOOK_SITE)"
    st_faketcp="$(read_env_var YAMABIKO_FAKETCP_PORT)"
    if [[ "${st_look}" == "quic" ]]; then
        printf "拟态模式  : -look quic (%s)\n" "${st_look_site:-default}"
    fi
    if [[ -n "${st_faketcp}" ]]; then
        printf "Fake-TCP  : TCP :%s (raw socket)\n" "${st_faketcp}"
    fi
    if [[ -S "${ctl_sock}" ]]; then
        printf "控制接口  : %s (已就绪)\n" "${ctl_sock}"
    else
        printf "控制接口  : 未就绪 (%s)\n" "${ctl_sock}"
    fi
    printf "可用内存  : %s MiB / %s MiB\n" "$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo '?')" "$(get_ram_mb)"

    if [[ -S "${ctl_sock}" ]] && command -v curl >/dev/null 2>&1; then
        local users_json flows_json
        users_json="$(curl -fsS --max-time 2 --unix-socket "${ctl_sock}" "http://localhost/v1/users" 2>/dev/null || true)"
        flows_json="$(curl -fsS --max-time 2 --unix-socket "${ctl_sock}" "http://localhost/v1/flows" 2>/dev/null || true)"

        printf "\n${C_BOLD}--- 控制面用户统计 (/v1/users) ---${C_RESET}\n"
        if [[ -z "${users_json}" ]]; then
            printf "  (查询失败或控制接口无响应)\n"
        elif command -v python3 >/dev/null 2>&1; then
            python3 - "${users_json}" <<'PY'
import json, sys
def fmt_bytes(n):
    n = float(n or 0)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{int(n)} B" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024
try:
    users = json.loads(sys.argv[1])
except Exception:
    print(" ", sys.argv[1])
    sys.exit(0)
if not users:
    print("  暂无活跃用户记录")
else:
    for u in users:
        name = u.get("name") or "(shared)"
        print(f"  用户={name}  会话={u.get('sessions', 0)}  活跃流={u.get('flows', 0)}  上行={fmt_bytes(u.get('bytes_from_client'))}  下行={fmt_bytes(u.get('bytes_to_client'))}  自={u.get('since', '-')}")
PY
        else
            printf "  %s\n" "${users_json}"
        fi

        printf "\n${C_BOLD}--- 控制面活跃连接流 (/v1/flows) ---${C_RESET}\n"
        if [[ -z "${flows_json}" ]]; then
            printf "  (查询失败或控制接口无响应)\n"
        elif command -v python3 >/dev/null 2>&1; then
            python3 - "${flows_json}" <<'PY'
import json, sys
def fmt_bytes(n):
    n = float(n or 0)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{int(n)} B" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024
try:
    flows = json.loads(sys.argv[1])
except Exception:
    print(" ", sys.argv[1])
    sys.exit(0)
if not flows:
    print("  暂无活跃连接流")
else:
    print(f"  当前活跃流总数: {len(flows)}")
    ordered = sorted(flows, key=lambda f: (f.get("bytes_from_client", 0) + f.get("bytes_to_client", 0)), reverse=True)
    for f in ordered[:20]:
        user = f.get("user") or "(shared)"
        print(f"  [{f.get('kind', '?')}] {user} -> {f.get('to', '?')}  上行={fmt_bytes(f.get('bytes_from_client'))}  下行={fmt_bytes(f.get('bytes_to_client'))}")
    if len(flows) > 20:
        print(f"  ... 其余 {len(flows) - 20} 条已省略")
PY
        else
            printf "  %s\n" "${flows_json}"
        fi
    fi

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

    # 在删除配置目录前提取本节点 TUN 子网、控制面 socket、公网网卡及 swapfile 归属标记
    local cur_flags tun_addr_cfg ctl_sock wan_if_cfg created_swapfile="0"
    cur_flags="$(read_env_var TSUBASA_FLAGS)"
    tun_addr_cfg="$(read_env_var YAMABIKO_TUN_ADDR)"
    if [[ -z "${tun_addr_cfg}" && -n "${cur_flags}" ]]; then
        tun_addr_cfg="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-tun-addr[[:space:]]+([^[:space:]]+).*/\1/p')"
    fi
    tun_addr_cfg="${tun_addr_cfg:-${TUN_ADDR}}"
    ctl_sock="$(extract_control_sock "${cur_flags}")"

    wan_if_cfg="$(read_env_var YAMABIKO_WAN_IF)"
    if [[ -z "${wan_if_cfg}" ]]; then
        detect_wan_if 2>/dev/null || true
        wan_if_cfg="${WAN_IF}"
    fi

    if [[ -f "${SWAP_MARKER_FILE}" ]]; then
        created_swapfile="1"
    elif [[ -f "${SWAP_SYSCTL_FILE}" ]] && grep -qxF '/swapfile none swap sw,pri=-2 0 0' /etc/fstab 2>/dev/null; then
        created_swapfile="1"
    fi

    systemctl disable --now tsubasa-porthop.service 2>/dev/null || true
    systemctl disable --now tsubasa-tun.service 2>/dev/null || true

    # 清理低内存节点安装的 zram 服务与脚本
    if systemctl list-unit-files yamabiko-zram.service >/dev/null 2>&1 || [[ -f "${ZRAM_SERVICE}" ]]; then
        systemctl disable --now yamabiko-zram.service 2>/dev/null || true
        swapoff /dev/zram0 2>/dev/null || true
    fi
    rm -f "${HOP_SERVICE}" "${TUN_SERVICE}" "${ZRAM_SERVICE}" "${ZRAM_SCRIPT}" \
          "${SWAP_SYSCTL_FILE}" "${SYSCTL_FILE}" "${CERTBOT_HOOK}" \
          /etc/systemd/system/tsubasa-tun.service.d/mem.conf
    rmdir /etc/systemd/system/tsubasa-tun.service.d 2>/dev/null || true
    systemctl daemon-reload 2>/dev/null || true

    # 仅在确认 /swapfile 由 install-node.sh 创建时卸载并清理 /etc/fstab 记录
    if [[ "${created_swapfile}" == "1" && -f /swapfile ]]; then
        info "清理本脚本创建的 /swapfile..."
        swapoff /swapfile 2>/dev/null || true
        rm -f /swapfile
        if [[ -f /etc/fstab ]]; then
            python3 - <<'PY' 2>/dev/null || sed -i '\|^/swapfile none swap sw,pri=-2 0 0$|d' /etc/fstab 2>/dev/null || true
from pathlib import Path
p = Path("/etc/fstab")
lines = p.read_text().splitlines(keepends=True)
filtered = [l for l in lines if l.strip() != "/swapfile none swap sw,pri=-2 0 0"]
if len(filtered) != len(lines):
    p.write_text("".join(filtered))
PY
        fi
    fi

    # 若 UFW 已启用，清理添加的 tsub0 转发规则
    if [[ -n "${wan_if_cfg}" ]] && command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw route delete allow in on tsub0 out on "${wan_if_cfg}" >/dev/null 2>&1 || true
    fi

    nft delete table inet tsubasa_hop 2>/dev/null || true
    nft delete table ip tsubasa_hop 2>/dev/null || true
    nft delete table ip6 tsubasa_hop 2>/dev/null || true
    # 严格按本节点 TUN 子网表名清理残留网关 NAT 表，不触碰宿主机其他实例的 tsubasa_gw_* 表
    local gw_fam gw_tbl
    while read -r gw_fam gw_tbl; do
        [[ -n "${gw_fam}" && -n "${gw_tbl}" ]] || continue
        nft delete table "${gw_fam}" "${gw_tbl}" 2>/dev/null || true
    done < <(compute_gateway_nft_tables "${tun_addr_cfg}")

    if [[ -S "${ctl_sock}" ]]; then
        rm -f "${ctl_sock}" 2>/dev/null || true
    fi
    rm -rf "${CONF_DIR}" "${DOC_DIR}"
    rm -f "${BIN_PATH}" "${BIN_PATH}.bak"
    ok "卸载完成 (未触碰 nginx / xray / Let's Encrypt 证书 / Go 工具链)"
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
