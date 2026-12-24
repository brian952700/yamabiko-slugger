#!/usr/bin/env python3
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""
Fetches the latest gaoyifan/china-operator-ip (MIT License) IPv4 CIDR list
(`ip-lists/china.txt`) and generates compact, zero-allocation Swift, Kotlin,
and Rust rule tables for Yamabiko's Rule Mode across iOS, macOS, Android,
and Windows.

Binary encoding: 5 bytes per CIDR (4-byte big-endian IPv4 network + 1-byte prefixLen),
Base64-encoded into a string literal so swiftc/kotlinc/rustc compile in < 50ms with
zero JVM bytecode size limit issues.
"""

from __future__ import annotations

import base64
import datetime
import ipaddress
import pathlib
import struct
import sys
import urllib.request

GEOIP_CN_URLS = (
    "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt",
    "https://cdn.jsdelivr.net/gh/gaoyifan/china-operator-ip@ip-lists/china.txt",
)

MIN_PREFIX_LEN = 8
MIN_CIDR_COUNT = 2000
MAX_CIDR_COUNT = 25000

# Non-public / reserved IPv4 blocks that must NEVER appear in direct-bypass rules.
DISALLOWED_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),       # RFC 1122 "this network" / default
    ipaddress.IPv4Network("10.0.0.0/8"),      # RFC 1918 private
    ipaddress.IPv4Network("100.64.0.0/10"),   # RFC 6598 CGNAT
    ipaddress.IPv4Network("127.0.0.0/8"),     # RFC 1122 loopback
    ipaddress.IPv4Network("169.254.0.0/16"),  # RFC 3927 link-local
    ipaddress.IPv4Network("172.16.0.0/12"),   # RFC 1918 private
    ipaddress.IPv4Network("192.0.0.0/24"),    # RFC 6890 IETF protocol assignments
    ipaddress.IPv4Network("192.0.2.0/24"),    # RFC 5737 TEST-NET-1
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC 1918 private
    ipaddress.IPv4Network("198.18.0.0/15"),   # RFC 2544 benchmarking / fake-IP
    ipaddress.IPv4Network("198.51.100.0/24"), # RFC 5737 TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),  # RFC 5737 TEST-NET-3
    ipaddress.IPv4Network("224.0.0.0/4"),     # RFC 5771 multicast
    ipaddress.IPv4Network("240.0.0.0/4"),     # RFC 1112 reserved / broadcast
)

# Curated high-frequency direct domain suffixes (fast-path for Smart-DNS;
# any unlisted domestic domain is still automatically detected via geoip:cn Smart-DNS).
DIRECT_DOMAIN_SUFFIXES = sorted(set([
    # Country TLD
    "cn",
    # Tencent / WeChat / QQ
    "qq.com", "weixin.com", "wechat.com", "tenpay.com", "tencent.com",
    "tencent-cloud.net", "tencentcloudapi.com", "myqcloud.com", "qcloud.com",
    "qcloudcdn.com", "qpic.cn", "qlogo.cn", "gtimg.com", "idqqimg.com",
    "weixinbridge.com", "servicewechat.com", "wx.qq.com", "wegame.com",
    "tgp.qq.com", "qzone.com", "foxmail.com", "weread.qq.com",
    # Alibaba / Taobao / Alipay / AutoNavi / DingTalk
    "alibaba.com", "alicdn.com", "alimama.com", "alipay.com", "alipayobjects.com",
    "aliyun.com", "aliyuncs.com", "alicloud.com", "alipan.com", "aliyundrive.com",
    "taobao.com", "tmall.com", "tmall.hk", "tbcdn.cn", "taobaocdn.com",
    "1688.com", "mmstat.com", "amap.com", "autonavi.com", "dingtalk.com",
    "ele.me", "cainiao.com", "fliggy.com", "youku.com", "ykimg.com",
    "quark.cn", "uc.cn", "ucweb.com", "xiami.com", "damai.cn", "hemaos.com",
    "yuque.com", "antgroup.com", "antfin.com",
    # ByteDance / Douyin / Toutiao / Feishu
    "bytedance.com", "bytedance.net", "byteimg.com", "bytetos.com",
    "bytegecko.com", "bytegoofy.com", "bytemastatic.com", "ibytedtos.com",
    "douyin.com", "douyincdn.com", "douyinpic.com", "douyinvod.com",
    "douyinstatic.com", "iesdouyin.com", "toutiao.com", "toutiaocdn.com",
    "toutiaoimg.com", "pstatp.com", "snssdk.com", "ixigua.com",
    "feishu.cn", "larkoffice.com", "volces.com", "volcengine.com",
    "volccdn.com", "zjbyte.net", "zijieapi.com", "fanqienovel.com",
    # Baidu
    "baidu.com", "bdstatic.com", "bdimg.com", "baidustatic.com", "baidupcs.com",
    "bcebos.com", "baidubce.com", "hao123.com", "tieba.com", "iqiyi.com",
    "qiyipic.com", "qy.net", "71.am",
    # Bilibili
    "bilibili.com", "bilibili.tv", "bilivideo.com", "bilivideo.cn",
    "biliapi.com", "biliapi.net", "hdslb.com", "acgvideo.com", "acg.tv",
    "b23.tv",
    # JD / Pinduoduo / Meituan / Xiaohongshu / Zhihu / Weibo / NetEase
    "jd.com", "jd.hk", "360buy.com", "360buyimg.com", "jcloudcs.com", "jdcloud.com",
    "pinduoduo.com", "yangkeduo.com", "pddpic.com",
    "meituan.com", "meituan.net", "dianping.com", "dpfile.com", "sankuai.com",
    "xiaohongshu.com", "xhscdn.com", "fengkongcloud.com",
    "zhihu.com", "zhimg.com",
    "weibo.com", "weibocdn.com", "sina.com", "sinaimg.cn", "sinajs.cn",
    "163.com", "126.com", "126.net", "netease.com", "ydstatic.com",
    "youdao.com", "127.net", "lofter.com",
    # Video / Audio / Live / Reading / Games
    "kuaishou.com", "kwimgs.com", "yximgs.com", "gifshow.com",
    "mgtv.com", "hitv.com", "kugou.com", "kuwo.cn", "ximalaya.com",
    "xmcdn.com", "huya.com", "msstatic.com", "douyu.com", "douyucdn.cn",
    "douban.com", "doubanio.com", "taptap.com", "tapimg.com",
    "mihoyo.com", "yuanshen.com", "hypergryph.com", "4399.com",
    "steamserver.net", "steamcontent.com",
    # Hardware / OEM Cloud
    "mi.com", "xiaomi.com", "xiaomi.net", "miui.com", "mifile.cn", "mi-img.com",
    "huawei.com", "hicloud.com", "dbankcdn.com", "vmall.com", "huaweicloud.com",
    "honor.com", "oppo.com", "oppomobile.com", "heytap.com", "heytapmobi.com",
    "vivo.com", "meizu.com", "lenovo.com", "dji.com",
    # Travel / Logistics / Life
    "didiglobal.com", "didistatic.com", "udache.com", "ctrip.com", "c-ctrip.com",
    "qunar.com", "qunarzz.com", "mafengwo.net", "umetrip.com", "hellobike.com",
    "sf-express.com", "zto.com", "yto.net.cn", "sto.cn", "yundaex.com",
    "kuaidi100.com", "58.com", "58cdn.com.cn", "anjuke.com", "ke.com", "lianjia.com",
    "bosszhipin.com", "zhipin.com", "liepin.com", "zhaopin.com", "51job.com",
    # Finance / Banks / Payment
    "cmbchina.com", "ccb.com", "abchina.com", "boc.cn", "bankcomm.com",
    "pingan.com", "unionpay.com", "95516.com", "cib.com.cn", "citicbank.com",
    "eastmoney.com", "10jqka.com.cn", "futunn.com", "xueqiu.com",
    # Office / Dev / AI / Utilities
    "wps.com", "wps.cn", "kdocs.cn", "ksyun.com", "ks-cdn.com", "kingsoft.com",
    "csdn.net", "csdnimg.cn", "juejin.cn", "gitee.com", "cnblogs.com",
    "oschina.net", "segmentfault.com", "jianshu.com", "yuque.com",
    "deepseek.com", "moonshot.cn", "zhipuai.cn", "bigmodel.cn", "baichuan-ai.com",
    "360.cn", "360.com", "qhimg.com", "so.com", "sogou.com", "sogo.com",
    "qiniu.com", "qiniucdn.com", "qbox.me", "upyun.com", "upaiyun.com",
    "chinacache.net", "wangsu.com", "wscdns.com", "kunlunsl.com",
    "alidns.com", "dnspod.cn", "doh.pub",
]))


def is_disallowed_network(net: ipaddress.IPv4Network) -> bool:
    if net.prefixlen < MIN_PREFIX_LEN:
        return True
    if not net.is_global:
        return True
    return any(net.overlaps(bad) for bad in DISALLOWED_NETWORKS)


def parse_and_validate_cidrs(raw: str) -> list[ipaddress.IPv4Network]:
    nets: list[ipaddress.IPv4Network] = []
    skipped_reserved: list[str] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ":" in s:
            continue
        net = ipaddress.IPv4Network(s, strict=False)
        if net.prefixlen < MIN_PREFIX_LEN:
            raise ValueError(
                f"Rejected suspicious overly broad CIDR (< /{MIN_PREFIX_LEN} or default route): {net}"
            )
        if is_disallowed_network(net):
            skipped_reserved.append(str(net))
            continue
        nets.append(net)

    if skipped_reserved:
        print(
            f"Warning: skipped {len(skipped_reserved)} non-public/reserved CIDRs: {skipped_reserved[:5]}",
            file=sys.stderr,
        )

    collapsed = sorted(ipaddress.collapse_addresses(nets), key=lambda n: int(n.network_address))
    # Re-verify after collapsing that no entry became overly broad or overlaps reserved space.
    for net in collapsed:
        if is_disallowed_network(net):
            raise ValueError(f"Collapsed CIDR failed security guard: {net}")

    if not (MIN_CIDR_COUNT <= len(collapsed) <= MAX_CIDR_COUNT):
        raise ValueError(
            f"CIDR count {len(collapsed)} out of expected bounds [{MIN_CIDR_COUNT}, {MAX_CIDR_COUNT}]"
        )
    return collapsed


def fetch_geoip_cidrs() -> list[ipaddress.IPv4Network]:
    last_err: Exception | None = None
    for url in GEOIP_CN_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Yamabiko-RuleGen/3.1"})
            raw = urllib.request.urlopen(req, timeout=20).read().decode("utf-8")
            nets = parse_and_validate_cidrs(raw)
            print(f"Fetched & verified {len(nets)} collapsed CIDRs from {url}")
            return nets
        except Exception as exc:
            last_err = exc
            print(f"Source failed ({url}): {exc}", file=sys.stderr)
    raise RuntimeError(f"All China IPv4 list sources failed; last error: {last_err}")


def pack_cidrs_b64(nets: list[ipaddress.IPv4Network]) -> str:
    buf = bytearray()
    for n in nets:
        buf += struct.pack("!IB", int(n.network_address), n.prefixlen)
    return base64.b64encode(bytes(buf)).decode("ascii")


def chunk_lines(s: str, width: int = 100) -> list[str]:
    return [s[i:i + width] for i in range(0, len(s), width)]


def write_swift(out_path: pathlib.Path, nets: list[ipaddress.IPv4Network], b64: str, date_str: str) -> None:
    total_ips = sum(n.num_addresses for n in nets)
    b64_lines = "\n".join(f'        "{line}",' for line in chunk_lines(b64, 100))
    dom_lines = "\n".join(f'        "{d}",' for d in DIRECT_DOMAIN_SUFFIXES)
    content = f'''// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Auto-generated by scripts/update-rules.py on {date_str}
// Data source: gaoyifan/china-operator-ip (MIT License) — ip-lists/china.txt
// Copyright (c) 2017 Yifan Gao (https://github.com/gaoyifan/china-operator-ip)
// {len(nets)} collapsed IPv4 CIDRs ({total_ips:,} IPv4 addresses).
// Do not edit manually.

import Foundation

public enum SplitRuleData {{
    public static let ruleVersion = "{date_str}"
    public static let cidrCount = {len(nets)}

    /// Base64-encoded 5-byte big-endian records: [ipv4_u32_be (4B), prefixLen_u8 (1B)], sorted ascending.
    public static let packedCIDRsBase64: String = [
{b64_lines}
    ].joined()

    /// Fast-path direct domain suffixes (matched by exact domain or ".suffix").
    public static let directDomainSuffixes: [String] = [
{dom_lines}
    ]
}}
'''
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")


def write_kotlin(out_path: pathlib.Path, nets: list[ipaddress.IPv4Network], b64: str, date_str: str) -> None:
    # Kotlin string concatenation of chunked literals avoids constant-pool 64KB UTF-8 limit.
    total_ips = sum(n.num_addresses for n in nets)
    chunks = chunk_lines(b64, 100)
    b64_array = ",\n".join(f'        "{line}"' for line in chunks)
    dom_lines = ",\n".join(f'        "{d}"' for d in DIRECT_DOMAIN_SUFFIXES)
    content = f'''// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Auto-generated by scripts/update-rules.py on {date_str}
// Data source: gaoyifan/china-operator-ip (MIT License) — ip-lists/china.txt
// Copyright (c) 2017 Yifan Gao (https://github.com/gaoyifan/china-operator-ip)
// {len(nets)} collapsed IPv4 CIDRs ({total_ips:,} IPv4 addresses).
// Do not edit manually.

package com.theslugger.tsubasa.routing

object SplitRuleData {{
    const val RULE_VERSION: String = "{date_str}"
    const val CIDR_COUNT: Int = {len(nets)}

    /** Base64-encoded 5-byte big-endian records: [ipv4_u32_be (4B), prefixLen_u8 (1B)], sorted ascending. */
    val packedCIDRChunks: Array<String> = arrayOf(
{b64_array}
    )

    /** Fast-path direct domain suffixes (matched by exact domain or ".suffix"). */
    val directDomainSuffixes: Array<String> = arrayOf(
{dom_lines}
    )
}}
'''
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")


def write_rust(out_path: pathlib.Path, nets: list[ipaddress.IPv4Network], b64: str, date_str: str) -> None:
    total_ips = sum(n.num_addresses for n in nets)
    chunks = chunk_lines(b64, 100)
    b64_concat = "\n".join(f'    "{line}",' for line in chunks)
    dom_lines = "\n".join(f'    "{d}",' for d in DIRECT_DOMAIN_SUFFIXES)
    content = f'''// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Auto-generated by scripts/update-rules.py on {date_str}
// Data source: gaoyifan/china-operator-ip (MIT License) — ip-lists/china.txt
// Copyright (c) 2017 Yifan Gao (https://github.com/gaoyifan/china-operator-ip)
// {len(nets)} collapsed IPv4 CIDRs ({total_ips:,} IPv4 addresses).
// Do not edit manually.

pub const RULE_VERSION: &str = "{date_str}";
pub const CIDR_COUNT: usize = {len(nets)};

/// Base64-encoded 5-byte big-endian records: [ipv4_u32_be (4B), prefixLen_u8 (1B)], sorted ascending.
pub const PACKED_CIDRS_BASE64: &str = concat!(
{b64_concat}
);

/// Fast-path direct domain suffixes (matched by exact domain or ".suffix").
pub const DIRECT_DOMAIN_SUFFIXES: &[&str] = &[
{dom_lines}
];
'''
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")


def main() -> int:
    repo = pathlib.Path(__file__).resolve().parent.parent
    nets = fetch_geoip_cidrs()
    b64 = pack_cidrs_b64(nets)
    date_str = datetime.date.today().isoformat()

    swift_out = repo / "packages/TsubasaCore/Sources/TsubasaCore/Routing/SplitRuleData.swift"
    kotlin_out = repo / "android/tsubasa-core/src/main/kotlin/com/theslugger/tsubasa/routing/SplitRuleData.kt"
    rust_out = repo / "windows/crates/tsubasa-core/src/routing/split_rule_data.rs"

    write_swift(swift_out, nets, b64, date_str)
    write_kotlin(kotlin_out, nets, b64, date_str)
    write_rust(rust_out, nets, b64, date_str)

    total_ips = sum(n.num_addresses for n in nets)
    print(f"Generated rules ({date_str}): {len(nets)} collapsed CIDRs, {total_ips:,} total IPs, {len(DIRECT_DOMAIN_SUFFIXES)} direct domains, b64={len(b64)} bytes")
    for max_p, label in ((17, "Android 8-12"), (18, "iOS"), (19, "Android 13+")):
        sub = [n for n in nets if n.prefixlen <= max_p]
        sub_ips = sum(n.num_addresses for n in sub)
        pct = (sub_ips / total_ips * 100.0) if total_ips else 0.0
        print(f"  <= /{max_p} ({label}): {len(sub)} / {len(nets)} CIDRs ({len(sub)/len(nets)*100:.1f}%), {sub_ips:,} IPs ({pct:.2f}%)")
    print(f"  -> {swift_out}")
    print(f"  -> {kotlin_out}")
    print(f"  -> {rust_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
