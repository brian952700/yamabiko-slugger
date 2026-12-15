#!/usr/bin/env python3
"""
Fetches the latest Loyalsoldier/geoip (IPIP.net + @gaoyifan/china-operator-ip)
IPv4 CIDR list and generates compact, zero-allocation Swift & Kotlin rule tables
for Yamabiko's Rule Mode across iOS, macOS, and Android.

Binary encoding: 5 bytes per CIDR (4-byte big-endian IPv4 network + 1-byte prefixLen),
Base64-encoded into a string literal so swiftc/kotlinc compile in < 50ms with zero
JVM bytecode size limit issues.
"""

from __future__ import annotations

import base64
import datetime
import ipaddress
import pathlib
import struct
import sys
import urllib.request

GEOIP_CN_URL = "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt"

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


def fetch_geoip_cidrs() -> list[ipaddress.IPv4Network]:
    req = urllib.request.Request(GEOIP_CN_URL, headers={"User-Agent": "Yamabiko-RuleGen/2.0"})
    raw = urllib.request.urlopen(req, timeout=20).read().decode("utf-8")
    nets: list[ipaddress.IPv4Network] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ":" in s:
            continue
        nets.append(ipaddress.IPv4Network(s, strict=False))
    return sorted(ipaddress.collapse_addresses(nets), key=lambda n: int(n.network_address))


def pack_cidrs_b64(nets: list[ipaddress.IPv4Network]) -> str:
    buf = bytearray()
    for n in nets:
        buf += struct.pack("!IB", int(n.network_address), n.prefixlen)
    return base64.b64encode(bytes(buf)).decode("ascii")


def chunk_lines(s: str, width: int = 100) -> list[str]:
    return [s[i:i + width] for i in range(0, len(s), width)]


def write_swift(out_path: pathlib.Path, nets: list[ipaddress.IPv4Network], b64: str, date_str: str) -> None:
    b64_lines = "\n".join(f'        "{line}",' for line in chunk_lines(b64, 100))
    dom_lines = "\n".join(f'        "{d}",' for d in DIRECT_DOMAIN_SUFFIXES)
    content = f'''// Auto-generated by scripts/update-rules.py on {date_str}
// Source: Loyalsoldier/geoip (IPIP.net + china-operator-ip merged), {len(nets)} collapsed IPv4 CIDRs.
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
    chunks = chunk_lines(b64, 100)
    b64_array = ",\n".join(f'        "{line}"' for line in chunks)
    dom_lines = ",\n".join(f'        "{d}"' for d in DIRECT_DOMAIN_SUFFIXES)
    content = f'''// Auto-generated by scripts/update-rules.py on {date_str}
// Source: Loyalsoldier/geoip (IPIP.net + china-operator-ip merged), {len(nets)} collapsed IPv4 CIDRs.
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
    chunks = chunk_lines(b64, 100)
    b64_concat = "\n".join(f'    "{line}",' for line in chunks)
    dom_lines = "\n".join(f'    "{d}",' for d in DIRECT_DOMAIN_SUFFIXES)
    content = f'''// Auto-generated by scripts/update-rules.py on {date_str}
// Source: Loyalsoldier/geoip (IPIP.net + china-operator-ip merged), {len(nets)} collapsed IPv4 CIDRs.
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

    p18 = sum(1 for n in nets if n.prefixlen <= 18)
    p19 = sum(1 for n in nets if n.prefixlen <= 19)
    print(f"Generated rules ({date_str}): {len(nets)} CIDRs (<= /18: {p18}, <= /19: {p19}), {len(DIRECT_DOMAIN_SUFFIXES)} direct domains, b64={len(b64)} bytes")
    print(f"  -> {swift_out}")
    print(f"  -> {kotlin_out}")
    print(f"  -> {rust_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
