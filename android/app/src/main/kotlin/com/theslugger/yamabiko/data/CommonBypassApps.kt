package com.theslugger.yamabiko.data

/**
 * Curated preset of high-frequency local apps bypassed via `VpnService.Builder.addDisallowedApplication`
 * in Rule Mode (when "常用应用直连" is enabled). Users can also override any individual app in the picker.
 */
object CommonBypassApps {
    val packages: Set<String> = linkedSetOf(
        // 社交通讯与社区
        "com.tencent.mm",                   // 微信
        "com.tencent.mobileqq",             // QQ
        "com.tencent.tim",                  // TIM
        "com.tencent.wework",               // 企业微信
        "com.alibaba.android.rimet",        // 钉钉
        "com.ss.android.lark",              // 飞书
        "com.sina.weibo",                   // 微博
        "com.xingin.xhs",                   // 小红书
        "com.zhihu.android",                // 知乎
        "com.douban.frodo",                 // 豆瓣
        "com.baidu.tieba",                  // 百度贴吧
        "com.immomo.momo",                  // 陌陌
        // 支付、购物与本地生活
        "com.eg.android.AlipayGphone",      // 支付宝
        "com.unionpay",                     // 云闪付
        "com.taobao.taobao",                // 淘宝
        "com.tmall.wireless",               // 天猫
        "com.taobao.idlefish",              // 闲鱼
        "com.jingdong.app.mall",            // 京东
        "com.xunmeng.pinduoduo",            // 拼多多
        "com.achievo.vipshop",              // 唯品会
        "com.sankuai.meituan",              // 美团
        "com.sankuai.meituan.takeoutnew",   // 美团外卖
        "com.dianping.v1",                  // 大众点评
        "me.ele",                           // 饿了么
        "com.wudaokou.hippo",               // 盒马
        "com.yaya.zone",                    // 叮咚买菜
        "cn.samsclub.app",                  // 山姆会员商店
        "com.shizhuang.duapp",              // 得物
        "com.luckincoffee.client",          // 瑞幸咖啡
        // 银行与金融
        "cmb.pb",                           // 招商银行
        "com.cmbchina.ccd.pluto.cmbActivity", // 掌上生活
        "com.icbc",                         // 中国工商银行
        "com.chinamworld.main",             // 中国建设银行
        "com.android.bankabc",              // 中国农业银行
        "com.chinamworld.bocmbci",          // 中国银行
        "com.bankcomm.Bankcomm",            // 交通银行
        "com.pingan.paces.ccms",            // 平安口袋银行
        "cn.com.spdb.mobilebank.per",       // 浦发银行
        "com.cib.cibmb",                    // 兴业银行
        "com.ecitic.bank.mobile",           // 中信银行
        "com.yitong.mbank.psbc",            // 邮储银行
        "com.eastmoney.android.berlin",     // 东方财富
        "com.hexin.plat.android",           // 同花顺
        // 地图、出行与物流
        "com.autonavi.minimap",             // 高德地图
        "com.baidu.BaiduMap",               // 百度地图
        "com.tencent.map",                  // 腾讯地图
        "com.sdu.didi.psnger",              // 滴滴出行
        "com.MobileTicket",                 // 铁路12306
        "ctrip.android.view",               // 携程旅行
        "com.Qunar",                        // 去哪儿旅行
        "com.taobao.trip",                  // 飞猪旅行
        "com.umetrip.android.msky.app",     // 航旅纵横
        "com.jingyao.easybike",             // 哈啰
        "com.sf.activity",                  // 顺丰速运
        "com.cainiao.wireless",             // 菜鸟
        // 影音、直播与阅读
        "com.ss.android.ugc.aweme",         // 抖音
        "com.ss.android.ugc.aweme.lite",    // 抖音极速版
        "com.smile.gifmaker",               // 快手
        "tv.danmaku.bili",                  // 哔哩哔哩
        "com.qiyi.video",                   // 爱奇艺
        "com.tencent.qqlive",               // 腾讯视频
        "com.youku.phone",                  // 优酷
        "com.hunantv.imgo.activity",        // 芒果TV
        "com.netease.cloudmusic",           // 网易云音乐
        "com.tencent.qqmusic",              // QQ音乐
        "com.kugou.android",                // 酷狗音乐
        "com.ximalaya.ting.android",        // 喜马拉雅
        "com.duowan.kiwi",                  // 虎牙直播
        "air.tv.douyu.android",             // 斗鱼
        "com.dragon.read",                  // 番茄免费小说
        "com.tencent.weread",               // 微信读书
        // 工具、网盘、政务与办公
        "com.baidu.searchbox",              // 百度
        "com.baidu.netdisk",                // 百度网盘
        "com.alicloud.databox",             // 阿里云盘
        "com.quark.browser",                // 夸克
        "cn.wps.moffice_eng",               // WPS Office
        "com.tencent.wemeet.app",           // 腾讯会议
        "com.youdao.dict",                  // 网易有道词典
        "com.tmri.app.main",                // 交管12123
        "cn.gov.tax.its",                   // 个人所得税
        "com.xiaomi.smarthome",             // 米家
        "com.huawei.smarthome"              // 智慧生活
    )
}
