use crate::backend::{Backend, NodeProbeState, UiSnapshot, WinRoutingMode};
use crate::text_input::TextField;
use gpui::{
    div, prelude::*, px, rgb, rgba, ClipboardItem, Context, CursorStyle, Entity, FontWeight, Rgba,
    SharedString, Window, WindowAppearance,
};
use std::sync::Arc;
use tsubasa_core::{AppearancePreference, NodeConfig, RoutingPolicy, ShinkansenLine};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavTab {
    Dashboard,
    Nodes,
    Settings,
}

#[derive(Clone, Copy)]
struct Palette {
    dark: bool,
    accent_hex: u32,
    accent: Rgba,
    accent_soft: Rgba,
    window_bg: Rgba,
    sidebar_bg: Rgba,
    card_bg: Rgba,
    subcard_bg: Rgba,
    border: Rgba,
    text_primary: Rgba,
    text_secondary: Rgba,
    text_tertiary: Rgba,
    danger: Rgba,
    danger_soft: Rgba,
    warn: Rgba,
    ok: Rgba,
    ok_soft: Rgba,
}

impl Palette {
    fn resolve(pref: AppearancePreference, line_idx: usize, win_app: WindowAppearance) -> Self {
        let dark = match pref {
            AppearancePreference::Dark => true,
            AppearancePreference::Light => false,
            AppearancePreference::System => matches!(
                win_app,
                WindowAppearance::Dark | WindowAppearance::VibrantDark
            ),
        };
        let line = ShinkansenLine::at(line_idx);
        let accent_hex = if dark { line.dark_hex } else { line.light_hex };
        let accent = rgb(accent_hex);
        let accent_soft = rgba((accent_hex << 8) | if dark { 0x2B } else { 0x1E });

        if dark {
            Self {
                dark: true,
                accent_hex,
                accent,
                accent_soft,
                window_bg: rgb(0x111215),
                sidebar_bg: rgb(0x17181C),
                card_bg: rgb(0x1C1D22),
                subcard_bg: rgb(0x24262D),
                border: rgb(0x2C2E36),
                text_primary: rgb(0xF5F5F7),
                text_secondary: rgb(0xA0A3AE),
                text_tertiary: rgb(0x6E717C),
                danger: rgb(0xFF5C6C),
                danger_soft: rgba(0xFF455828),
                warn: rgb(0xF5A524),
                ok: rgb(0x30D158),
                ok_soft: rgba(0x30D15826),
            }
        } else {
            Self {
                dark: false,
                accent_hex,
                accent,
                accent_soft,
                window_bg: rgb(0xF4F5F8),
                sidebar_bg: rgb(0xECEEF3),
                card_bg: rgb(0xFFFFFF),
                subcard_bg: rgb(0xF5F6FA),
                border: rgb(0xE2E4EC),
                text_primary: rgb(0x1D1D1F),
                text_secondary: rgb(0x60636E),
                text_tertiary: rgb(0x8D909C),
                danger: rgb(0xDC2626),
                danger_soft: rgba(0xDC262618),
                warn: rgb(0xD97706),
                ok: rgb(0x16A34A),
                ok_soft: rgba(0x16A34A1C),
            }
        }
    }
}

pub struct YamabikoRoot {
    backend: Arc<Backend>,
    snap: UiSnapshot,
    active_tab: NavTab,
    // Quick import
    import_field: Entity<TextField>,
    // Inline node editor
    show_editor: bool,
    editing_node_id: Option<String>,
    edit_name: Entity<TextField>,
    edit_server: Entity<TextField>,
    edit_password: Entity<TextField>,
    edit_port_hop: Entity<TextField>,
    edit_also: Entity<TextField>,
    edit_sni: Entity<TextField>,
    edit_look: String,
    edit_obfs: String,
    edit_transport: String,
    edit_paths: usize,
    edit_enable_pq: bool,
}

impl YamabikoRoot {
    pub fn new(backend: Arc<Backend>, cx: &mut Context<Self>) -> Self {
        let snap = backend.snapshot();
        let import_field = cx.new(|cx| TextField::new("粘贴 tsubasa:// 节点链接或 主机:端口", false, cx));
        let edit_name = cx.new(|cx| TextField::new("例如：东京节点", false, cx));
        let edit_server = cx.new(|cx| TextField::new("例如：example.com:15300", false, cx));
        let edit_password = cx.new(|cx| TextField::new("输入连接密钥", true, cx));
        let edit_port_hop = cx.new(|cx| TextField::new("15000-15999（可留空）", false, cx));
        let edit_also = cx.new(|cx| {
            TextField::new("可选多路附加地址（逗号分隔，如 [2001:db8::1]:15300）", false, cx)
        });
        let edit_sni = cx.new(|cx| TextField::new("例如：www.cloudflare.com（拟态必填 / TLS 回落可选）", false, cx));

        Self {
            backend,
            snap,
            active_tab: NavTab::Dashboard,
            import_field,
            show_editor: false,
            editing_node_id: None,
            edit_name,
            edit_server,
            edit_password,
            edit_port_hop,
            edit_also,
            edit_sni,
            edit_look: String::new(),
            edit_obfs: "quic".into(),
            edit_transport: "auto".into(),
            edit_paths: 4,
            edit_enable_pq: true,
        }
    }

    pub fn refresh_snapshot(&mut self, cx: &mut Context<Self>) {
        self.snap = self.backend.snapshot();
        cx.notify();
    }

    fn sync_input_themes(&self, pal: &Palette, cx: &mut Context<Self>) {
        for field in [
            &self.import_field,
            &self.edit_name,
            &self.edit_server,
            &self.edit_password,
            &self.edit_port_hop,
            &self.edit_also,
            &self.edit_sni,
        ] {
            field.update(cx, |f, _| f.set_theme(pal.dark, pal.accent_hex));
        }
    }

    fn open_new_editor(&mut self, cx: &mut Context<Self>) {
        let tpl = NodeConfig::empty_template();
        self.editing_node_id = None;
        self.edit_name.update(cx, |f, cx| f.set_text("", cx));
        self.edit_server.update(cx, |f, cx| f.set_text("", cx));
        self.edit_password.update(cx, |f, cx| f.set_text("", cx));
        self.edit_port_hop
            .update(cx, |f, cx| f.set_text(tpl.port_hop.clone(), cx));
        self.edit_also.update(cx, |f, cx| f.set_text("", cx));
        self.edit_sni.update(cx, |f, cx| f.set_text("", cx));
        self.edit_look.clear();
        self.edit_obfs = "quic".into();
        self.edit_transport = "auto".into();
        self.edit_paths = 4;
        self.edit_enable_pq = true;
        self.show_editor = true;
        cx.notify();
    }

    fn open_edit_node(&mut self, node: &NodeConfig, cx: &mut Context<Self>) {
        self.editing_node_id = Some(node.id.clone());
        self.edit_name
            .update(cx, |f, cx| f.set_text(node.name.clone(), cx));
        self.edit_server
            .update(cx, |f, cx| f.set_text(node.server.clone(), cx));
        self.edit_password
            .update(cx, |f, cx| f.set_text(node.password.clone(), cx));
        self.edit_port_hop
            .update(cx, |f, cx| f.set_text(node.port_hop.clone(), cx));
        self.edit_also
            .update(cx, |f, cx| f.set_text(node.also.clone(), cx));
        let sni_val = if !node.look.trim().is_empty() && !node.look_name.trim().is_empty() {
            node.look_name.clone()
        } else {
            node.tcp_sni.clone()
        };
        self.edit_sni
            .update(cx, |f, cx| f.set_text(sni_val, cx));
        self.edit_look = node.look.trim().to_ascii_lowercase();
        self.edit_obfs = if node.obfs_prefix.is_empty() {
            "quic".into()
        } else {
            node.obfs_prefix.to_ascii_lowercase()
        };
        self.edit_transport = if node.transport.is_empty() {
            "auto".into()
        } else {
            node.transport.to_ascii_lowercase()
        };
        self.edit_paths = node.paths.clamp(1, 8);
        self.edit_enable_pq = node.enable_pq;
        self.show_editor = true;
        cx.notify();
    }

    fn submit_editor(&mut self, cx: &mut Context<Self>) {
        let mut node = if let Some(ref id) = self.editing_node_id {
            self.snap
                .config
                .nodes
                .iter()
                .find(|n| &n.id == id)
                .cloned()
                .unwrap_or_else(NodeConfig::empty_template)
        } else {
            NodeConfig::empty_template()
        };
        node.name = self.edit_name.read(cx).text();
        node.server = self.edit_server.read(cx).text();
        node.password = self.edit_password.read(cx).text();
        node.port_hop = self.edit_port_hop.read(cx).text();
        node.also = self.edit_also.read(cx).text();
        let sni_text = self.edit_sni.read(cx).text();
        node.look = self.edit_look.clone();
        if !node.look.is_empty() {
            node.look_name = sni_text.clone();
            node.tcp_sni = sni_text;
            node.obfs_enabled = false;
        } else {
            node.look_name.clear();
            node.tcp_sni = sni_text;
            node.obfs_prefix = self.edit_obfs.clone();
            node.obfs_enabled = true;
        }
        node.transport = self.edit_transport.clone();
        node.paths = self.edit_paths.clamp(1, 8);
        node.enable_pq = self.edit_enable_pq;

        match self.backend.save_node(node) {
            Ok(()) => {
                self.show_editor = false;
                self.editing_node_id = None;
                self.refresh_snapshot(cx);
            }
            Err(err) => {
                self.backend.show_toast(err);
                self.refresh_snapshot(cx);
            }
        }
    }

    fn submit_import_text(&mut self, raw: String, cx: &mut Context<Self>) {
        match self.backend.import_node(&raw, "") {
            Ok(_) => {
                self.import_field.update(cx, |f, cx| f.set_text("", cx));
                self.refresh_snapshot(cx);
            }
            Err(err) => {
                self.backend.show_toast(err);
                self.refresh_snapshot(cx);
            }
        }
    }

    fn render_sidebar(&self, pal: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let line = ShinkansenLine::at(self.snap.config.look.line);
        let active_name = self
            .snap
            .config
            .active_node()
            .map(|n| n.name.clone())
            .unwrap_or_else(|| "未选择节点".into());

        let (dot_col, state_lbl) = if self.snap.is_busy {
            (pal.warn, "连接中…".to_string())
        } else if self.snap.is_connected {
            (
                pal.ok,
                format!("已连接 · {}", fmt_uptime(self.snap.telemetry.uptime_s)),
            )
        } else {
            (pal.text_tertiary, "未连接".to_string())
        };

        let nav_item = |id: &'static str, tab: NavTab, icon: &'static str, label: &'static str| {
            let selected = self.active_tab == tab;
            let bg = if selected {
                pal.accent_soft
            } else {
                rgba(0x00000000)
            };
            let fg = if selected {
                pal.accent
            } else {
                pal.text_secondary
            };
            div()
                .id(id)
                .cursor(CursorStyle::PointingHand)
                .px(px(12.0))
                .py(px(9.0))
                .rounded(px(9.0))
                .bg(bg)
                .flex()
                .items_center()
                .gap(px(10.0))
                .text_size(px(13.5))
                .font_weight(if selected {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::MEDIUM
                })
                .text_color(fg)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.active_tab = tab;
                    if tab == NavTab::Settings {
                        this.backend.trigger_refresh_logs();
                    }
                    cx.notify();
                }))
                .child(div().w(px(18.0)).text_center().child(icon))
                .child(label)
        };

        div()
            .w(px(196.0))
            .h_full()
            .flex_shrink_0()
            .bg(pal.sidebar_bg)
            .border_r_1()
            .border_color(pal.border)
            .p(px(14.0))
            .flex()
            .flex_col()
            .gap(px(6.0))
            // Brand Lockup
            .child(
                div()
                    .px(px(6.0))
                    .pt(px(6.0))
                    .pb(px(14.0))
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .child(
                        div()
                            .w(px(32.0))
                            .h(px(32.0))
                            .rounded(px(10.0))
                            .bg(pal.accent)
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_color(rgb(0xFFFFFF))
                            .text_size(px(15.0))
                            .font_weight(FontWeight::BOLD)
                            .child("Y"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(15.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(pal.text_primary)
                                    .child("Yamabiko"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(pal.text_tertiary)
                                    .child(format!("{} {}", line.name, line.kana)),
                            ),
                    ),
            )
            .child(nav_item("nav-dashboard", NavTab::Dashboard, "◎", "运行"))
            .child(nav_item("nav-nodes", NavTab::Nodes, "◈", "节点"))
            .child(nav_item("nav-settings", NavTab::Settings, "⚙", "设置"))
            .child(div().flex_1())
            // Bottom Live Status Pill
            .child(
                div()
                    .p(px(11.0))
                    .rounded(px(11.0))
                    .bg(pal.card_bg)
                    .border_1()
                    .border_color(pal.border)
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(7.0))
                            .child(div().w(px(8.0)).h(px(8.0)).rounded_full().bg(dot_col))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.text_primary)
                                    .child(state_lbl),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(pal.text_secondary)
                            .truncate()
                            .child(active_name),
                    ),
            )
    }

    fn render_header(&self, pal: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let title = match self.active_tab {
            NavTab::Dashboard => "运行看板",
            NavTab::Nodes => "节点管理",
            NavTab::Settings => "设置",
        };
        let next_pref = if pal.dark {
            AppearancePreference::Light
        } else {
            AppearancePreference::Dark
        };
        let toggle_label = if pal.dark { "☀ 浅色" } else { "☾ 深色" };

        div()
            .h(px(54.0))
            .w_full()
            .flex_shrink_0()
            .px(px(22.0))
            .border_b_1()
            .border_color(pal.border)
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .text_size(px(18.0))
                    .font_weight(FontWeight::BOLD)
                    .text_color(pal.text_primary)
                    .child(title),
            )
            .child(
                div()
                    .id("theme-quick-toggle")
                    .cursor(CursorStyle::PointingHand)
                    .px(px(12.0))
                    .py(px(6.0))
                    .rounded_full()
                    .bg(pal.card_bg)
                    .border_1()
                    .border_color(pal.border)
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(pal.text_secondary)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.backend.set_appearance(next_pref);
                        this.refresh_snapshot(cx);
                    }))
                    .child(toggle_label),
            )
    }

    fn render_dashboard(&self, pal: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let active_node = self.snap.config.active_node();
        let node_name = active_node
            .map(|n| n.name.clone())
            .unwrap_or_else(|| "尚未添加节点".into());
        let node_server = active_node
            .map(|n| n.server.clone())
            .unwrap_or_else(|| "请前往「节点」导入 tsubasa:// 链接或手动添加".into());

        let (badge_bg, badge_fg, badge_text) = if self.snap.is_busy {
            (rgba(0xF5A52424), pal.warn, "● 处理中…")
        } else if self.snap.is_connected {
            (pal.ok_soft, pal.ok, "● 已连接")
        } else {
            (pal.subcard_bg, pal.text_tertiary, "● 未连接")
        };

        let mut chips: Vec<(String, bool)> = Vec::new();
        if let Some(n) = active_node {
            chips.push((n.obfs_display_name().into(), true));
            if self.snap.is_connected && self.snap.telemetry.pq_secured {
                chips.push(("抗量子 ML-KEM-768".into(), true));
            } else if n.enable_pq {
                chips.push(("抗量子就绪".into(), false));
            }
            chips.push((format!("{} 路并发", n.paths), false));
            if !n.port_hop.trim().is_empty() {
                chips.push(("端口跳跃".into(), false));
            }
            if n.transport.eq_ignore_ascii_case("faketcp")
                || n.transport.eq_ignore_ascii_case("faketcp-auto")
            {
                chips.push(("Fake-TCP".into(), false));
            } else if n.transport.eq_ignore_ascii_case("auto") {
                chips.push(("TLS 回落".into(), false));
            }
        }

        let (btn_bg, btn_fg, btn_label) = if self.snap.is_busy {
            (pal.subcard_bg, pal.text_secondary, "请稍候…")
        } else if self.snap.is_connected {
            (pal.danger_soft, pal.danger, "■ 断开连接")
        } else {
            (pal.accent, rgb(0xFFFFFF), "⚡ 连接")
        };

        // Hero Card
        let hero = div()
            .p(px(18.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .items_center()
            .justify_between()
            .gap(px(16.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(7.0))
                    .min_w_0()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .text_size(px(20.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(pal.text_primary)
                                    .child(node_name),
                            )
                            .child(
                                div()
                                    .px(px(9.0))
                                    .py(px(3.0))
                                    .rounded_full()
                                    .bg(badge_bg)
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(badge_fg)
                                    .child(badge_text),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(12.5))
                            .text_color(pal.text_secondary)
                            .child(node_server),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(6.0))
                            .pt(px(2.0))
                            .children(chips.into_iter().map(|(label, primary)| {
                                div()
                                    .px(px(9.0))
                                    .py(px(3.5))
                                    .rounded(px(6.0))
                                    .bg(if primary {
                                        pal.accent_soft
                                    } else {
                                        pal.subcard_bg
                                    })
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(if primary {
                                        pal.accent
                                    } else {
                                        pal.text_secondary
                                    })
                                    .child(label)
                            })),
                    ),
            )
            .child(
                div()
                    .id("hero-connect-btn")
                    .cursor(CursorStyle::PointingHand)
                    .flex_shrink_0()
                    .h(px(42.0))
                    .px(px(26.0))
                    .rounded_full()
                    .bg(btn_bg)
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(14.0))
                    .font_weight(FontWeight::BOLD)
                    .text_color(btn_fg)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.backend.trigger_toggle_connection();
                        this.refresh_snapshot(cx);
                    }))
                    .child(btn_label),
            );

        // Decluttered 2-Row Control Card (NO manual sysproxy switch, NO port badges, NO copy CLI!)
        let cur_mode = self.snap.routing_mode;
        let cur_policy = self.snap.config.routing_policy;

        let mode_seg = |id: &'static str, target: WinRoutingMode| {
            let active = cur_mode == target;
            div()
                .id(id)
                .cursor(CursorStyle::PointingHand)
                .px(px(14.0))
                .py(px(6.5))
                .rounded(px(8.0))
                .bg(if active { pal.accent } else { rgba(0x00000000) })
                .text_size(px(12.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(if active {
                    rgb(0xFFFFFF)
                } else {
                    pal.text_secondary
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.backend.trigger_switch_routing_mode(target);
                    this.refresh_snapshot(cx);
                }))
                .child(target.title())
        };

        let policy_seg = |id: &'static str, target: RoutingPolicy| {
            let active = cur_policy == target;
            div()
                .id(id)
                .cursor(CursorStyle::PointingHand)
                .px(px(14.0))
                .py(px(6.5))
                .rounded(px(8.0))
                .bg(if active { pal.accent } else { rgba(0x00000000) })
                .text_size(px(12.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(if active {
                    rgb(0xFFFFFF)
                } else {
                    pal.text_secondary
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.backend.trigger_switch_routing_policy(target);
                    this.refresh_snapshot(cx);
                }))
                .child(target.title())
        };

        let control_card = div()
            .px(px(18.0))
            .py(px(14.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(13.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.text_primary)
                                    .child("流量模式"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(pal.text_secondary)
                                    .child(cur_mode.subtitle()),
                            ),
                    )
                    .child(
                        div()
                            .p(px(3.0))
                            .rounded(px(10.0))
                            .bg(pal.subcard_bg)
                            .flex()
                            .gap(px(3.0))
                            .child(mode_seg("mode-proxy", WinRoutingMode::Proxy))
                            .child(mode_seg("mode-tun", WinRoutingMode::Tun)),
                    ),
            )
            .child(div().h(px(1.0)).w_full().bg(pal.border))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(13.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.text_primary)
                                    .child("分流策略"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(pal.text_secondary)
                                    .child(cur_policy.subtitle()),
                            ),
                    )
                    .child(
                        div()
                            .p(px(3.0))
                            .rounded(px(10.0))
                            .bg(pal.subcard_bg)
                            .flex()
                            .gap(px(3.0))
                            .child(policy_seg("policy-rule", RoutingPolicy::Rule))
                            .child(policy_seg("policy-global", RoutingPolicy::Global)),
                    ),
            );

        // Middle 2-Column Row: Scorecard + Realtime Throughput
        let sc = &self.snap.scorecard;
        let sc_right = if self.snap.is_connected && sc.has_samples {
            format!("60s Δ{}/{}", sc.delta_recovered, sc.delta_delivered)
        } else if self.snap.is_connected {
            "采集中…".into()
        } else {
            "未连接".into()
        };

        let mini_tile = |title: &'static str, value: String, sub: String, highlight: bool| {
            div()
                .flex_1()
                .p(px(10.0))
                .rounded(px(10.0))
                .bg(if highlight {
                    pal.accent_soft
                } else {
                    pal.subcard_bg
                })
                .flex()
                .flex_col()
                .gap(px(3.0))
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(pal.text_secondary)
                        .child(title),
                )
                .child(
                    div()
                        .text_size(px(16.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(if highlight {
                            pal.accent
                        } else {
                            pal.text_primary
                        })
                        .child(value),
                )
                .child(
                    div()
                        .text_size(px(10.5))
                        .text_color(pal.text_tertiary)
                        .child(sub),
                )
        };

        let (raw_s, fec_s, fec_sub, res_s, grade_s, score_s, sum_s) =
            if self.snap.is_connected && sc.has_samples {
                (
                    format!("{:.2}%", sc.raw_loss_pct),
                    format!("{:.1}%", sc.fec_recovery_pct),
                    format!("补回 {} 包", sc.delta_recovered),
                    format!("{:.2}%", sc.residual_loss_pct),
                    sc.grade.to_string(),
                    format!("{} / 100", sc.score),
                    format!("{} · P95 抖动 +{} ms", sc.summary, sc.p95_jitter_ms),
                )
            } else {
                (
                    "--".into(),
                    "--".into(),
                    "0 包".into(),
                    "--".into(),
                    "-".into(),
                    "-- 分".into(),
                    "连接后实时评估".into(),
                )
            };

        let scorecard_card = div()
            .flex_1()
            .p(px(16.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.text_primary)
                            .child("抗丢包成效"),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(pal.text_tertiary)
                            .child(sc_right),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap(px(8.0))
                    .child(mini_tile("公网丢包", raw_s, "恢复前".into(), false))
                    .child(mini_tile("FEC 补回", fec_s, fec_sub, false))
                    .child(mini_tile(
                        "应用层残余",
                        res_s,
                        "目标 ≤ 0.1%".into(),
                        self.snap.is_connected && sc.has_samples && sc.residual_loss_pct <= 0.15,
                    )),
            )
            .child(
                div()
                    .px(px(11.0))
                    .py(px(8.0))
                    .rounded(px(9.0))
                    .bg(pal.subcard_bg)
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .w(px(24.0))
                                    .h(px(24.0))
                                    .rounded(px(6.0))
                                    .bg(if self.snap.is_connected && sc.has_samples {
                                        pal.accent_soft
                                    } else {
                                        pal.card_bg
                                    })
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(if self.snap.is_connected && sc.has_samples {
                                        pal.accent
                                    } else {
                                        pal.text_tertiary
                                    })
                                    .child(grade_s),
                            )
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.text_primary)
                                    .child(score_s),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(pal.text_secondary)
                            .child(sum_s),
                    ),
            );

        // Live Throughput Bar Chart Card
        let max_val = self
            .snap
            .throughput_history
            .iter()
            .fold(0.5_f64, |m, s| m.max(s.down_mbps).max(s.up_mbps));
        let chart_body = if self.snap.is_connected && !self.snap.throughput_history.is_empty() {
            let total_slots = 48usize;
            let hist = &self.snap.throughput_history;
            let start = hist.len().saturating_sub(total_slots);
            let slice = &hist[start..];
            let pad = total_slots.saturating_sub(slice.len());

            div()
                .h(px(108.0))
                .w_full()
                .p(px(10.0))
                .rounded(px(10.0))
                .bg(pal.subcard_bg)
                .flex()
                .items_end()
                .gap(px(2.0))
                .children((0..pad).map(|_| div().flex_1().h(px(2.0)).rounded(px(2.0)).bg(pal.border)))
                .children(slice.iter().map(|s| {
                    let h_down = ((s.down_mbps / max_val).clamp(0.03, 1.0) * 84.0) as f32;
                    let h_up = ((s.up_mbps / max_val).clamp(0.0, 1.0) * 84.0) as f32;
                    div()
                        .flex_1()
                        .h_full()
                        .flex()
                        .flex_col()
                        .justify_end()
                        .gap(px(1.0))
                        .child(
                            div()
                                .w_full()
                                .h(px(h_up.max(1.0)))
                                .rounded(px(2.0))
                                .bg(pal.text_tertiary),
                        )
                        .child(
                            div()
                                .w_full()
                                .h(px(h_down.max(2.0)))
                                .rounded(px(2.0))
                                .bg(pal.accent),
                        )
                }))
        } else {
            div()
                .h(px(108.0))
                .w_full()
                .rounded(px(10.0))
                .bg(pal.subcard_bg)
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(12.0))
                .text_color(pal.text_tertiary)
                .child("连接后绘制实时吞吐曲线")
        };

        let speed_card = div()
            .flex_1()
            .p(px(16.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.text_primary)
                            .child("实时速率"),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .text_size(px(12.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(
                                div()
                                    .text_color(pal.accent)
                                    .child(format!("↓ {}", fmt_rate(self.snap.down_mbps))),
                            )
                            .child(
                                div()
                                    .text_color(pal.text_secondary)
                                    .child(format!("↑ {}", fmt_rate(self.snap.up_mbps))),
                            ),
                    ),
            )
            .child(chart_body);

        // 4 Stat Cards Row
        let st = &self.snap.telemetry.stats;
        let rtt_val = if self.snap.is_connected && st.rtt_ms > 0.0 {
            format!("{} ms", st.rtt_ms.round() as i64)
        } else {
            "-- ms".into()
        };
        let rtt_sub = if self.snap.is_connected && st.min_rtt_ms > 0.0 {
            format!("最低 {} ms", st.min_rtt_ms.round() as i64)
        } else {
            "等待探测…".into()
        };
        let tr_val = if self.snap.is_connected && !self.snap.telemetry.transport.is_empty() {
            self.snap.telemetry.transport.to_ascii_uppercase()
        } else {
            "--".into()
        };
        let tr_sub = if self.snap.is_connected && st.max_wire > 0 {
            format!("PMTU {} B", st.max_wire)
        } else if !self.snap.tun_name.is_empty() {
            self.snap.tun_name.clone()
        } else {
            "PMTU -- B".into()
        };
        let down_sub = if self.snap.is_connected {
            format!("已交付 {} 包", st.delivered)
        } else {
            "未运行".into()
        };
        let up_sub = if self.snap.is_connected {
            format!("运行时长 {}", fmt_uptime(self.snap.telemetry.uptime_s))
        } else {
            "未运行".into()
        };

        let stat_card = |label: &'static str, val: String, sub: String| {
            div()
                .flex_1()
                .p(px(14.0))
                .rounded(px(13.0))
                .bg(pal.card_bg)
                .border_1()
                .border_color(pal.border)
                .flex()
                .flex_col()
                .gap(px(5.0))
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(pal.text_secondary)
                        .child(label),
                )
                .child(
                    div()
                        .text_size(px(18.5))
                        .font_weight(FontWeight::BOLD)
                        .text_color(pal.text_primary)
                        .child(val),
                )
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(pal.text_tertiary)
                        .child(sub),
                )
        };

        let stats_row = div()
            .flex()
            .gap(px(12.0))
            .child(stat_card("当前延迟", rtt_val, rtt_sub))
            .child(stat_card("传输通道", tr_val, tr_sub))
            .child(stat_card("累计下行", fmt_bytes(st.bytes_down), down_sub))
            .child(stat_card("累计上行", fmt_bytes(st.bytes_up), up_sub));

        // Multipath Tracks Card
        let paths = &self.snap.telemetry.paths;
        let active_paths = paths.iter().filter(|p| p.active && !p.dead).count();
        let tracks_right = if self.snap.is_connected && !paths.is_empty() {
            format!("{active_paths}/{} 条承载", paths.len())
        } else {
            "未运行".into()
        };

        let tracks_card = div()
            .p(px(16.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.text_primary)
                            .child("多路径轨道"),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(pal.text_tertiary)
                            .child(tracks_right),
                    ),
            )
            .child(if self.snap.is_connected && !paths.is_empty() {
                div()
                    .flex()
                    .flex_col()
                    .gap(px(7.0))
                    .children(paths.iter().map(|p| {
                        let (st_col, st_txt) = if p.dead {
                            (pal.danger, "● 离线")
                        } else if p.active {
                            (pal.ok, "● 承载")
                        } else {
                            (pal.warn, "● 待命")
                        };
                        let bar_ratio = if p.dead || p.rtt_ms <= 0 {
                            0.08
                        } else {
                            (1.0 - ((p.rtt_ms as f32) / 600.0)).clamp(0.18, 0.95)
                        };
                        let rtt_txt = if p.rtt_ms > 0 {
                            format!("{} ms", p.rtt_ms)
                        } else {
                            "-- ms".into()
                        };
                        let loss_txt = p
                            .loss
                            .map(|l| format!("{:.1}%", l * 100.0))
                            .unwrap_or_else(|| "--".into());

                        div()
                            .px(px(12.0))
                            .py(px(8.5))
                            .rounded(px(9.0))
                            .bg(pal.subcard_bg)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(12.0))
                            .child(
                                div()
                                    .w(px(76.0))
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.text_primary)
                                    .child(format!("Track #{}", p.id)),
                            )
                            .child(
                                div()
                                    .w(px(58.0))
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(st_col)
                                    .child(st_txt),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .h(px(6.0))
                                    .rounded_full()
                                    .bg(pal.card_bg)
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .h_full()
                                            .w(gpui::relative(bar_ratio))
                                            .rounded_full()
                                            .bg(st_col),
                                    ),
                            )
                            .child(
                                div()
                                    .w(px(64.0))
                                    .text_right()
                                    .text_size(px(12.0))
                                    .text_color(pal.text_primary)
                                    .child(rtt_txt),
                            )
                            .child(
                                div()
                                    .w(px(48.0))
                                    .text_right()
                                    .text_size(px(11.5))
                                    .text_color(pal.text_secondary)
                                    .child(loss_txt),
                            )
                    }))
            } else {
                div()
                    .py(px(14.0))
                    .rounded(px(9.0))
                    .bg(pal.subcard_bg)
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(12.0))
                    .text_color(pal.text_tertiary)
                    .child("连接后展示各 UDP 并发轨道状态与实时延迟")
            });

        let version_banner = self.snap.version_error.clone();

        div()
            .flex()
            .flex_col()
            .gap(px(14.0))
            .when_some(version_banner, |el, msg| {
                el.child(
                    div()
                        .p(px(14.0))
                        .rounded(px(12.0))
                        .bg(pal.danger_soft)
                        .border_1()
                        .border_color(pal.danger)
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(12.0))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(4.0))
                                .min_w_0()
                                .child(
                                    div()
                                        .text_size(px(13.5))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(pal.danger)
                                        .child("Wire v2 协议版本不匹配"),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(pal.text_primary)
                                        .child(msg),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(pal.text_secondary)
                                        .child("本版本已硬切换至 Wire Protocol v2，请将服务端升级至 tsubasa v310.29+ 后重新连接。"),
                                ),
                        )
                        .child(
                            div()
                                .id("dismiss-version-error")
                                .cursor(CursorStyle::PointingHand)
                                .flex_shrink_0()
                                .px(px(12.0))
                                .py(px(6.0))
                                .rounded(px(8.0))
                                .bg(pal.card_bg)
                                .border_1()
                                .border_color(pal.border)
                                .text_size(px(12.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_primary)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.backend.clear_version_error();
                                    this.refresh_snapshot(cx);
                                }))
                                .child("知道了"),
                        ),
                )
            })
            .child(hero)
            .child(control_card)
            .child(
                div()
                    .flex()
                    .gap(px(14.0))
                    .child(scorecard_card)
                    .child(speed_card),
            )
            .child(stats_row)
            .child(tracks_card)
    }

    fn render_nodes(&self, pal: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        // Quick Import Card
        let import_card = div()
            .p(px(16.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.text_primary)
                            .child("快速导入节点"),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(pal.text_tertiary)
                            .child("支持 tsubasa:// 分享链接或 主机:端口"),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(div().flex_1().child(self.import_field.clone()))
                    .child(
                        div()
                            .id("import-clipboard-btn")
                            .cursor(CursorStyle::PointingHand)
                            .h(px(34.0))
                            .px(px(12.0))
                            .rounded(px(8.0))
                            .bg(pal.subcard_bg)
                            .border_1()
                            .border_color(pal.border)
                            .flex()
                            .items_center()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.text_primary)
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(txt) =
                                    cx.read_from_clipboard().and_then(|c| c.text())
                                {
                                    this.submit_import_text(txt, cx);
                                } else {
                                    this.backend.show_toast("剪贴板为空");
                                    this.refresh_snapshot(cx);
                                }
                            }))
                            .child("剪贴板导入"),
                    )
                    .child(
                        div()
                            .id("import-submit-btn")
                            .cursor(CursorStyle::PointingHand)
                            .h(px(34.0))
                            .px(px(16.0))
                            .rounded(px(8.0))
                            .bg(pal.accent)
                            .flex()
                            .items_center()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(0xFFFFFF))
                            .on_click(cx.listener(|this, _, _, cx| {
                                let txt = this.import_field.read(cx).text();
                                this.submit_import_text(txt, cx);
                            }))
                            .child("导入"),
                    ),
            );

        // Optional Manual Node Editor Card
        let editor_card = if self.show_editor {
            let field_box = |label: &'static str, field: Entity<TextField>| {
                div()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .gap(px(5.0))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.text_secondary)
                            .child(label),
                    )
                    .child(field)
            };

            let obfs_pill = |id: &'static str, val: &'static str, label: &'static str| {
                let sel = self.edit_look.is_empty() && self.edit_obfs == val;
                div()
                    .id(id)
                    .cursor(CursorStyle::PointingHand)
                    .px(px(10.0))
                    .py(px(5.5))
                    .rounded(px(7.0))
                    .bg(if sel { pal.accent } else { pal.subcard_bg })
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(if sel {
                        rgb(0xFFFFFF)
                    } else {
                        pal.text_secondary
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.edit_look.clear();
                        this.edit_obfs = val.into();
                        cx.notify();
                    }))
                    .child(label)
            };

            let look_pill = |id: &'static str, val: &'static str, label: &'static str| {
                let sel = self.edit_look == val;
                div()
                    .id(id)
                    .cursor(CursorStyle::PointingHand)
                    .px(px(10.0))
                    .py(px(5.5))
                    .rounded(px(7.0))
                    .bg(if sel { pal.accent } else { pal.subcard_bg })
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(if sel {
                        rgb(0xFFFFFF)
                    } else {
                        pal.text_secondary
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.edit_look = val.into();
                        cx.notify();
                    }))
                    .child(label)
            };

            let tr_pill = |id: &'static str, val: &'static str, label: &'static str| {
                let sel = self.edit_transport == val;
                div()
                    .id(id)
                    .cursor(CursorStyle::PointingHand)
                    .px(px(10.0))
                    .py(px(5.5))
                    .rounded(px(7.0))
                    .bg(if sel { pal.accent } else { pal.subcard_bg })
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(if sel {
                        rgb(0xFFFFFF)
                    } else {
                        pal.text_secondary
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.edit_transport = val.into();
                        cx.notify();
                    }))
                    .child(label)
            };

            let path_pill = |count: usize| {
                let sel = self.edit_paths == count;
                div()
                    .id(SharedString::from(format!("edit-path-{count}")))
                    .cursor(CursorStyle::PointingHand)
                    .px(px(10.0))
                    .py(px(5.5))
                    .rounded(px(7.0))
                    .bg(if sel { pal.accent } else { pal.subcard_bg })
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(if sel {
                        rgb(0xFFFFFF)
                    } else {
                        pal.text_secondary
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.edit_paths = count;
                        cx.notify();
                    }))
                    .child(format!("{count} 路"))
            };

            Some(
                div()
                    .p(px(16.0))
                    .rounded(px(14.0))
                    .bg(pal.card_bg)
                    .border_1()
                    .border_color(pal.accent)
                    .flex()
                    .flex_col()
                    .gap(px(12.0))
                    .child(
                        div()
                            .text_size(px(14.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(pal.text_primary)
                            .child(if self.editing_node_id.is_some() {
                                "编辑节点"
                            } else {
                                "手动添加节点"
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(12.0))
                            .child(field_box("节点名称", self.edit_name.clone()))
                            .child(field_box("服务器地址（主机:端口）", self.edit_server.clone())),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(12.0))
                            .child(field_box("连接密钥", self.edit_password.clone()))
                            .child(field_box("端口跳跃范围", self.edit_port_hop.clone())),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(12.0))
                            .child(field_box(
                                if self.edit_look.is_empty() {
                                    "TLS 回落 SNI（可选）"
                                } else {
                                    "伪装覆盖域名 SNI（必填，如 www.cloudflare.com）"
                                },
                                self.edit_sni.clone(),
                            ))
                            .child(field_box("附加多路地址 also（可选）", self.edit_also.clone())),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(16.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(5.0))
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(pal.text_secondary)
                                            .child("协议伪装 / 浏览器拟态"),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_wrap()
                                            .gap(px(6.0))
                                            .child(look_pill(
                                                "look-quic",
                                                "quic",
                                                "QUIC 浏览器拟态 (Chrome)",
                                            ))
                                            .child(look_pill(
                                                "look-tls",
                                                "tls",
                                                "TLS 浏览器拟态 (Chrome)",
                                            ))
                                            .child(obfs_pill("obfs-quic", "quic", "QUIC"))
                                            .child(obfs_pill("obfs-dtls", "dtls", "DTLS"))
                                            .child(obfs_pill("obfs-tls", "tls", "TLS"))
                                            .child(obfs_pill("obfs-none", "none", "随机流")),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(pal.text_tertiary)
                                            .child("v312.25+ 服务端自动识别客户端伪装，无需手动修改服务端参数。"),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(5.0))
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(pal.text_secondary)
                                            .child("传输通道"),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_wrap()
                                            .gap(px(6.0))
                                            .child(tr_pill("tr-auto", "auto", "自动"))
                                            .child(tr_pill("tr-udp", "udp", "仅 UDP"))
                                            .child(tr_pill("tr-tcp", "tcp", "仅 TCP"))
                                            .child(tr_pill("tr-faketcp", "faketcp", "Fake-TCP"))
                                            .child(tr_pill(
                                                "tr-faketcp-auto",
                                                "faketcp-auto",
                                                "Fake-TCP 自动",
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(5.0))
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(pal.text_secondary)
                                            .child("抗量子密钥交换"),
                                    )
                                    .child(
                                        div()
                                            .id("toggle-pq-btn")
                                            .cursor(CursorStyle::PointingHand)
                                            .px(px(10.0))
                                            .py(px(5.5))
                                            .rounded(px(7.0))
                                            .bg(if self.edit_enable_pq {
                                                pal.accent
                                            } else {
                                                pal.subcard_bg
                                            })
                                            .text_size(px(12.0))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(if self.edit_enable_pq {
                                                rgb(0xFFFFFF)
                                            } else {
                                                pal.text_secondary
                                            })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.edit_enable_pq = !this.edit_enable_pq;
                                                cx.notify();
                                            }))
                                            .child(if self.edit_enable_pq {
                                                "ML-KEM-768 已开启"
                                            } else {
                                                "ML-KEM-768 已关闭"
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(5.0))
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(pal.text_secondary)
                                            .child("并发轨道"),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .gap(px(6.0))
                                            .child(path_pill(1))
                                            .child(path_pill(2))
                                            .child(path_pill(4))
                                            .child(path_pill(6))
                                            .child(path_pill(8)),
                                    ),
                            ),
                    )
                    .when(
                        self.edit_transport == "faketcp" || self.edit_transport == "faketcp-auto",
                        |el| {
                            el.child(
                                div()
                                    .px(px(11.0))
                                    .py(px(8.0))
                                    .rounded(px(8.0))
                                    .bg(pal.danger_soft)
                                    .border_1()
                                    .border_color(pal.warn)
                                    .flex()
                                    .flex_col()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(pal.warn)
                                            .child("反作弊警告：Fake-TCP 在 Windows 上需加载内核态 WinDivert 驱动，可能触发 BattlEye、Easy Anti-Cheat (EAC)、Riot Vanguard 等游戏反作弊系统拦截或风险提示；启动受保护游戏前请切回 UDP / 自动 模式。"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(pal.text_secondary)
                                            .child("部署提示：需管理员系统服务（YamabikoService）及用户自行放置于服务目录的 WinDivert.dll / WinDivert64.sys；未安装时将自动回落至 UDP / TCP-TLS。"),
                                    ),
                            )
                        },
                    )
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .gap(px(8.0))
                            .pt(px(4.0))
                            .child(
                                div()
                                    .id("editor-cancel-btn")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(14.0))
                                    .py(px(7.0))
                                    .rounded(px(8.0))
                                    .bg(pal.subcard_bg)
                                    .text_size(px(12.5))
                                    .text_color(pal.text_secondary)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.show_editor = false;
                                        this.editing_node_id = None;
                                        cx.notify();
                                    }))
                                    .child("取消"),
                            )
                            .child(
                                div()
                                    .id("editor-save-btn")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(16.0))
                                    .py(px(7.0))
                                    .rounded(px(8.0))
                                    .bg(pal.accent)
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(0xFFFFFF))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.submit_editor(cx);
                                    }))
                                    .child("保存节点"),
                            ),
                    ),
            )
        } else {
            None
        };

        // Saved Nodes List Card
        let active_id = self.snap.config.active_id.clone();
        let nodes = self.snap.config.nodes.clone();
        let is_checking_nodes = self.snap.is_checking_nodes;
        let node_probes = self.snap.node_probes.clone();

        let list_card = div()
            .p(px(16.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.text_primary)
                            .child(format!("已保存节点 ({})", nodes.len())),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("check-nodes-btn")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(8.0))
                                    .bg(pal.subcard_bg)
                                    .border_1()
                                    .border_color(pal.border)
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(pal.text_primary)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.backend.trigger_check_nodes();
                                        this.refresh_snapshot(cx);
                                    }))
                                    .child(if is_checking_nodes {
                                        "检测中…"
                                    } else {
                                        "检测延迟"
                                    }),
                            )
                            .child(
                                div()
                                    .id("open-add-node-btn")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(8.0))
                                    .bg(pal.accent_soft)
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.accent)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.open_new_editor(cx);
                                    }))
                                    .child("+ 手动添加"),
                            ),
                    ),
            )
            .child(if nodes.is_empty() {
                div()
                    .py(px(28.0))
                    .rounded(px(10.0))
                    .bg(pal.subcard_bg)
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(12.5))
                    .text_color(pal.text_tertiary)
                    .child("暂无节点，请在上方粘贴 tsubasa:// 链接或点击「+ 手动添加」")
            } else {
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .children(nodes.into_iter().enumerate().map(|(idx, node)| {
                        let is_active = node.id == active_id;
                        let probe_state = node_probes.get(&node.id).copied();
                        let n_switch = node.clone();
                        let n_share = node.share_uri();
                        let n_edit = node.clone();
                        let n_del_id = node.id.clone();

                        div()
                            .px(px(14.0))
                            .py(px(12.0))
                            .rounded(px(11.0))
                            .bg(pal.subcard_bg)
                            .border_1()
                            .border_color(if is_active { pal.accent } else { pal.border })
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(12.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(3.0))
                                    .min_w_0()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(8.0))
                                            .child(
                                                div()
                                                    .w(px(8.0))
                                                    .h(px(8.0))
                                                    .rounded_full()
                                                    .bg(if is_active {
                                                        pal.accent
                                                    } else {
                                                        pal.text_tertiary
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(14.0))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(pal.text_primary)
                                                    .child(node.name.clone()),
                                            )
                                            .when(is_active, |el| {
                                                el.child(
                                                    div()
                                                        .px(px(7.0))
                                                        .py(px(2.0))
                                                        .rounded(px(5.0))
                                                        .bg(pal.accent_soft)
                                                        .text_size(px(10.5))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(pal.accent)
                                                        .child("当前"),
                                                )
                                            })
                                            .when_some(probe_state, |el, ps| {
                                                let (bg, fg, txt) = match ps {
                                                    NodeProbeState::Ok(ms) if ms <= 180 => (
                                                        pal.ok_soft,
                                                        pal.ok,
                                                        format!("{ms} ms"),
                                                    ),
                                                    NodeProbeState::Ok(ms) => (
                                                        pal.card_bg,
                                                        pal.warn,
                                                        format!("{ms} ms"),
                                                    ),
                                                    NodeProbeState::Checking => (
                                                        pal.card_bg,
                                                        pal.text_tertiary,
                                                        "检测中…".to_string(),
                                                    ),
                                                    NodeProbeState::Unchecked => (
                                                        pal.card_bg,
                                                        pal.text_tertiary,
                                                        "未检测".to_string(),
                                                    ),
                                                    NodeProbeState::Timeout => (
                                                        pal.danger_soft,
                                                        pal.danger,
                                                        "超时".to_string(),
                                                    ),
                                                };
                                                el.child(
                                                    div()
                                                        .px(px(7.0))
                                                        .py(px(2.0))
                                                        .rounded(px(5.0))
                                                        .bg(bg)
                                                        .text_size(px(10.5))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(fg)
                                                        .child(txt),
                                                )
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(pal.text_secondary)
                                            .child(format!(
                                                "{} · {} · {} 路 · {}",
                                                node.server,
                                                node.obfs_display_name(),
                                                node.paths,
                                                node.transport.to_ascii_uppercase()
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .flex_shrink_0()
                                    .when(!is_active, |el| {
                                        el.child(
                                            div()
                                                .id(SharedString::from(format!("node-use-{idx}")))
                                                .cursor(CursorStyle::PointingHand)
                                                .px(px(11.0))
                                                .py(px(5.5))
                                                .rounded(px(7.0))
                                                .bg(pal.accent)
                                                .text_size(px(11.5))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgb(0xFFFFFF))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.backend.switch_node(n_switch.clone());
                                                    this.refresh_snapshot(cx);
                                                }))
                                                .child("切换"),
                                        )
                                    })
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("node-copy-{idx}")))
                                            .cursor(CursorStyle::PointingHand)
                                            .px(px(10.0))
                                            .py(px(5.5))
                                            .rounded(px(7.0))
                                            .bg(pal.card_bg)
                                            .border_1()
                                            .border_color(pal.border)
                                            .text_size(px(11.5))
                                            .text_color(pal.text_secondary)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    n_share.clone(),
                                                ));
                                                this.backend.show_toast("已复制节点分享链接");
                                                this.refresh_snapshot(cx);
                                            }))
                                            .child("复制"),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("node-edit-{idx}")))
                                            .cursor(CursorStyle::PointingHand)
                                            .px(px(10.0))
                                            .py(px(5.5))
                                            .rounded(px(7.0))
                                            .bg(pal.card_bg)
                                            .border_1()
                                            .border_color(pal.border)
                                            .text_size(px(11.5))
                                            .text_color(pal.text_secondary)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.open_edit_node(&n_edit, cx);
                                            }))
                                            .child("编辑"),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("node-del-{idx}")))
                                            .cursor(CursorStyle::PointingHand)
                                            .px(px(10.0))
                                            .py(px(5.5))
                                            .rounded(px(7.0))
                                            .bg(pal.danger_soft)
                                            .text_size(px(11.5))
                                            .text_color(pal.danger)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.backend.delete_node(&n_del_id);
                                                this.refresh_snapshot(cx);
                                            }))
                                            .child("删除"),
                                    ),
                            )
                    }))
            });

        div()
            .flex()
            .flex_col()
            .gap(px(14.0))
            .child(import_card)
            .children(editor_card)
            .child(list_card)
    }

    fn render_settings(&self, pal: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let cur_app = self.snap.config.look.appearance;
        let cur_line = self.snap.config.look.line;

        let app_seg = |id: &'static str, pref: AppearancePreference| {
            let active = cur_app == pref;
            div()
                .id(id)
                .cursor(CursorStyle::PointingHand)
                .px(px(13.0))
                .py(px(6.0))
                .rounded(px(7.5))
                .bg(if active { pal.accent } else { rgba(0x00000000) })
                .text_size(px(12.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(if active {
                    rgb(0xFFFFFF)
                } else {
                    pal.text_secondary
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.backend.set_appearance(pref);
                    this.refresh_snapshot(cx);
                }))
                .child(pref.title())
        };

        // Appearance + Shinkansen Theme Card
        let look_card = div()
            .p(px(16.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .flex_col()
            .gap(px(14.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(13.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.text_primary)
                                    .child("外观模式"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(pal.text_secondary)
                                    .child("选择浅色、深色或跟随系统自动切换"),
                            ),
                    )
                    .child(
                        div()
                            .p(px(3.0))
                            .rounded(px(9.5))
                            .bg(pal.subcard_bg)
                            .flex()
                            .gap(px(3.0))
                            .child(app_seg("app-sys", AppearancePreference::System))
                            .child(app_seg("app-light", AppearancePreference::Light))
                            .child(app_seg("app-dark", AppearancePreference::Dark)),
                    ),
            )
            .child(div().h(px(1.0)).w_full().bg(pal.border))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(9.0))
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.text_primary)
                            .child("新干线主题配色"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(8.0))
                            .children(ShinkansenLine::ALL.iter().map(|line| {
                                let selected = cur_line == line.id;
                                let dot_hex = if pal.dark {
                                    line.dark_hex
                                } else {
                                    line.light_hex
                                };
                                let line_id = line.id;
                                div()
                                    .id(SharedString::from(format!("line-pill-{line_id}")))
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(12.0))
                                    .py(px(7.5))
                                    .rounded_full()
                                    .bg(if selected {
                                        pal.accent_soft
                                    } else {
                                        pal.subcard_bg
                                    })
                                    .border_1()
                                    .border_color(if selected {
                                        rgb(dot_hex)
                                    } else {
                                        pal.border
                                    })
                                    .flex()
                                    .items_center()
                                    .gap(px(7.0))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.backend.set_shinkansen_line(line_id);
                                        this.refresh_snapshot(cx);
                                    }))
                                    .child(
                                        div()
                                            .w(px(9.0))
                                            .h(px(9.0))
                                            .rounded_full()
                                            .bg(rgb(dot_hex)),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .font_weight(if selected {
                                                FontWeight::SEMIBOLD
                                            } else {
                                                FontWeight::MEDIUM
                                            })
                                            .text_color(pal.text_primary)
                                            .child(format!("{} {}", line.name, line.kana)),
                                    )
                            })),
                    ),
            );

        // Rule Pack & System Service Card
        let rule_btn_label = if self.snap.is_updating_rules {
            "更新中…"
        } else {
            "立即更新"
        };
        let svc_sub = if self.snap.service_installed {
            "已就绪 · 支持一键无感切换 TUN 虚拟网卡模式"
        } else {
            "未安装 · 代理模式无需安装；启用 TUN 模式时按需授权安装"
        };

        let rules_service_card = div()
            .p(px(16.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .flex_col()
            .gap(px(13.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(13.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.text_primary)
                                    .child("分流规则库"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(pal.text_secondary)
                                    .child(format!(
                                        "版本 {} · {} 条规则 · 每 7 天自动更新",
                                        self.snap.rule_version, self.snap.rule_count
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .id("update-rules-btn")
                            .cursor(CursorStyle::PointingHand)
                            .px(px(13.0))
                            .py(px(6.5))
                            .rounded(px(8.0))
                            .bg(pal.subcard_bg)
                            .border_1()
                            .border_color(pal.border)
                            .text_size(px(12.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.text_primary)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.backend.trigger_refresh_rules();
                                this.refresh_snapshot(cx);
                            }))
                            .child(rule_btn_label),
                    ),
            )
            .child(div().h(px(1.0)).w_full().bg(pal.border))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(13.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.text_primary)
                                    .child("TUN 系统服务"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(pal.text_secondary)
                                    .child(svc_sub),
                            ),
                    )
                    .child(
                        div()
                            .id("install-service-btn")
                            .cursor(CursorStyle::PointingHand)
                            .px(px(13.0))
                            .py(px(6.5))
                            .rounded(px(8.0))
                            .bg(pal.subcard_bg)
                            .border_1()
                            .border_color(pal.border)
                            .text_size(px(12.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.text_primary)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.backend.trigger_install_service();
                                this.refresh_snapshot(cx);
                            }))
                            .child(if self.snap.service_installed {
                                "重装服务"
                            } else {
                                "安装服务"
                            }),
                    ),
            )
            .child(div().h(px(1.0)).w_full().bg(pal.border))
            .child({
                let allow_h3 = self.snap.config.allow_http3;
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(13.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.text_primary)
                                    .child("允许 HTTP/3 (QUIC)"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(pal.text_secondary)
                                    .child("关闭时在 TUN 模式下引导浏览器回落 HTTP/2 走 BBR 可靠流通道（默认关闭，推荐）"),
                            ),
                    )
                    .child(
                        div()
                            .id("toggle-allow-http3-btn")
                            .cursor(CursorStyle::PointingHand)
                            .px(px(13.0))
                            .py(px(6.5))
                            .rounded(px(8.0))
                            .bg(if allow_h3 { pal.accent } else { pal.subcard_bg })
                            .border_1()
                            .border_color(if allow_h3 { pal.accent } else { pal.border })
                            .text_size(px(12.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(if allow_h3 {
                                rgb(0xFFFFFF)
                            } else {
                                pal.text_primary
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.backend.set_allow_http3(!allow_h3);
                                this.refresh_snapshot(cx);
                            }))
                            .child(if allow_h3 { "已允许" } else { "已关闭（推荐）" }),
                    )
            });

        // Diagnostic Logs Card
        let logs = self.snap.logs.clone();
        let all_logs_str = logs.join("\n");

        let logs_card = div()
            .p(px(16.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.text_primary)
                            .child(format!("诊断日志 ({}/{})", logs.len(), self.snap.log_cap)),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("copy-logs-btn")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(11.0))
                                    .py(px(5.5))
                                    .rounded(px(7.0))
                                    .bg(pal.subcard_bg)
                                    .border_1()
                                    .border_color(pal.border)
                                    .text_size(px(11.5))
                                    .text_color(pal.text_secondary)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            all_logs_str.clone(),
                                        ));
                                        this.backend.show_toast("已复制诊断日志");
                                        this.refresh_snapshot(cx);
                                    }))
                                    .child("复制"),
                            )
                            .child(
                                div()
                                    .id("refresh-logs-btn")
                                    .cursor(CursorStyle::PointingHand)
                                    .px(px(11.0))
                                    .py(px(5.5))
                                    .rounded(px(7.0))
                                    .bg(pal.subcard_bg)
                                    .border_1()
                                    .border_color(pal.border)
                                    .text_size(px(11.5))
                                    .text_color(pal.text_secondary)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.backend.trigger_refresh_logs();
                                        this.refresh_snapshot(cx);
                                    }))
                                    .child("刷新"),
                            ),
                    ),
            )
            .child(
                div()
                    .id("logs-scroll-box")
                    .h(px(240.0))
                    .w_full()
                    .overflow_y_scroll()
                    .p(px(11.0))
                    .rounded(px(9.0))
                    .bg(pal.subcard_bg)
                    .flex()
                    .flex_col()
                    .gap(px(3.0))
                    .text_size(px(11.5))
                    .text_color(pal.text_secondary)
                    .child(if logs.is_empty() {
                        div()
                            .text_color(pal.text_tertiary)
                            .child("暂无日志（连接节点或点击「刷新」查看运行输出）")
                    } else {
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.5))
                            .children(logs.into_iter().rev().map(|line| div().child(line)))
                    }),
            );

        // License & Attribution Card
        let legal_card = div()
            .p(px(16.0))
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(
                div()
                    .text_size(px(13.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(pal.text_primary)
                    .child("许可与致谢 / License & Attribution"),
            )
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(pal.text_secondary)
                    .child(concat!(
                        "Yamabiko Windows v",
                        env!("CARGO_PKG_VERSION"),
                        " · 非官方 tsubasa 原生客户端（theslugger/yamabiko-slugger），与原作者无官方隶属关系。",
                    )),
            )
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(pal.text_secondary)
                    .child(
                        "核心协议与代码基于 PolyForm Noncommercial License 1.0.0 许可（仅限非商业用途）。",
                    ),
            )
            .child(
                div()
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(px(7.0))
                    .bg(pal.subcard_bg)
                    .text_size(px(11.0))
                    .text_color(pal.text_primary)
                    .child("Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)"),
            )
            .child(
                div()
                    .text_size(px(11.0))
                    .text_color(pal.text_tertiary)
                    .child(
                        "TUN 驱动使用官方 Wintun 0.14.1（WireGuard Prebuilt Binaries License）；中国 IP 分流规则基于 gaoyifan/china-operator-ip（MIT）。完整第三方声明见安装目录 LICENSE、NOTICE、THIRD_PARTY_NOTICES.md 与 WINTUN-LICENSE.txt。",
                    ),
            );

        div()
            .flex()
            .flex_col()
            .gap(px(14.0))
            .child(look_card)
            .child(rules_service_card)
            .child(logs_card)
            .child(legal_card)
    }
}

impl Render for YamabikoRoot {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let pal = Palette::resolve(
            self.snap.config.look.appearance,
            self.snap.config.look.line,
            window.appearance(),
        );
        self.sync_input_themes(&pal, cx);

        let body = match self.active_tab {
            NavTab::Dashboard => self.render_dashboard(&pal, cx).into_any_element(),
            NavTab::Nodes => self.render_nodes(&pal, cx).into_any_element(),
            NavTab::Settings => self.render_settings(&pal, cx).into_any_element(),
        };

        let toast = self.snap.toast.clone();

        div()
            .relative()
            .size_full()
            .bg(pal.window_bg)
            .text_color(pal.text_primary)
            .flex()
            .child(self.render_sidebar(&pal, cx))
            .child(
                div()
                    .flex_1()
                    .h_full()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .child(self.render_header(&pal, cx))
                    .child(
                        div()
                            .id("main-scroll-pane")
                            .flex_1()
                            .w_full()
                            .overflow_y_scroll()
                            .p(px(20.0))
                            .child(body),
                    ),
            )
            .when_some(toast, |el, msg| {
                el.child(
                    div()
                        .absolute()
                        .bottom(px(18.0))
                        .left(px(0.0))
                        .right(px(0.0))
                        .flex()
                        .justify_center()
                        .child(
                            div()
                                .px(px(16.0))
                                .py(px(8.0))
                                .rounded_full()
                                .bg(if pal.dark {
                                    rgb(0x2C2E38)
                                } else {
                                    rgb(0x1D1D1F)
                                })
                                .text_size(px(12.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(0xFFFFFF))
                                .child(msg),
                        ),
                )
            })
    }
}

fn fmt_rate(mbps: f64) -> String {
    if mbps >= 1.0 {
        format!("{mbps:.2} Mbps")
    } else {
        format!("{:.0} Kbps", (mbps * 1000.0).max(0.0))
    }
}

fn fmt_bytes(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let f = b as f64;
    if f >= GB {
        format!("{:.2} GB", f / GB)
    } else if f >= MB {
        format!("{:.1} MB", f / MB)
    } else if f >= KB {
        format!("{:.1} KB", f / KB)
    } else {
        format!("{b} B")
    }
}

fn fmt_uptime(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    }
}
