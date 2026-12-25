import SwiftUI
import UIKit
import YamabikoShared

struct SettingsView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme
    @State private var themeHaptic = 0

    private var appVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "3.3.0"
    }

    var body: some View {
        NavigationStack {
            List {
                // Routing Policy
                Section {
                    Picker("分流策略", selection: Binding(
                        get: { vpn.config.routingPolicy },
                        set: { policy in
                            themeHaptic += 1
                            Task { await vpn.setRoutingPolicy(policy) }
                        }
                    )) {
                        ForEach(RoutingPolicy.allCases, id: \.self) { policy in
                            Text(policy.title).tag(policy)
                        }
                    }
                    .pickerStyle(.segmented)
                    .disabled(vpn.isBusy)

                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("规则库版本")
                                .font(.subheadline)
                            Text("\(vpn.ruleVersion) · \(vpn.ruleCount) 条网段（每 7 天自动更新）")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button {
                            Task { await vpn.refreshRules(silent: false) }
                        } label: {
                            if vpn.isUpdatingRules {
                                ProgressView()
                            } else {
                                Text("立即更新")
                            }
                        }
                        .disabled(vpn.isUpdatingRules)
                    }

                    Toggle(isOn: Binding(
                        get: { vpn.config.allowHTTP3 },
                        set: { allow in Task { await vpn.setAllowHTTP3(allow) } }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("允许 HTTP/3 (QUIC)")
                                .font(.subheadline)
                            Text("默认关闭，引导浏览器改走 BBR Streams 加速网页加载")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .disabled(vpn.isBusy)
                } header: {
                    Text("分流策略")
                } footer: {
                    Text(vpn.config.routingPolicy.subtitle)
                }

                // Appearance & Shinkansen Theme
                Section("外观与主题") {
                    Picker("显示模式", selection: Binding(
                        get: { vpn.config.look.appearance },
                        set: { vpn.setAppearance($0) }
                    )) {
                        ForEach(AppearancePreference.allCases, id: \.self) { mode in
                            Text(mode.title).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)

                    LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                        ForEach(ShinkansenLine.all) { line in
                            let selected = vpn.config.look.line == line.id
                            let lineColor = line.accentColor(for: colorScheme)
                            Button {
                                themeHaptic += 1
                                vpn.setShinkansenLine(line.id)
                            } label: {
                                HStack(spacing: 8) {
                                    Circle()
                                        .fill(lineColor)
                                        .frame(width: 10, height: 10)
                                        .overlay(Circle().stroke(lineColor.opacity(0.28), lineWidth: 4))
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(line.name)
                                            .font(.subheadline.weight(.semibold))
                                            .foregroundStyle(.primary)
                                        Text(line.kana)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer(minLength: 0)
                                    if selected {
                                        Image(systemName: "checkmark")
                                            .font(.caption.weight(.bold))
                                            .foregroundStyle(lineColor)
                                    }
                                }
                                .padding(.horizontal, 12)
                                .padding(.vertical, 10)
                                .background(
                                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                                        .fill(selected ? lineColor.opacity(0.14) : Color(uiColor: .tertiarySystemGroupedBackground))
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                                        .strokeBorder(selected ? lineColor : Color.clear, lineWidth: 1.2)
                                )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.vertical, 4)
                }

                // Diagnostics Section (Logs fetched strictly on-demand!)
                Section("运行诊断") {
                    NavigationLink {
                        DiagnosticsLogsView()
                    } label: {
                        HStack {
                            Label("诊断日志", systemImage: "doc.text.magnifyingglass")
                            Spacer()
                            if let count = vpn.telemetry?.logCount, count > 0 {
                                Text("\(count) / \(vpn.logCap)")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                // Legal & Attribution Section
                Section("许可与致谢") {
                    Text("Yamabiko（theslugger/yamabiko-slugger）是基于 tsubasa 协议构建的非官方独立原生客户端，受 AFK-in-RL/yamabiko 启发，与 AFK-in-RL 无任何隶属或背书关系。")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    Link(
                        "PolyForm Noncommercial License 1.0.0",
                        destination: URL(string: "https://polyformproject.org/licenses/noncommercial/1.0.0")!
                    )
                    .font(.subheadline)

                    Text("Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)

                    VStack(alignment: .leading, spacing: 4) {
                        Text("中国 IPv4 路由规则：gaoyifan/china-operator-ip (MIT)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Link(
                            "第三方许可声明（THIRD_PARTY_NOTICES.md）",
                            destination: URL(string: "https://github.com/theslugger/yamabiko-slugger/blob/main/THIRD_PARTY_NOTICES.md")!
                        )
                        .font(.caption)
                    }
                }

                Section {
                    EmptyView()
                } footer: {
                    Text("Yamabiko v\(appVersion)")
                        .frame(maxWidth: .infinity, alignment: .center)
                        .font(.footnote)
                        .foregroundStyle(.tertiary)
                        .padding(.top, 8)
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("设置")
            .navigationBarTitleDisplayMode(.large)
            .sensoryFeedback(.selection, trigger: themeHaptic)
        }
    }
}

// MARK: - On-Demand Diagnostics Log Viewer

private struct DiagnosticsLogsView: View {
    @Environment(VPNManager.self) private var vpn

    var body: some View {
        Group {
            if vpn.logs.isEmpty {
                ContentUnavailableView(
                    "暂无诊断日志",
                    systemImage: "doc.text",
                    description: Text(vpn.isConnectedOrConnecting ? "点击右上角刷新获取最新运行记录。" : "连接隧道后将在此记录运行状态。")
                )
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 4) {
                            ForEach(Array(vpn.logs.enumerated()), id: \.offset) { idx, line in
                                Text(line)
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.primary)
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .id(idx)
                            }
                        }
                        .padding(14)
                    }
                    .onAppear {
                        if !vpn.logs.isEmpty {
                            proxy.scrollTo(vpn.logs.count - 1, anchor: .bottom)
                        }
                    }
                }
            }
        }
        .background(Color(uiColor: .systemGroupedBackground))
        .navigationTitle("诊断日志")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    if !vpn.logs.isEmpty {
                        UIPasteboard.general.string = vpn.logs.joined(separator: "\n")
                        vpn.showToast("已复制 \(vpn.logs.count) 条日志")
                    }
                } label: {
                    Image(systemName: "doc.on.doc")
                }
                .disabled(vpn.logs.isEmpty)

                Button {
                    Task { await vpn.refreshLogs() }
                } label: {
                    if vpn.isLoadingLogs {
                        ProgressView()
                    } else {
                        Image(systemName: "arrow.clockwise")
                    }
                }
                .disabled(!vpn.isConnectedOrConnecting || vpn.isLoadingLogs)
            }
        }
        .task {
            await vpn.refreshLogs()
        }
    }
}
