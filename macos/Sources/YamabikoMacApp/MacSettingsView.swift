import SwiftUI
import YamabikoShared

struct MacSettingsView: View {
    @Environment(MacAppState.self) private var state
    @Environment(\.colorScheme) private var colorScheme

    private var appVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "3.3.0"
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                appearanceCard
                proxyAndServiceCard
                diagnosticsLogsCard
                legalAttributionCard

                Text("Yamabiko v\(appVersion)")
                    .font(.footnote)
                    .foregroundStyle(.tertiary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.top, 4)
            }
            .padding(.horizontal, 20)
            .padding(.top, 14)
            .padding(.bottom, 22)
        }
        .task {
            await state.refreshLogs()
        }
    }

    private var appearanceCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("外观与新干线配色").font(.subheadline.weight(.semibold))
                Spacer()
                Picker("", selection: Binding(
                    get: { state.config.look.appearance },
                    set: { state.setAppearance($0) }
                )) {
                    ForEach(AppearancePreference.allCases, id: \.self) { m in
                        Text(m.title).tag(m)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 180)
            }

            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 3), spacing: 10) {
                ForEach(ShinkansenLine.all) { line in
                    let selected = state.config.look.line == line.id
                    let c = line.accentColor(for: colorScheme)
                    Button {
                        state.setShinkansenLine(line.id)
                    } label: {
                        HStack(spacing: 8) {
                            Circle()
                                .fill(c)
                                .frame(width: 10, height: 10)
                                .overlay(Circle().stroke(c.opacity(0.28), lineWidth: 4))
                            VStack(alignment: .leading, spacing: 1) {
                                Text(line.name).font(.subheadline.weight(.semibold)).foregroundStyle(.primary)
                                Text(line.kana).font(.caption2).foregroundStyle(.secondary)
                            }
                            Spacer(minLength: 0)
                            if selected {
                                Image(systemName: "checkmark").font(.caption.weight(.bold)).foregroundStyle(c)
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 9)
                        .background(RoundedRectangle(cornerRadius: 10).fill(selected ? c.opacity(0.14) : Color.primary.opacity(colorScheme == .dark ? 0.06 : 0.04)))
                        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(selected ? c : Color.clear, lineWidth: 1.2))
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .macCard()
    }

    private var proxyAndServiceCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("分流规则与后台服务").font(.subheadline.weight(.semibold))

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("分流规则库").font(.caption.weight(.semibold))
                    Text("\(state.ruleVersion) · \(state.ruleCount) 条网段（每 7 天自动更新）")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    Task { await state.refreshRules(silent: false) }
                } label: {
                    if state.isUpdatingRules {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("立即更新")
                    }
                }
                .buttonStyle(.bordered)
                .tint(.primary)
                .controlSize(.small)
                .disabled(state.isUpdatingRules)
            }

            Divider()

            Toggle(isOn: Binding(
                get: { state.config.allowHTTP3 },
                set: { allow in Task { await state.setAllowHTTP3(allow) } }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("允许 HTTP/3 (QUIC)").font(.caption.weight(.semibold))
                    Text("默认关闭：对 UDP:443 QUIC Initial 返回 RFC 9000 版本协商拒绝包，引导浏览器改走 BBR Streams 加速网页加载。")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            Divider()

            HStack {
                HStack(spacing: 6) {
                    let needsUpdate = state.daemonOnline && state.isHelperOutdated
                    Circle()
                        .fill(needsUpdate ? Color.orange : (state.daemonOnline ? Color.green : Color.orange))
                        .frame(width: 8, height: 8)
                    Text(
                        needsUpdate
                            ? "本地网络服务有新版本（点击更新或连接时自动升级）"
                            : (state.daemonOnline ? "本地网络服务运行正常" : "尚未安装本地网络服务（首次连接将自动授权安装）")
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
                Spacer()
                Button(state.isHelperOutdated ? "更新服务" : (state.daemonOnline ? "重装服务" : "安装服务")) {
                    Task { _ = await state.installHelperService() }
                }
                .buttonStyle(.bordered)
                .tint(.primary)
                .controlSize(.small)
            }
        }
        .macCard()
    }

    private var diagnosticsLogsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("诊断日志").font(.subheadline.weight(.semibold))
                    Text("最近 \(state.logs.count) / \(state.logCap) 条")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("复制") {
                    state.copyToClipboard(state.logs.joined(separator: "\n"), toast: "已复制 \(state.logs.count) 条日志")
                }
                .buttonStyle(.bordered)
                .tint(.primary)
                .controlSize(.small)
                .disabled(state.logs.isEmpty)

                Button("刷新") {
                    Task { await state.refreshLogs() }
                }
                .buttonStyle(.bordered)
                .tint(.primary)
                .controlSize(.small)
                .disabled(!state.daemonOnline || state.isLoadingLogs)
            }

            ScrollView {
                Text(state.logs.isEmpty ? "暂无诊断日志" : state.logs.joined(separator: "\n"))
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
            }
            .frame(height: 180)
            .background(RoundedRectangle(cornerRadius: 10).fill(Color(nsColor: .textBackgroundColor)))
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(.separator.opacity(0.5)))
        }
        .macCard()
    }

    private var legalAttributionCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("许可与致谢").font(.subheadline.weight(.semibold))

            Text("Yamabiko（theslugger/yamabiko-slugger）是基于 tsubasa 协议构建的非官方独立原生客户端，受 AFK-in-RL/yamabiko 启发，与 AFK-in-RL 无任何隶属或背书关系。")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            HStack(spacing: 6) {
                Text("许可证：")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                Link(
                    "PolyForm Noncommercial License 1.0.0",
                    destination: URL(string: "https://polyformproject.org/licenses/noncommercial/1.0.0")!
                )
                .font(.caption)
            }

            Text("Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)")
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color.primary.opacity(colorScheme == .dark ? 0.06 : 0.04)))

            HStack(spacing: 12) {
                Text("中国 IPv4 路由规则：gaoyifan/china-operator-ip (MIT)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer(minLength: 0)
                Link(
                    "THIRD_PARTY_NOTICES.md",
                    destination: URL(string: "https://github.com/theslugger/yamabiko-slugger/blob/main/THIRD_PARTY_NOTICES.md")!
                )
                .font(.caption2)
            }
        }
        .macCard()
    }
}
