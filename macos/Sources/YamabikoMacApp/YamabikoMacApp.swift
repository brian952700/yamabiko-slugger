import AppKit
import SwiftUI
import YamabikoShared

enum MacSection: String, CaseIterable, Identifiable {
    case dashboard = "运行"
    case nodes = "节点"
    case settings = "设置"

    var id: String { rawValue }

    var pageTitle: String {
        switch self {
        case .dashboard: return "运行看板"
        case .nodes: return "节点管理"
        case .settings: return "设置"
        }
    }

    var icon: String {
        switch self {
        case .dashboard: return "speedometer"
        case .nodes: return "point.3.connected.trianglepath.dotted"
        case .settings: return "gearshape"
        }
    }
}

@main
struct YamabikoMacApp: App {
    @State private var appState = MacAppState()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        Window("Yamabiko", id: "main") {
            MacRootView()
                .environment(appState)
                .preferredColorScheme(appState.preferredColorScheme)
                .frame(minWidth: 840, minHeight: 620)
        }
        .defaultSize(width: 960, height: 740)

        MenuBarExtra {
            MacMenuBarContent(openMainWindow: {
                openWindow(id: "main")
                NSApp.activate(ignoringOtherApps: true)
            })
            .environment(appState)
        } label: {
            Image(systemName: appState.isConnected ? "tram.fill" : "tram")
                .symbolRenderingMode(.hierarchical)
        }
    }
}

struct MacRootView: View {
    @Environment(MacAppState.self) private var state
    @Environment(\.colorScheme) private var colorScheme
    @State private var selection: MacSection = .dashboard

    private var accent: Color {
        state.currentLine.accentColor(for: colorScheme)
    }

    private var canvasColor: Color {
        colorScheme == .dark
            ? Color(nsColor: .windowBackgroundColor)
            : Color(nsColor: .underPageBackgroundColor)
    }

    var body: some View {
        ZStack(alignment: .top) {
            NavigationSplitView {
                VStack(spacing: 0) {
                    sidebarBrandHeader
                    List(MacSection.allCases, selection: $selection) { item in
                        Label(item.rawValue, systemImage: item.icon)
                            .font(.body.weight(.medium))
                            .tag(item)
                    }
                    .listStyle(.sidebar)
                }
                .navigationSplitViewColumnWidth(min: 190, ideal: 208, max: 240)
                .safeAreaInset(edge: .bottom) {
                    sidebarStatusFooter
                }
            } detail: {
                Group {
                    switch selection {
                    case .dashboard:
                        MacDashboardView(switchToNodes: { selection = .nodes })
                    case .nodes:
                        MacNodesView()
                    case .settings:
                        MacSettingsView()
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(canvasColor)
                .navigationTitle(selection.pageTitle)
                .toolbar {
                    ToolbarItem(placement: .primaryAction) {
                        Button {
                            let next: AppearancePreference
                            switch state.config.look.appearance {
                            case .system: next = (colorScheme == .dark ? .light : .dark)
                            case .light: next = .dark
                            case .dark: next = .light
                            }
                            state.setAppearance(next)
                        } label: {
                            Image(systemName: colorScheme == .dark ? "sun.max.fill" : "moon.fill")
                        }
                        .help("切换浅色与深色模式")
                    }
                }
            }
            .tint(accent)

            if let toast = state.toastMessage {
                Text(toast)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.primary)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 9)
                    .background(.ultraThinMaterial, in: Capsule())
                    .overlay(Capsule().strokeBorder(Color.primary.opacity(0.12), lineWidth: 0.5))
                    .shadow(color: .black.opacity(0.14), radius: 12, y: 4)
                    .padding(.top, 10)
                    .transition(.move(edge: .top).combined(with: .opacity))
            }
        }
        .animation(.spring(response: 0.3, dampingFraction: 0.85), value: state.toastMessage)
    }

    private var sidebarBrandHeader: some View {
        HStack(spacing: 10) {
            if let url = Bundle.main.url(forResource: "mark", withExtension: "png"),
               let nsImg = NSImage(contentsOf: url) {
                Image(nsImage: nsImg)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 24, height: 24)
            } else {
                Image(systemName: "tram.fill")
                    .font(.title3)
                    .foregroundStyle(accent)
            }
            VStack(alignment: .leading, spacing: 1) {
                Text("Yamabiko")
                    .font(.headline.weight(.bold))
                    .lineLimit(1)
                HStack(spacing: 4) {
                    Circle().fill(accent).frame(width: 6, height: 6)
                    Text(state.currentLine.name)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 16)
        .padding(.top, 8)
        .padding(.bottom, 10)
    }

    private var sidebarStatusFooter: some View {
        let rtt = state.telemetry?.stats.rttMs ?? 0
        return HStack(spacing: 9) {
            Circle()
                .fill(state.isConnected ? Color.green : Color.secondary.opacity(0.45))
                .frame(width: 8, height: 8)
                .shadow(color: state.isConnected ? Color.green.opacity(0.55) : .clear, radius: 4)

            VStack(alignment: .leading, spacing: 2) {
                Text(state.isConnected ? "已连接 · \(state.activeMode.title)" : "未连接")
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
                Text(state.activeNode?.name ?? "未选择节点")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer(minLength: 0)

            if state.isConnected && rtt > 0 {
                Text("\(Int(rtt.rounded())) ms")
                    .font(.caption2.weight(.semibold).monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color.primary.opacity(colorScheme == .dark ? 0.06 : 0.045))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.08), lineWidth: 0.5)
        )
        .padding(.horizontal, 12)
        .padding(.bottom, 12)
    }
}

struct MacMenuBarContent: View {
    @Environment(MacAppState.self) private var state
    let openMainWindow: () -> Void

    var body: some View {
        Text(state.isConnected ? "已连接 · \(state.activeNode?.name ?? "")" : "Yamabiko 未连接")
            .font(.headline)

        Button(state.isConnected ? "断开连接" : "连接") {
            Task { await state.toggleConnection() }
        }
        .disabled(state.isBusy || (!state.isConnected && state.activeNode == nil))

        Divider()

        Picker("运行模式", selection: Binding(
            get: { state.prefs.routingMode },
            set: { mode in Task { await state.switchRoutingMode(mode) } }
        )) {
            ForEach(MacRoutingMode.allCases, id: \.self) { m in
                Text(m.title).tag(m)
            }
        }

        Picker("分流策略", selection: Binding(
            get: { state.config.routingPolicy },
            set: { policy in Task { await state.switchRoutingPolicy(policy) } }
        )) {
            ForEach(RoutingPolicy.allCases, id: \.self) { p in
                Text(p.title).tag(p)
            }
        }

        if state.prefs.routingMode == .proxy {
            Toggle("系统代理", isOn: Binding(
                get: { state.systemProxyEnabled },
                set: { state.setSystemProxy(enabled: $0) }
            ))
            .disabled(!state.isConnected)
        }

        if !state.config.nodes.isEmpty {
            Menu("切换节点") {
                ForEach(state.config.nodes) { node in
                    Button {
                        state.selectNode(node)
                        if state.isConnected {
                            Task { await state.connect(node: node) }
                        }
                    } label: {
                        HStack {
                            Text(node.name)
                            if state.activeNode?.id == node.id {
                                Image(systemName: "checkmark")
                            }
                        }
                    }
                }
            }
        }

        Divider()

        Button("复制终端代理环境变量") {
            state.copyToClipboard(state.cliExportCommand, toast: "已复制终端代理命令")
        }

        Button("打开主窗口") {
            openMainWindow()
        }

        Divider()

        Button("退出 Yamabiko") {
            NSApp.terminate(nil)
        }
        .keyboardShortcut("q")
    }
}
