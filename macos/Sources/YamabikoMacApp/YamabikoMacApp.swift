import AppKit
import SwiftUI
import YamabikoShared

enum MacSection: String, CaseIterable, Identifiable {
    case dashboard = "运行"
    case nodes = "节点"
    case settings = "设置"

    var id: String { rawValue }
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
                .frame(minWidth: 780, minHeight: 560)
        }
        .defaultSize(width: 920, height: 660)
        .windowStyle(.hiddenTitleBar)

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

    var body: some View {
        ZStack(alignment: .top) {
            NavigationSplitView {
                List(MacSection.allCases, selection: $selection) { item in
                    Label(item.rawValue, systemImage: item.icon)
                        .tag(item)
                }
                .listStyle(.sidebar)
                .navigationSplitViewColumnWidth(min: 170, ideal: 195, max: 230)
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
                .background(Color(nsColor: .windowBackgroundColor))
            }
            .tint(accent)

            if let toast = state.toastMessage {
                Text(toast)
                    .font(.subheadline.weight(.medium))
                    .padding(.horizontal, 16)
                    .padding(.vertical, 9)
                    .background(.ultraThinMaterial, in: Capsule())
                    .overlay(Capsule().strokeBorder(.white.opacity(0.22), lineWidth: 0.5))
                    .shadow(color: .black.opacity(0.15), radius: 12, y: 4)
                    .padding(.top, 14)
                    .transition(.move(edge: .top).combined(with: .opacity))
            }
        }
        .animation(.spring(response: 0.3, dampingFraction: 0.85), value: state.toastMessage)
    }

    private var sidebarStatusFooter: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(state.isConnected ? Color.green : Color.secondary.opacity(0.5))
                .frame(width: 8, height: 8)
            VStack(alignment: .leading, spacing: 1) {
                Text(state.isConnected ? "已连接 · \(state.activeMode.title)" : "未连接")
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
                Text(state.activeNode?.name ?? "未选择节点")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(.ultraThinMaterial)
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
