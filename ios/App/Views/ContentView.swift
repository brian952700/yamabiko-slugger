import SwiftUI
import YamabikoShared

enum AppTab: Hashable {
    case dashboard
    case nodes
    case settings
}

struct ContentView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme
    @State private var selectedTab: AppTab = .dashboard

    private var accent: Color {
        vpn.currentLine.accentColor(for: colorScheme)
    }

    var body: some View {
        ZStack(alignment: .top) {
            TabView(selection: $selectedTab) {
                DashboardView(switchToNodes: { selectedTab = .nodes })
                    .tabItem {
                        Label("运行", systemImage: "speedometer")
                    }
                    .tag(AppTab.dashboard)

                NodesView()
                    .tabItem {
                        Label("节点", systemImage: "point.3.connected.trianglepath.dotted")
                    }
                    .tag(AppTab.nodes)

                SettingsView()
                    .tabItem {
                        Label("设置", systemImage: "gearshape")
                    }
                    .tag(AppTab.settings)
            }
            .tint(accent)

            if let toast = vpn.toastMessage {
                Text(toast)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.primary)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .yamabikoGlassCapsule(interactive: false)
                    .shadow(color: .black.opacity(0.12), radius: 12, y: 4)
                    .padding(.top, 12)
                    .transition(.move(edge: .top).combined(with: .opacity))
                    .zIndex(100)
            }
        }
        .animation(.spring(response: 0.32, dampingFraction: 0.85), value: vpn.toastMessage)
    }
}
