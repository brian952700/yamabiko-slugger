import SwiftUI

@main
struct YamabikoApp: App {
    @State private var vpn = VPNManager()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environment(vpn)
                .preferredColorScheme(vpn.preferredColorScheme)
                .onChange(of: scenePhase) { _, newPhase in
                    vpn.handleScenePhase(newPhase)
                }
        }
    }
}
