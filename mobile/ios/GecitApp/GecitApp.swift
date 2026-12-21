import SwiftUI

@main
struct GecitApp: App {
    @StateObject private var vpn = VPNManager()
    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(vpn)
                .onOpenURL { url in vpn.importLink(url.absoluteString) } // gecit:// bağlantıları
        }
    }
}
