import Foundation
import NetworkExtension

/// Sistem VPN yapılandırmasını (NETunnelProviderManager) yönetir.
@MainActor
final class VPNManager: ObservableObject {
    static let tunnelBundleID = "app.gecit.ios.tunnel" // GecitTunnel hedefinin paket kimliği

    @Published var status: NEVPNStatus = .invalid
    @Published var profile: Profile?
    @Published var message: String?
    @Published var connectedSince: Date?
    @Published var transport: String? // "udp" | "tls" (tünel eklentisinden)
    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?

    init() {
        Task { await load() }
        Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.pollTransport() }
        }
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
    }

    private func load() async {
        let all = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
        manager = all.first
        if let p = manager?.protocolConfiguration as? NETunnelProviderProtocol,
           let uri = p.providerConfiguration?["uri"] as? String, var prof = Profile(uri: uri) {
            if let full = p.providerConfiguration?["full"] as? Bool { prof.fullTunnel = full }
            profile = prof
        }
        refresh()
    }

    private func pollTransport() {
        guard status == .connected, let session = manager?.connection as? NETunnelProviderSession else { transport = nil; return }
        try? session.sendProviderMessage(Data("transport".utf8)) { [weak self] data in
            let t = data.map { String(decoding: $0, as: UTF8.self) }
            Task { @MainActor in self?.transport = t }
        }
    }

    private func refresh() {
        status = manager?.connection.status ?? .invalid
        connectedSince = manager?.connection.connectedDate
    }

    func importLink(_ s: String) {
        guard let p = Profile(uri: s) else { message = String(localized: "bad_link"); return }
        Task { await save(p) }
    }

    /// Hesapla girişten gelen adresi kaydeder ve bağlanır.
    func importAndConnect(_ uri: String) async {
        guard let p = Profile(uri: uri) else { message = String(localized: "bad_link"); return }
        await save(p)
        guard let m = manager else { return }
        if status == .connected || status == .connecting || status == .reasserting { m.connection.stopVPNTunnel() }
        do {
            m.isEnabled = true
            try m.connection.startVPNTunnel()
        } catch {
            message = error.localizedDescription
        }
    }

    func setFullTunnel(_ on: Bool) {
        guard var p = profile else { return }
        p.fullTunnel = on
        Task { await save(p) }
    }

    private func save(_ p: Profile) async {
        let m = manager ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Self.tunnelBundleID
        proto.serverAddress = p.host
        proto.providerConfiguration = ["uri": p.uri, "full": p.fullTunnel]
        proto.disconnectOnSleep = false
        m.protocolConfiguration = proto
        m.localizedDescription = "Geçit — \(p.name)"
        m.isEnabled = true
        do {
            try await m.saveToPreferences()
            try await m.loadFromPreferences()
            manager = m
            profile = p
            message = String(localized: "saved")
        } catch {
            message = error.localizedDescription
        }
        refresh()
    }

    func toggle() {
        guard let m = manager else { return }
        switch status {
        case .connected, .connecting, .reasserting:
            m.connection.stopVPNTunnel()
        default:
            do {
                m.isEnabled = true
                try m.connection.startVPNTunnel()
            } catch {
                message = error.localizedDescription
            }
        }
    }
}
