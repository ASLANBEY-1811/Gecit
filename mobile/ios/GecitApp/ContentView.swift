import NetworkExtension
import SwiftUI
import UIKit

private let tile = Color(red: 0.075, green: 0.541, blue: 0.502)

/// Kemer biçimli bağlantı düğmesi (masaüstü ve Android ile aynı).
struct GateShape: Shape {
    func path(in r: CGRect) -> Path {
        let s = r.width / 200
        var p = Path()
        p.move(to: CGPoint(x: 30 * s, y: 210 * s))
        p.addLine(to: CGPoint(x: 30 * s, y: 95 * s))
        p.addArc(center: CGPoint(x: 100 * s, y: 95 * s), radius: 70 * s, startAngle: .degrees(180), endAngle: .degrees(0), clockwise: false)
        p.addLine(to: CGPoint(x: 170 * s, y: 210 * s))
        return p
    }
}

struct ContentView: View {
    @EnvironmentObject var vpn: VPNManager
    @State private var link = ""
    @State private var editing = false
    @State private var spin = false
    @State private var showLogin = false

    private var label: LocalizedStringKey {
        switch vpn.status {
        case .connected: return "disconnect"
        case .connecting, .reasserting: return "connecting"
        default: return "connect"
        }
    }
    private var line: LocalizedStringKey {
        guard vpn.profile != nil else { return "no_profile" }
        switch vpn.status {
        case .connected: return "st_connected"
        case .connecting, .reasserting: return "st_connecting"
        default: return "st_disconnected"
        }
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 18) {
                Button(action: vpn.toggle) {
                    ZStack {
                        GateShape().stroke(Color.secondary.opacity(0.25), style: StrokeStyle(lineWidth: 22, lineCap: .round))
                        if vpn.status == .connected {
                            GateShape().stroke(tile, style: StrokeStyle(lineWidth: 22, lineCap: .round))
                        } else if vpn.status == .connecting || vpn.status == .reasserting {
                            GateShape().trim(from: spin ? 0.8 : 0, to: spin ? 1 : 0.2)
                                .stroke(tile, style: StrokeStyle(lineWidth: 22, lineCap: .round))
                                .onAppear { withAnimation(.linear(duration: 1.4).repeatForever(autoreverses: false)) { spin = true } }
                                .onDisappear { spin = false }
                        }
                        Text(label).font(.title3.weight(.semibold)).offset(y: 6)
                    }
                    .frame(width: 220, height: 242)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(vpn.profile == nil)
                .accessibilityLabel(Text(label))
                .padding(.top, 32)

                Text(line).foregroundStyle(.secondary)

                if vpn.status == .connected, let since = vpn.connectedSince {
                    Text(since, style: .timer).font(.title2.monospacedDigit().weight(.semibold))
                    if let t = vpn.transport {
                        Text(LocalizedStringKey(t == "udp" ? "via_udp" : "via_tls")).font(.footnote).foregroundStyle(.secondary)
                    }
                }

                if let p = vpn.profile {
                    Text(String(format: String(localized: "profile_label"), "\(p.name) (\(p.host))")).font(.footnote)
                    Toggle("full_tunnel", isOn: Binding(get: { p.fullTunnel }, set: { vpn.setFullTunnel($0) }))
                        .disabled(vpn.status != .disconnected && vpn.status != .invalid)
                        .padding(.horizontal)
                }

                if vpn.profile == nil || editing {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("paste_label").font(.subheadline).foregroundStyle(.secondary)
                        TextField("gecit://…", text: $link)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                            .textFieldStyle(.roundedBorder)
                        Button("save") { vpn.importLink(link); link = ""; editing = false }
                            .buttonStyle(.borderedProminent).tint(Color(red: 0.106, green: 0.227, blue: 0.42))
                    }.padding(.horizontal)
                } else {
                    Button("change") { editing = true }.font(.footnote)
                }
                Button("login_btn") { showLogin = true }
                    .buttonStyle(.bordered)
                if let m = vpn.message { Text(m).font(.footnote).foregroundStyle(.secondary) }
            }
            .padding()
        }
        .sheet(isPresented: $showLogin) { LoginView().environmentObject(vpn) }
    }
}

/// Hesapla giriş: e-posta + parola. Her cihazda aynı hesapla giriş yapılır, hepsi aynı ağa katılır.
struct LoginView: View {
    @EnvironmentObject var vpn: VPNManager
    @Environment(\.dismiss) private var dismiss
    @AppStorage("login_server") private var server = ""
    @AppStorage("login_email") private var email = ""
    @State private var password = ""
    @State private var signup = false
    @State private var busy = false
    @State private var error: String?
    @State private var task: Task<Void, Never>?

    private var target: String {
        let s = server.trimmingCharacters(in: .whitespaces)
        return s.isEmpty ? defaultServer : s
    }

    private var installID: String {
        if let id = UserDefaults.standard.string(forKey: "install_id") { return id }
        let id = UUID().uuidString
        UserDefaults.standard.set(id, forKey: "install_id")
        return id
    }

    var body: some View {
        NavigationView {
            Form {
                Section {
                    Picker("", selection: $signup) {
                        Text("tab_login").tag(false)
                        Text("tab_signup").tag(true)
                    }
                    .pickerStyle(.segmented)
                }
                Section(footer: Text("same_account")) {
                    TextField("email", text: $email)
                        .textContentType(.emailAddress).keyboardType(.emailAddress)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    SecureField(LocalizedStringKey(signup ? "password_new" : "password"), text: $password)
                        .textContentType(signup ? .newPassword : .password)
                }
                if defaultServer.isEmpty { // merkezi sunucu gömülüyse adres sorulmaz
                    Section(header: Text("server"), footer: Text("login_footer")) {
                        TextField("vpn.ornek.com", text: $server)
                            .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    }
                }
                if let e = error { Section { Text(e).foregroundStyle(.red) } }
                Section {
                    Button {
                        start()
                    } label: {
                        HStack {
                            Spacer()
                            if busy { ProgressView() } else { Text(LocalizedStringKey(signup ? "tab_signup" : "tab_login")).bold() }
                            Spacer()
                        }
                    }
                    .disabled(busy || email.isEmpty || password.isEmpty || target.isEmpty)
                }
            }
            .navigationTitle(Text("login_btn"))
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("cancel") { task?.cancel(); dismiss() } } }
        }
        .onDisappear { task?.cancel() }
    }

    private func start() {
        error = nil
        busy = true
        task?.cancel()
        task = Task {
            defer { busy = false }
            do {
                let client = try LoginClient(target: target)
                let uri = try await client.appLogin(email: email.trimmingCharacters(in: .whitespaces), password: password,
                                                    signup: signup, device: UIDevice.current.name, installID: installID)
                password = ""
                await vpn.importAndConnect(uri)
                dismiss()
            } catch is CancellationError {
            } catch {
                self.error = error.localizedDescription
            }
        }
    }
}
