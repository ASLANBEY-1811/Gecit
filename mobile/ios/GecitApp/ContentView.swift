import NetworkExtension
import SwiftUI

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
                if let m = vpn.message { Text(m).font(.footnote).foregroundStyle(.secondary) }
            }
            .padding()
        }
    }
}
