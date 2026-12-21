import Foundation

/// gecit:// bağlantı adresinden okunan profil (masaüstü ve Android ile aynı biçim).
struct Profile: Equatable {
    let name: String
    let host: String
    let port: UInt16
    let sni: String
    let pin: String
    let token: String
    var fullTunnel: Bool
    let uri: String

    init?(uri raw: String) {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let c = URLComponents(string: s), c.scheme == "gecit",
              let host = c.host, !host.isEmpty, let port = c.port, port > 0, port < 65536,
              let token = c.user, !token.isEmpty else { return nil }
        let q = Dictionary((c.queryItems ?? []).map { ($0.name, $0.value ?? "") }, uniquingKeysWith: { a, _ in a })
        let pin = (q["pin"] ?? "").lowercased()
        guard pin.count == 64, pin.allSatisfy({ "0123456789abcdef".contains($0) }) else { return nil }
        self.name = c.fragment ?? host
        self.host = host
        self.port = UInt16(port)
        self.sni = q["sni"].flatMap { $0.isEmpty ? nil : $0 } ?? host
        self.pin = pin
        self.token = token
        self.fullTunnel = q["full"] != "0"
        self.uri = s
    }

    var sniIsIP: Bool { sni.contains(":") || sni.allSatisfy { $0.isNumber || $0 == "." } }
}
