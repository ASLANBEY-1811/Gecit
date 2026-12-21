import CryptoKit
import Foundation

/// Hesapla giriş (RFC 8628 cihaz yetkilendirmesi gibi): sunucudan kod alınır, kullanıcı
/// tarayıcıda onaylar, uygulama gecit:// bağlantı adresini alır.
/// Sunucu: "vpn.ornek.com", "vpn.ornek.com:8443" ya da kendinden imzalı için "adres#parmakizi".
struct LoginCode {
    let userCode: String
    let url: URL
    let deviceCode: String
    let interval: Double
    let expires: Date
}

enum LoginError: LocalizedError, Equatable {
    case address, fingerprint, ipNeedsFingerprint, notEnabled, expired, pinMismatch, response
    case server(String)

    var errorDescription: String? {
        let tr = Locale.preferredLanguages.first?.hasPrefix("tr") ?? false
        switch self {
        case .address: return tr ? "Sunucu adresi geçersiz." : "Invalid server address."
        case .fingerprint: return tr ? "Parmak izi 64 onaltılık karakter olmalı." : "The fingerprint must be 64 hex characters."
        case .ipNeedsFingerprint: return tr ? "IP adresiyle girişte parmak izi gerekli: adres#parmakizi" : "An IP address needs the fingerprint: address#fingerprint"
        case .notEnabled: return tr ? "Bu sunucuda hesaplar açık değil." : "Accounts are not enabled on this server."
        case .expired: return tr ? "Kodun süresi doldu. Tekrar deneyin." : "The code expired. Try again."
        case .pinMismatch: return tr ? "Sertifika eşleşmiyor: bu sizin sunucunuz olmayabilir." : "Certificate mismatch: this may not be your server."
        case .response: return tr ? "Sunucudan geçersiz yanıt." : "Invalid server response."
        case .server(let m):
            // Sunucu iletileri "Türkçe / English" biçimindedir.
            let parts = m.components(separatedBy: " / ")
            return parts.count == 2 ? (tr ? parts[0] : parts[1]) : m
        }
    }
}

final class LoginClient: NSObject, URLSessionDelegate {
    let host: String
    let port: Int
    let pin: String
    private var pinFailed = false
    private lazy var session = URLSession(configuration: .ephemeral, delegate: self, delegateQueue: nil)

    init(target: String) throws {
        var s = target.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("https://") { s.removeFirst(8) }
        while s.hasSuffix("/") { s.removeLast() }
        var p = ""
        if let i = s.firstIndex(of: "#") {
            p = s[s.index(after: i)...].trimmingCharacters(in: .whitespaces).lowercased()
            s = String(s[..<i])
            guard p.count == 64, p.allSatisfy({ "0123456789abcdef".contains($0) }) else { throw LoginError.fingerprint }
        }
        var h = s, prt = 443
        if let i = s.lastIndex(of: ":"), !s.contains("]"), let n = Int(s[s.index(after: i)...]), (1...65535).contains(n) {
            h = String(s[..<i]); prt = n
        }
        guard !h.isEmpty, !h.contains(where: { "/?@ ".contains($0) }) else { throw LoginError.address }
        if p.isEmpty && Profile.isIP(h) { throw LoginError.ipNeedsFingerprint }
        host = h; port = prt; pin = p
    }

    var base: String { "https://" + (port == 443 ? host : "\(host):\(port)") }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil); return
        }
        if pin.isEmpty { completionHandler(.performDefaultHandling, nil); return } // sistem CA'ları
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let leaf = chain.first else {
            completionHandler(.cancelAuthenticationChallenge, nil); return
        }
        let hex = SHA256.hash(data: SecCertificateCopyData(leaf) as Data).map { String(format: "%02x", $0) }.joined()
        if hex == pin {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            pinFailed = true
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }

    private func post(_ path: String, _ body: [String: String]) async throws -> (Int, [String: Any]) {
        try await postAny(path, body)
    }

    private func postAny(_ path: String, _ body: [String: Any]) async throws -> (Int, [String: Any]) {
        guard let url = URL(string: base + path) else { throw LoginError.address }
        var req = URLRequest(url: url, timeoutInterval: 20)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("1", forHTTPHeaderField: "X-Gecit")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let data: Data, resp: URLResponse
        do { (data, resp) = try await session.data(for: req) } catch {
            if pinFailed { throw LoginError.pinMismatch }
            throw error
        }
        guard let http = resp as? HTTPURLResponse else { throw LoginError.response }
        guard http.statusCode != 404, (http.value(forHTTPHeaderField: "Content-Type") ?? "").hasPrefix("application/json") else {
            throw LoginError.notEnabled
        }
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        return (http.statusCode, obj)
    }

    /// Uygulamanın kendi giriş ekranı: e-posta + parola (ya da yeni hesap) ile doğrudan cihaz ekler.
    func appLogin(email: String, password: String, signup: Bool, device: String, installID: String) async throws -> String {
        let (code, m) = try await postAny("/api/v1/app/login", ["email": email, "password": password, "signup": signup,
                                                                "device": device, "install_id": installID])
        guard code == 200 else { throw LoginError.server(m["error"] as? String ?? "HTTP \(code)") }
        guard let uri = m["uri"] as? String, let p = Profile(uri: uri) else { throw LoginError.response }
        if !pin.isEmpty && p.pin != pin { throw LoginError.pinMismatch }
        return uri
    }

    func start(name: String) async throws -> LoginCode {
        let (code, m) = try await post("/api/v1/device/code", ["name": name])
        guard code == 200 else { throw LoginError.server(m["error"] as? String ?? "HTTP \(code)") }
        guard let dc = m["device_code"] as? String, let uc = m["user_code"] as? String,
              let url = URL(string: base + "/giris?kod=" + uc) else { throw LoginError.response }
        let iv = min(max((m["interval"] as? NSNumber)?.doubleValue ?? 2, 1), 10)
        let exp = (m["expires_in"] as? NSNumber)?.doubleValue ?? 600
        return LoginCode(userCode: uc, url: url, deviceCode: dc, interval: iv, expires: Date().addingTimeInterval(exp))
    }

    /// Onaylanana dek bekler; gecit:// adresini döner (iptal: CancellationError).
    func wait(_ c: LoginCode) async throws -> String {
        while Date() < c.expires {
            try await Task.sleep(nanoseconds: UInt64(c.interval * 1_000_000_000))
            let code: Int, m: [String: Any]
            do { (code, m) = try await post("/api/v1/device/token", ["device_code": c.deviceCode]) } catch {
                if let e = error as? LoginError, e == .pinMismatch || e == .notEnabled { throw e }
                if error is CancellationError { throw error }
                continue // ağ kesintisi: tekrar dene
            }
            switch code {
            case 200:
                guard let uri = m["uri"] as? String, let p = Profile(uri: uri) else { throw LoginError.response }
                if !pin.isEmpty && p.pin != pin { throw LoginError.pinMismatch }
                return uri
            case 202: continue
            default: throw LoginError.server(m["error"] as? String ?? "HTTP \(code)")
            }
        }
        throw LoginError.expired
    }
}
