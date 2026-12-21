// Swift (iPhone tünel eklentisinin hızlı yolu) <-> Go sunucusu birlikte çalışma testi (macOS 26+).
// Kullanım: swift-interop <uri dosyası> <done dosyası>
import CryptoKit
import Foundation
import Network

func fail(_ m: String) -> Never {
    FileHandle.standardError.write(Data("HATA: \(m)\n".utf8))
    exit(1)
}

let args = CommandLine.arguments

// Hesapla giriş modu: swift-interop login <hedef dosyası> <done> <kod dosyası>
if args.count == 5 && args[1] == "login" {
    Task {
        do {
            let target = try String(contentsOfFile: args[2], encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
            let client = try LoginClient(target: target)
            let c = try await client.start(name: "Pixel 9 Pro")
            try c.userCode.write(toFile: args[4], atomically: true, encoding: .utf8)
            print("✓ giriş kodu alındı: \(c.userCode)")
            let uri = try await client.wait(c)
            guard let prof = Profile(uri: uri), prof.pin == client.pin else { fail("geçersiz profil") }
            print("✓ onaylandı, profil: \(prof.name)")
            try uri.write(toFile: args[3], atomically: true, encoding: .utf8)
            exit(0)
        } catch { fail("giriş: \(error)") }
    }
    DispatchQueue.main.asyncAfter(deadline: .now() + 60) { fail("zaman aşımı") }
    dispatchMain()
}

guard args.count == 3, let raw = try? String(contentsOfFile: args[1], encoding: .utf8), let p = Profile(uri: raw) else {
    fail("kullanım: swift-interop <uri> <done>")
}
let q = DispatchQueue(label: "interop")

func tlsParams() -> NWParameters {
    let tls = NWProtocolTLS.Options()
    let sec = tls.securityProtocolOptions
    sec_protocol_options_set_min_tls_protocol_version(sec, .TLSv13)
    if !p.sniIsIP { sec_protocol_options_set_tls_server_name(sec, p.sni) }
    sec_protocol_options_set_verify_block(sec, { _, trust, complete in
        let t = sec_trust_copy_ref(trust).takeRetainedValue()
        guard let chain = SecTrustCopyCertificateChain(t) as? [SecCertificate], let leaf = chain.first else { complete(false); return }
        let hex = SHA256.hash(data: SecCertificateCopyData(leaf) as Data).map { String(format: "%02x", $0) }.joined()
        complete(hex == p.pin)
    }, q)
    return NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
}

/// Bir TLS bağlantısı açar, isteği gönderir ve satır satır okur.
func open(_ request: String, onLine: @escaping (String) -> Void) -> NWConnection {
    let c = NWConnection(host: NWEndpoint.Host(p.host), port: NWEndpoint.Port(rawValue: p.port)!, using: tlsParams())
    var buf = [UInt8]()
    func recv() {
        c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, done, err in
            if let data { buf.append(contentsOf: data) }
            while let nl = buf.firstIndex(of: 10) {
                onLine(String(decoding: buf[..<nl], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
                buf.removeSubrange(...nl)
            }
            if err == nil && !done { recv() }
        }
    }
    c.stateUpdateHandler = { st in
        switch st {
        case .ready: c.send(content: Data(request.utf8), completion: .contentProcessed { _ in }); recv()
        case .failed(let e): fail("TLS: \(e)")
        default: break
        }
    }
    c.start(queue: q)
    return c
}

func ipv4Udp(_ src: String, _ dst: String, _ payload: String) -> Data {
    let body = Array(payload.utf8)
    var b = [UInt8](repeating: 0, count: 28 + body.count)
    b[0] = 0x45; b[8] = 64; b[9] = 17
    b[2] = UInt8(b.count >> 8); b[3] = UInt8(b.count & 255)
    for (i, part) in src.split(separator: ".").enumerated() { b[12 + i] = UInt8(part)! }
    for (i, part) in dst.split(separator: ".").enumerated() { b[16 + i] = UInt8(part)! }
    b[25] = UInt8(8 + body.count)
    b.replaceSubrange(28..., with: body)
    return Data(b)
}

guard let fast = makeFastPath(host: p.host, queue: q, onPackets: { pkts in
    if pkts.contains(where: { String(decoding: $0, as: UTF8.self).contains("go-reply-udp") }) {
        print("✓ Go'nun cevabı şifreli UDP'den geldi")
        try? "ok".write(toFile: args[2], atomically: true, encoding: .utf8)
        exit(0)
    }
}) else { fail("bu sistemde ML-KEM (CryptoKit, macOS/iOS 26) yok") }

var myIP: String?
var tunnel: NWConnection?
var control: NWConnection?
var udpReported = false

q.async {
    tunnel = open("GET /ws HTTP/1.1\r\nHost: \(p.sni)\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                  "Authorization: Bearer \(p.token)\r\n\r\n") { line in
        if line.hasPrefix("HTTP/") && !line.hasPrefix("HTTP/1.1 101") { fail("tünel reddedildi: \(line)") }
        if myIP == nil, line.lowercased().hasPrefix("x-tunnel-addr:") {
            myIP = String(line.split(separator: ":")[1].split(separator: "/")[0]).trimmingCharacters(in: .whitespaces)
            print("✓ TLS tüneli: \(myIP!)")
            fast.resetSession()
            control = open("GET /mesh HTTP/1.1\r\nHost: \(p.sni)\r\nAuthorization: Bearer \(p.token)\r\n" +
                           "X-Mesh-Key: \(fast.publicKeyBase64)\r\nX-Mesh-Endpoints: \r\nX-Mesh-Exit: 0\r\n" +
                           "X-Mesh-Peer: 0\r\nX-Mesh-Routes: \r\n\r\n") { l in
                guard let d = l.data(using: .utf8), let m = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
                      m["type"] as? String == "hello", let k = m["server_key"] as? String, let key = Data(base64Encoded: k),
                      let port = (m["udp_port"] as? NSNumber)?.intValue else { return }
                print("✓ kontrol kanalı: sunucu UDP anahtarı alındı")
                fast.configure(serverKey: Array(key), port: UInt16(port))
            }
        }
    }
}

let timer = DispatchSource.makeTimerSource(queue: q)
timer.schedule(deadline: .now() + 0.5, repeating: 0.5)
timer.setEventHandler {
    guard fast.active, let ip = myIP else { return }
    if !udpReported { udpReported = true; print("✓ kuantum sonrası UDP el sıkışması (X25519 + ML-KEM-768)") }
    if !fast.send([ipv4Udp(ip, "8.8.8.8", "swift-udp")]).isEmpty { fail("UDP ile gönderilemedi") }
}
timer.resume()
q.asyncAfter(deadline: .now() + 60) { fail("zaman aşımı (UDP aktif: \(fast.active))") }
dispatchMain()
