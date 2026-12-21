import CryptoKit
import Network
import NetworkExtension

/// Geçit protokolü (Go sunucusuyla birebir):
/// TLS 1.3 + sertifika parmak izi → HTTP yükseltmesi (Authorization: Bearer) →
/// [2 bayt uzunluk][IPv4 paketi] çerçeveleri; uzunluk 0 = keepalive.
/// iOS 26+: kontrol kanalı (/mesh) sunucunun UDP anahtarını bildirir; paketler kuantum sonrası
/// şifreli UDP hızlı yoldan gider, UDP engelliyse TLS tüneline kendiliğinden düşer.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let queue = DispatchQueue(label: "app.gecit.tunnel")
    private var profile: Profile!
    private var conn: NWConnection?
    private var buf = [UInt8]()
    private var headersDone = false
    private var settingsApplied = false
    private var readingPackets = false
    private var stopped = false
    private var backoff: Double = 1
    private var keepalive: DispatchSourceTimer?
    private var pendingStart: ((Error?) -> Void)?
    private var fast: FastPath?
    private var control: NWConnection?
    private var controlBuf = [UInt8]()
    private var controlBackoff: Double = 1

    enum TunnelError: LocalizedError {
        case badConfig, rejected, pinMismatch, badResponse
        var errorDescription: String? {
            switch self {
            case .badConfig: return "Invalid profile"
            case .rejected: return "The server rejected this device / Sunucu bu cihazı reddetti"
            case .pinMismatch: return "Certificate mismatch / Sertifika eşleşmiyor"
            case .badResponse: return "Unexpected server response"
            }
        }
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let uri = proto.providerConfiguration?["uri"] as? String,
              var p = Profile(uri: uri) else {
            completionHandler(TunnelError.badConfig); return
        }
        if let full = proto.providerConfiguration?["full"] as? Bool { p.fullTunnel = full }
        profile = p
        pendingStart = completionHandler
        fast = makeFastPath(host: p.host, queue: queue) { [weak self] pkts in
            guard let self, self.settingsApplied else { return }
            self.packetFlow.writePackets(pkts, withProtocols: Array(repeating: NSNumber(value: AF_INET), count: pkts.count))
        }
        queue.async { self.connect() }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async {
            self.stopped = true
            self.keepalive?.cancel()
            self.conn?.cancel()
            self.control?.cancel()
            self.fast?.stop()
            completionHandler()
        }
    }

    // MARK: bağlantı

    private func connect() {
        guard !stopped else { return }
        buf.removeAll(); headersDone = false
        var pinFailed = false
        let params = Self.tlsParams(profile, queue: queue) { pinFailed = true }
        let c = NWConnection(host: NWEndpoint.Host(profile.host), port: NWEndpoint.Port(rawValue: profile.port)!, using: params)
        conn = c
        c.stateUpdateHandler = { [weak self] state in
            guard let self, c === self.conn else { return }
            switch state {
            case .ready: self.sendUpgrade(c)
            case .failed(let e): self.connectionLost(pinFailed ? TunnelError.pinMismatch : e)
            case .waiting(let e): if pinFailed { self.connectionLost(TunnelError.pinMismatch) } else { _ = e }
            default: break
            }
        }
        c.start(queue: queue)
    }

    /// TLS 1.3 + sertifika parmak izi doğrulaması (tünel ve kontrol kanalı için ortak).
    private static func tlsParams(_ profile: Profile, queue: DispatchQueue, onPinFail: @escaping () -> Void) -> NWParameters {
        let tls = NWProtocolTLS.Options()
        let sec = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(sec, .TLSv13)
        if !profile.sniIsIP { sec_protocol_options_set_tls_server_name(sec, profile.sni) }
        sec_protocol_options_add_tls_application_protocol(sec, "http/1.1")
        let pin = profile.pin
        sec_protocol_options_set_verify_block(sec, { _, trust, complete in
            let t = sec_trust_copy_ref(trust).takeRetainedValue()
            if pin.isEmpty {
                // Gerçek CA sertifikası (Let's Encrypt vb.): sistem doğrulaması + ad denetimi.
                SecTrustSetPolicies(t, SecPolicyCreateSSL(true, profile.sni as CFString))
                var err: CFError?
                complete(SecTrustEvaluateWithError(t, &err))
                return
            }
            guard let chain = SecTrustCopyCertificateChain(t) as? [SecCertificate], let leaf = chain.first else {
                complete(false); return
            }
            let der = SecCertificateCopyData(leaf) as Data
            let hex = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
            if hex != pin { onPinFail() }
            complete(hex == pin)
        }, queue)
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.enableKeepalive = true
        return NWParameters(tls: tls, tcp: tcp)
    }

    private func sendUpgrade(_ c: NWConnection) {
        let req = "GET /ws HTTP/1.1\r\nHost: \(profile.sni)\r\nUser-Agent: Mozilla/5.0\r\nUpgrade: websocket\r\n" +
            "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer \(profile.token)\r\n\r\n"
        c.send(content: req.data(using: .utf8), completion: .contentProcessed { [weak self] e in
            if let e { self?.connectionLost(e) } else { self?.receive(c) }
        })
    }

    private func receive(_ c: NWConnection) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { [weak self] data, _, done, err in
            guard let self, c === self.conn else { return }
            if let data { self.buf.append(contentsOf: data) }
            if let err { self.connectionLost(err); return }
            if !self.headersDone {
                guard self.parseHeaders() else {
                    if done { self.connectionLost(TunnelError.badResponse) } else { self.receive(c) }
                    return
                }
            }
            self.drainFrames()
            if done { self.connectionLost(TunnelError.badResponse); return }
            self.receive(c)
        }
    }

    /// true: başlıklar tamamlandı (veya hata işlendi)
    private func parseHeaders() -> Bool {
        let end: [UInt8] = [13, 10, 13, 10]
        guard buf.count >= 4, let idx = (0...(buf.count - 4)).first(where: { Array(buf[$0..<$0 + 4]) == end }) else {
            if buf.count > 16384 { connectionLost(TunnelError.badResponse) }
            return false
        }
        let text = String(decoding: buf[0..<idx], as: UTF8.self)
        buf.removeFirst(idx + 4)
        headersDone = true
        var lines = text.components(separatedBy: "\r\n")
        let status = lines.removeFirst()
        guard status.hasPrefix("HTTP/1.1 101") else { fatal(TunnelError.rejected); return true }
        var h = [String: String]()
        for l in lines { if let i = l.firstIndex(of: ":") { h[l[..<i].lowercased()] = l[l.index(after: i)...].trimmingCharacters(in: .whitespaces) } }
        guard let addr = h["x-tunnel-addr"], let slash = addr.firstIndex(of: "/"), let bits = Int(addr[addr.index(after: slash)...]) else {
            fatal(TunnelError.badResponse); return true
        }
        let ip = String(addr[..<slash])
        let mtu = Int(h["x-tunnel-mtu"] ?? "").flatMap { (576...9000).contains($0) ? $0 : nil } ?? 1400
        let routes: [(String, Int)] = (h["x-tunnel-routes"] ?? "").split(separator: ",").compactMap {
            let p = $0.trimmingCharacters(in: .whitespaces).split(separator: "/")
            guard p.count == 2, let b = Int(p[1]) else { return nil }
            return (String(p[0]), b)
        }
        let domain = h["x-tunnel-domain"]?.lowercased()
        connected(ip: ip, bits: bits, mtu: mtu, dns: h["x-tunnel-dns"], domain: domain, routes: routes)
        return true
    }

    private static func mask(_ bits: Int) -> String {
        let m: UInt32 = bits == 0 ? 0 : ~UInt32(0) << (32 - UInt32(bits))
        return "\(m >> 24 & 255).\(m >> 16 & 255).\(m >> 8 & 255).\(m & 255)"
    }

    private func connected(ip: String, bits: Int, mtu: Int, dns: String?, domain: String?, routes: [(String, Int)]) {
        backoff = 1
        startKeepalive()
        fast?.resetSession() // sunucu TLS yeniden bağlanınca UDP oturumunu sıfırlar
        if fast != nil && control == nil { startControl() }
        if settingsApplied { reasserting = false; return }
        let s = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: profile.host)
        let v4 = NEIPv4Settings(addresses: [ip], subnetMasks: [Self.mask(bits)])
        var inc = routes.map { NEIPv4Route(destinationAddress: $0.0, subnetMask: Self.mask($0.1)) }
        if profile.fullTunnel { inc.append(.default()) }
        v4.includedRoutes = inc
        s.ipv4Settings = v4
        if profile.fullTunnel {
            // IPv6 sızıntısını önle: tüm IPv6 trafiğini tünele alıp düşür.
            let v6 = NEIPv6Settings(addresses: ["fd67:6563:6974::2"], networkPrefixLengths: [64])
            v6.includedRoutes = [.default()]
            s.ipv6Settings = v6
        }
        // DNS: tam tünelde tüm sorgular; değilse yalnızca MagicDNS adları (ör. ev-pc.gecit).
        if let dns, !dns.isEmpty, profile.fullTunnel || domain != nil {
            let d = NEDNSSettings(servers: [dns])
            if profile.fullTunnel {
                d.matchDomains = [""]
            } else if let domain {
                d.matchDomains = [domain]
            }
            if let domain { d.searchDomains = [domain] }
            s.dnsSettings = d
        }
        s.mtu = NSNumber(value: mtu)
        setTunnelNetworkSettings(s) { [weak self] err in
            guard let self else { return }
            self.queue.async {
                if let err { self.fatal(err); return }
                self.settingsApplied = true
                self.pendingStart?(nil); self.pendingStart = nil
                if !self.readingPackets { self.readingPackets = true; self.readPackets() }
            }
        }
    }

    private func drainFrames() {
        var out = [Data]()
        var off = 0
        while buf.count - off >= 2 {
            let n = Int(buf[off]) << 8 | Int(buf[off + 1])
            guard buf.count - off - 2 >= n else { break }
            if n > 0 { out.append(Data(buf[(off + 2)..<(off + 2 + n)])) }
            off += 2 + n
        }
        if off > 0 { buf.removeFirst(off) }
        if !out.isEmpty && settingsApplied {
            packetFlow.writePackets(out, withProtocols: Array(repeating: NSNumber(value: AF_INET), count: out.count))
        }
    }

    private func readPackets() {
        packetFlow.readPackets { [weak self] packets, protos in
            guard let self else { return }
            self.queue.async {
                var v4 = [Data]()
                for (p, proto) in zip(packets, protos) where proto.int32Value == AF_INET && p.count <= 65535 { v4.append(p) }
                if let f = self.fast, !v4.isEmpty { v4 = f.send(v4) } // önce UDP hızlı yol
                if let c = self.conn, self.headersDone {
                    var frame = Data()
                    for p in v4 {
                        frame.append(UInt8(p.count >> 8)); frame.append(UInt8(p.count & 255)); frame.append(p)
                    }
                    if !frame.isEmpty { c.send(content: frame, completion: .idempotent) }
                }
                if !self.stopped { self.readPackets() }
            }
        }
    }

    private func startKeepalive() {
        keepalive?.cancel()
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 20, repeating: 20)
        t.setEventHandler { [weak self] in self?.conn?.send(content: Data([0, 0]), completion: .idempotent) }
        t.resume()
        keepalive = t
    }

    // MARK: kontrol kanalı (UDP anahtarı)

    private func startControl() {
        guard !stopped, let f = fast else { return }
        controlBuf.removeAll()
        let c = NWConnection(host: NWEndpoint.Host(profile.host), port: NWEndpoint.Port(rawValue: profile.port)!,
                             using: Self.tlsParams(profile, queue: queue) {})
        control = c
        c.stateUpdateHandler = { [weak self] st in
            guard let self, c === self.control else { return }
            switch st {
            case .ready:
                let req = "GET /mesh HTTP/1.1\r\nHost: \(self.profile.sni)\r\nUser-Agent: Mozilla/5.0\r\n" +
                    "Authorization: Bearer \(self.profile.token)\r\nX-Mesh-Key: \(f.publicKeyBase64)\r\n" +
                    "X-Mesh-Endpoints: \r\nX-Mesh-Exit: 0\r\nX-Mesh-Peer: 0\r\nX-Mesh-Routes: \r\n\r\n"
                c.send(content: req.data(using: .utf8), completion: .contentProcessed { _ in })
                self.receiveControl(c, headers: true)
            case .failed, .cancelled:
                self.controlLost(c)
            default: break
            }
        }
        c.start(queue: queue)
    }

    private func receiveControl(_ c: NWConnection, headers: Bool) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { [weak self] data, _, done, err in
            guard let self, c === self.control else { return }
            if let data { self.controlBuf.append(contentsOf: data) }
            var inHeaders = headers
            while let nl = self.controlBuf.firstIndex(of: 10) {
                let line = String(decoding: self.controlBuf[..<nl], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                self.controlBuf.removeSubrange(...nl)
                if inHeaders {
                    if line.hasPrefix("HTTP/") && !line.hasPrefix("HTTP/1.1 200") { c.cancel(); return }
                    if line.isEmpty { inHeaders = false; self.controlBackoff = 1 }
                    continue
                }
                self.controlMessage(line)
            }
            if self.controlBuf.count > 4 << 20 { c.cancel(); return }
            if err != nil || done { c.cancel(); return }
            self.receiveControl(c, headers: inHeaders)
        }
    }

    private func controlMessage(_ line: String) {
        guard let d = line.data(using: .utf8),
              let m = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
              m["type"] as? String == "hello" else { return }
        guard let k = m["server_key"] as? String, let key = Data(base64Encoded: k), key.count == 32,
              let port = (m["udp_port"] as? NSNumber)?.intValue, (1...65535).contains(port) else { return }
        fast?.configure(serverKey: Array(key), port: UInt16(port))
    }

    private func controlLost(_ c: NWConnection) {
        guard c === control else { return }
        control = nil
        guard !stopped else { return }
        let wait = controlBackoff
        controlBackoff = min(controlBackoff * 2, 30)
        queue.asyncAfter(deadline: .now() + wait) { [weak self] in
            guard let self, self.control == nil else { return }
            self.startControl()
        }
    }

    /// Uygulamaya taşıma yolunu bildirir: "udp" ya da "tls".
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        queue.async { completionHandler?(Data((self.fast?.active == true ? "udp" : "tls").utf8)) }
    }

    // MARK: hatalar

    private func fatal(_ e: Error) {
        stopped = true
        conn?.cancel()
        control?.cancel()
        fast?.stop()
        if let s = pendingStart { s(e); pendingStart = nil } else { cancelTunnelWithError(e) }
    }

    private func connectionLost(_ e: Error) {
        if case TunnelError.pinMismatch = e { fatal(e); return }
        guard !stopped else { return }
        conn?.cancel(); conn = nil
        keepalive?.cancel()
        if !settingsApplied && backoff > 16 { fatal(e); return } // ilk bağlantı hiç kurulamadı
        if settingsApplied { reasserting = true }
        let wait = backoff
        backoff = min(backoff * 2, 30)
        queue.asyncAfter(deadline: .now() + wait) { [weak self] in self?.connect() }
    }
}
