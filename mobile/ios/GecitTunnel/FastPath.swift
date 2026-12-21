import CryptoKit
import Foundation
import Network

/// Sunucuya UDP hızlı yol (Go'daki vpnudp.go / Kotlin Mesh ile bayt bayt uyumlu).
/// X25519 + ML-KEM-768 hibrit el sıkışma, HKDF-SHA256, AES-256-GCM, 2048'lik tekrar penceresi.
/// ML-KEM, CryptoKit'te iOS 26 ile geldi; daha eski sürümlerde tünel TLS ile çalışır.
protocol FastPath: AnyObject {
    /// Kontrol kanalına bildirilecek statik X25519 açık anahtarı (base64).
    var publicKeyBase64: String { get }
    /// Sunucuyla şifreli UDP oturumu canlı mı?
    var active: Bool { get }
    /// Kontrol kanalının "hello" mesajı: sunucu anahtarı ve UDP portu.
    func configure(serverKey: [UInt8], port: UInt16)
    /// TLS oturumu yeniden kurulduğunda sunucu UDP oturumunu sıfırlar; yeniden el sıkış.
    func resetSession()
    /// UDP ile gönderilemeyen paketleri döner (TLS'e düşer).
    func send(_ packets: [Data]) -> [Data]
    func stop()
}

/// Mevcut cihaz ve derleyici destekliyorsa hızlı yolu oluşturur.
func makeFastPath(host: String, queue: DispatchQueue, onPackets: @escaping ([Data]) -> Void) -> FastPath? {
    #if compiler(>=6.2)
    if #available(iOS 26.0, macOS 26.0, *) {
        return ServerFastPath(host: host, queue: queue, onPackets: onPackets)
    }
    #endif
    return nil
}

#if compiler(>=6.2)

enum MeshWire {
    static let msgInit: UInt8 = 1
    static let msgResp: UInt8 = 2
    static let msgData: UInt8 = 4
    static let ekLen = 1184
    static let ctLen = 1088
    static let initLen = 1 + 4 + 32 + 48 + ekLen + 28
    static let respLen = 1 + 4 + 4 + 32 + ctLen + 16
    static let dataHdr = 13
    static let rekeyAfter: TimeInterval = 120
    static let rejectAfter: TimeInterval = 180
    static let maxCounter: UInt64 = 1 << 60
    static let protocolName = Array("gecit-mesh-v2 X25519+MLKEM768 AESGCM SHA256".utf8)
}

struct MeshCryptoError: Error { let what: String }

enum MeshCrypto {
    static func sha256(_ parts: [UInt8]...) -> [UInt8] {
        var h = SHA256()
        for p in parts { h.update(data: p) }
        return Array(h.finalize())
    }

    /// RFC 5869 HKDF-SHA256 (boş girdi anahtarı da desteklenir; Go ile aynı).
    static func hkdf(ikm: [UInt8], salt: [UInt8], info: String, len: Int) -> [UInt8] {
        let prk = Array(HMAC<SHA256>.authenticationCode(for: ikm, using: SymmetricKey(data: salt)))
        var out = [UInt8]()
        var t = [UInt8]()
        var i: UInt8 = 1
        while out.count < len {
            var m = HMAC<SHA256>(key: SymmetricKey(data: prk))
            m.update(data: t)
            m.update(data: Array(info.utf8))
            m.update(data: [i])
            t = Array(m.finalize())
            out += t
            i += 1
        }
        return Array(out.prefix(len))
    }

    /// (yeni ck, anahtar)
    static func kdf(_ ck: [UInt8], _ ikm: [UInt8]) -> ([UInt8], [UInt8]) {
        let o = hkdf(ikm: ikm, salt: ck, info: "gecit", len: 64)
        return (Array(o[0..<32]), Array(o[32..<64]))
    }

    static let zeroNonce = [UInt8](repeating: 0, count: 12)

    static func seal(_ key: [UInt8], _ plain: [UInt8], _ aad: [UInt8], nonce: [UInt8] = zeroNonce) throws -> [UInt8] {
        let box = try AES.GCM.seal(plain, using: SymmetricKey(data: key), nonce: AES.GCM.Nonce(data: nonce), authenticating: aad)
        return Array(box.ciphertext) + Array(box.tag)
    }

    static func open(_ key: SymmetricKey, _ ct: ArraySlice<UInt8>, _ aad: ArraySlice<UInt8>, nonce: [UInt8] = zeroNonce) throws -> [UInt8] {
        guard ct.count >= 16 else { throw MeshCryptoError(what: "short") }
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: ct.dropLast(16), tag: ct.suffix(16))
        return Array(try AES.GCM.open(box, using: key, authenticating: aad))
    }

    static func dh(_ priv: Curve25519.KeyAgreement.PrivateKey, _ pub: ArraySlice<UInt8>) throws -> [UInt8] {
        let pk = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: pub)
        let ss = try priv.sharedSecretFromKeyAgreement(with: pk)
        let b = ss.withUnsafeBytes { Array($0) }
        if b.allSatisfy({ $0 == 0 }) { throw MeshCryptoError(what: "low-order point") }
        return b
    }

    static func le32(_ v: UInt32) -> [UInt8] { [UInt8(v & 255), UInt8(v >> 8 & 255), UInt8(v >> 16 & 255), UInt8(v >> 24)] }
    static func readLE32(_ b: [UInt8], _ o: Int) -> UInt32 {
        UInt32(b[o]) | UInt32(b[o + 1]) << 8 | UInt32(b[o + 2]) << 16 | UInt32(b[o + 3]) << 24
    }
    static func readLE64(_ b: [UInt8], _ o: Int) -> UInt64 {
        var v: UInt64 = 0
        for i in 0..<8 { v |= UInt64(b[o + i]) << (8 * UInt64(i)) }
        return v
    }

    static func tai64n(_ now: Date) -> [UInt8] {
        let ms = UInt64(now.timeIntervalSince1970 * 1000)
        let secs = ms / 1000 + (1 << 62)
        let nanos = UInt32((ms % 1000) * 1_000_000)
        var out = [UInt8]()
        for i in (0..<8).reversed() { out.append(UInt8(secs >> (8 * UInt64(i)) & 255)) }
        for i in (0..<4).reversed() { out.append(UInt8(nanos >> (8 * UInt32(i)) & 255)) }
        return out
    }
}

@available(iOS 26.0, macOS 26.0, *)
struct PendingInit {
    let idx: UInt32
    let eph: Curve25519.KeyAgreement.PrivateKey
    let kem: MLKEM768.PrivateKey
    let ck: [UInt8]
    let h: [UInt8]
}

@available(iOS 26.0, macOS 26.0, *)
extension MeshCrypto {
    /// Mesaj 1 (başlatıcı). respPub: sunucunun statik X25519 açık anahtarı.
    static func createInit(_ stat: Curve25519.KeyAgreement.PrivateKey, respPub: [UInt8], now: Date) throws -> ([UInt8], PendingInit) {
        var ck = sha256(MeshWire.protocolName)
        var h = sha256(ck, respPub)
        let e = Curve25519.KeyAgreement.PrivateKey()
        let ePub = Array(e.publicKey.rawRepresentation)
        let idx = UInt32.random(in: 0...UInt32.max) | 1
        var msg: [UInt8] = [MeshWire.msgInit] + le32(idx) + ePub
        h = sha256(h, ePub)
        let (ck1, k1) = kdf(ck, try dh(e, respPub[...]))
        ck = ck1
        let encS = try seal(k1, Array(stat.publicKey.rawRepresentation), h)
        h = sha256(h, encS)
        msg += encS
        let kem = try MLKEM768.PrivateKey()
        let ek = Array(kem.publicKey.rawRepresentation)
        guard ek.count == MeshWire.ekLen else { throw MeshCryptoError(what: "ML-KEM key size \(ek.count)") }
        h = sha256(h, ek)
        msg += ek
        let (ck2, k2) = kdf(ck, try dh(stat, respPub[...]))
        ck = ck2
        let encT = try seal(k2, tai64n(now), h)
        h = sha256(h, encT)
        msg += encT
        guard msg.count == MeshWire.initLen else { throw MeshCryptoError(what: "init size") }
        return (msg, PendingInit(idx: idx, eph: e, kem: kem, ck: ck, h: h))
    }

    /// Mesaj 2'yi doğrular, taşıma oturumunu kurar (başlatıcı).
    static func consumeResp(_ stat: Curve25519.KeyAgreement.PrivateKey, _ p: PendingInit, _ msg: [UInt8]) throws -> TransportSession {
        guard msg.count == MeshWire.respLen, msg[0] == MeshWire.msgResp else { throw MeshCryptoError(what: "resp size") }
        let remoteIdx = readLE32(msg, 1)
        guard readLE32(msg, 5) == p.idx else { throw MeshCryptoError(what: "resp idx") }
        let ePub = msg[9..<41]
        var h = sha256(p.h, Array(ePub))
        var ck = kdf(p.ck, try dh(p.eph, ePub)).0
        let ct = msg[41..<(41 + MeshWire.ctLen)]
        h = sha256(h, Array(ct))
        let ss = try p.kem.decapsulate(ct).withUnsafeBytes { Array($0) }
        ck = kdf(ck, ss).0
        let (ck4, k4) = kdf(ck, try dh(stat, ePub))
        _ = try open(SymmetricKey(data: k4), msg[(41 + MeshWire.ctLen)...], h[...])
        let keys = hkdf(ikm: [], salt: ck4, info: "gecit transport", len: 64)
        // Başlatıcı: i->r anahtarıyla gönderir, r->i ile alır.
        return TransportSession(send: Array(keys[0..<32]), recv: Array(keys[32..<64]), localIdx: p.idx, remoteIdx: remoteIdx)
    }
}

/// RFC 6479 tarzı kayan pencere (2048) — Go/Kotlin ile aynı mantık.
struct ReplayFilter {
    private static let blocks = 2048 / 64
    private var bitmap = [UInt64](repeating: 0, count: blocks)
    private var last: UInt64 = 0
    private var started = false

    mutating func check(_ ctr: UInt64) -> Bool {
        let n = UInt64(Self.blocks)
        if !started {
            started = true; last = ctr
            bitmap[Int(ctr / 64 % n)] |= 1 << (ctr % 64)
            return true
        }
        if ctr + 2048 - 64 <= last { return false }
        if ctr > last {
            let cur = last / 64
            let diff = min(ctr / 64 - cur, n)
            if diff > 0 { for i in 1...diff { bitmap[Int((cur + i) % n)] = 0 } }
            last = ctr
        }
        let i = Int(ctr / 64 % n)
        let bit: UInt64 = 1 << (ctr % 64)
        if bitmap[i] & bit != 0 { return false }
        bitmap[i] |= bit
        return true
    }
}

final class TransportSession {
    let sendKey: SymmetricKey
    let recvKey: SymmetricKey
    let localIdx: UInt32
    let remoteIdx: UInt32
    let created = Date()
    private var counter: UInt64 = 0
    private var window = ReplayFilter()

    init(send: [UInt8], recv: [UInt8], localIdx: UInt32, remoteIdx: UInt32) {
        sendKey = SymmetricKey(data: send)
        recvKey = SymmetricKey(data: recv)
        self.localIdx = localIdx
        self.remoteIdx = remoteIdx
    }

    func expired(_ now: Date) -> Bool { now.timeIntervalSince(created) > MeshWire.rejectAfter }

    private static func nonce(_ ctr: UInt64) -> [UInt8] {
        var n = [UInt8](repeating: 0, count: 12)
        for i in 0..<8 { n[4 + i] = UInt8(ctr >> (8 * UInt64(i)) & 255) }
        return n
    }

    func encrypt(_ payload: Data) throws -> Data {
        let ctr = counter
        guard ctr < MeshWire.maxCounter else { throw MeshCryptoError(what: "counter") }
        counter += 1
        var hdr: [UInt8] = [MeshWire.msgData] + MeshCrypto.le32(remoteIdx)
        for i in 0..<8 { hdr.append(UInt8(ctr >> (8 * UInt64(i)) & 255)) }
        let box = try AES.GCM.seal(payload, using: sendKey, nonce: AES.GCM.Nonce(data: Self.nonce(ctr)), authenticating: hdr)
        var out = Data(hdr)
        out.append(box.ciphertext)
        out.append(box.tag)
        return out
    }

    /// Çözülmüş yük (keepalive için boş).
    func decrypt(_ pkt: [UInt8]) throws -> [UInt8] {
        guard pkt.count >= MeshWire.dataHdr + 16 else { throw MeshCryptoError(what: "short") }
        let ctr = MeshCrypto.readLE64(pkt, 5)
        guard ctr < MeshWire.maxCounter else { throw MeshCryptoError(what: "counter") }
        let plain = try MeshCrypto.open(recvKey, pkt[MeshWire.dataHdr...], pkt[0..<MeshWire.dataHdr], nonce: Self.nonce(ctr))
        // Pencere yalnızca doğrulanmış paketten sonra güncellenir.
        guard window.check(ctr) else { throw MeshCryptoError(what: "replay") }
        return plain
    }
}

/// Sunucuyla tek eşli UDP oturumu. Tüm durum sağlayıcının kuyruğunda değişir.
@available(iOS 26.0, macOS 26.0, *)
final class ServerFastPath: FastPath {
    private static let deadAfter: TimeInterval = 20   // bu kadar cevap yoksa TLS'e düş
    private static let keepaliveEvery: TimeInterval = 5 // sunucu 15 sn sessizlikte oturumu düşürür
    private static let initRetry: TimeInterval = 3

    private let host: String
    private let queue: DispatchQueue
    private let onPackets: ([Data]) -> Void
    private let stat = Curve25519.KeyAgreement.PrivateKey()
    private var serverKey: [UInt8]?
    private var port: UInt16 = 0
    private var conn: NWConnection?
    private var cur: TransportSession?
    private var prev: TransportSession?
    private var pending: PendingInit?
    private var lastInit = Date.distantPast
    private var lastRx = Date.distantPast
    private var lastTx = Date.distantPast
    private var timer: DispatchSourceTimer?
    private var stopped = false

    init(host: String, queue: DispatchQueue, onPackets: @escaping ([Data]) -> Void) {
        self.host = host
        self.queue = queue
        self.onPackets = onPackets
    }

    var publicKeyBase64: String { stat.publicKey.rawRepresentation.base64EncodedString() }

    var active: Bool { cur != nil && conn != nil && Date().timeIntervalSince(lastRx) < Self.deadAfter }

    func configure(serverKey key: [UInt8], port p: UInt16) {
        guard !stopped, key.count == 32, p > 0 else { return }
        if key == serverKey && p == port && conn != nil { return }
        serverKey = key
        port = p
        cur = nil; prev = nil; pending = nil
        conn?.cancel()
        let params = NWParameters.udp
        params.serviceClass = .responsiveData
        let c = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: p)!, using: params)
        conn = c
        c.stateUpdateHandler = { [weak self] st in
            guard let self, c === self.conn else { return }
            if case .ready = st { self.lastInit = .distantPast; self.tick() }
        }
        c.start(queue: queue)
        receive(c)
        if timer == nil {
            let t = DispatchSource.makeTimerSource(queue: queue)
            t.schedule(deadline: .now() + 1, repeating: 1)
            t.setEventHandler { [weak self] in self?.tick() }
            t.resume()
            timer = t
        }
    }

    func resetSession() {
        cur = nil; prev = nil; pending = nil
        lastInit = .distantPast
        tick()
    }

    func stop() {
        stopped = true
        timer?.cancel(); timer = nil
        conn?.cancel(); conn = nil
        cur = nil; prev = nil; pending = nil
    }

    func send(_ packets: [Data]) -> [Data] {
        guard active, let s = cur, let c = conn else { return packets }
        var rest = [Data]()
        c.batch {
            for p in packets {
                guard let ct = try? s.encrypt(p) else { rest.append(p); continue }
                c.send(content: ct, completion: .idempotent)
            }
        }
        lastTx = Date()
        return rest
    }

    private func tick() {
        guard !stopped, let c = conn, let key = serverKey else { return }
        let now = Date()
        if let p = prev, p.expired(now) { prev = nil }
        if let s = cur, s.expired(now) { cur = nil }
        let needKey = cur == nil || now.timeIntervalSince(lastRx) > Self.deadAfter ||
            now.timeIntervalSince(cur!.created) > MeshWire.rekeyAfter
        if needKey && now.timeIntervalSince(lastInit) > Self.initRetry {
            lastInit = now
            if let (msg, pend) = try? MeshCrypto.createInit(stat, respPub: key, now: now) {
                pending = pend
                c.send(content: Data(msg), completion: .idempotent)
            }
        }
        if active && now.timeIntervalSince(lastTx) > Self.keepaliveEvery { keepalive() }
    }

    private func keepalive() {
        guard let s = cur, let c = conn, let ct = try? s.encrypt(Data()) else { return }
        lastTx = Date()
        c.send(content: ct, completion: .idempotent)
    }

    private func receive(_ c: NWConnection) {
        c.receiveMessage { [weak self] data, _, _, err in
            guard let self, c === self.conn, !self.stopped else { return }
            if let data, !data.isEmpty { self.handle(Array(data)) }
            if err == nil { self.receive(c) }
        }
    }

    private func handle(_ b: [UInt8]) {
        switch b[0] {
        case MeshWire.msgResp:
            guard let p = pending, b.count == MeshWire.respLen, MeshCrypto.readLE32(b, 5) == p.idx,
                  let s = try? MeshCrypto.consumeResp(stat, p, b) else { return }
            pending = nil
            prev = cur
            cur = s
            lastRx = Date()
            keepalive() // sunucu oturumu ilk veri paketiyle onaylar
        case MeshWire.msgData:
            guard b.count >= MeshWire.dataHdr + 16 else { return }
            let idx = MeshCrypto.readLE32(b, 1)
            let s: TransportSession? = cur?.localIdx == idx ? cur : (prev?.localIdx == idx ? prev : nil)
            guard let s, !s.expired(Date()), let plain = try? s.decrypt(b) else { return }
            lastRx = Date()
            if !plain.isEmpty { onPackets([Data(plain)]) }
        default:
            break
        }
    }
}

#endif
