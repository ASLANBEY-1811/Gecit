package app.gecit.proto

// Geçit mesh motoru (Android/JVM) — Go'daki mesh_client.go ile aynı protokol ve mantık:
//  * sunucu: UDP hızlı yol (özel eş, her zaman başlatan)
//  * eşler: doğrudan P2P (NAT delme), statik anahtarı küçük olan başlatır
//  * doğrudan olmazsa en yakın bölgesel aktarıcı (uçtan uca şifreli), bulununca doğrudan yola geçilir
//  * o da yoksa çağıran TLS tüneline düşer (sunucu aktarır)

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.SocketException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class Mesh(
    private val socket: DatagramSocket,
    val static: MeshCrypto.KeyPair,
    private val selfIp: Int,
    private val subnet: Prefix,
    private val server: InetAddress,
    val peerMode: Boolean,
    private val onPacket: (ByteArray) -> Unit,
) {
    companion object {
        const val MSG_PING: Byte = 5
        const val MSG_PONG: Byte = 6
        const val MSG_PUNCH: Byte = 7
        const val PEER_DEAD_MS = 30_000L
        const val SERVER_DEAD_MS = 20_000L
        const val PEER_KEEPALIVE_MS = 10_000L
        const val SERVER_KEEPALIVE_MS = 5_000L
        const val INIT_RETRY_MS = 3_000L
        const val PUNCH_MS = 2_000L
        const val MSG_RELAY_REG: Byte = 8
        const val MSG_RELAY_ACK: Byte = 9
        const val MSG_RELAY_SEND: Byte = 10
        const val MSG_RELAY_RECV: Byte = 11
        const val RELAY_DEAD_MS = 45_000L
        const val RELAY_REG_MS = 15_000L
        const val UPGRADE_MS = 10_000L
        const val DIRECT_PREFER_MS = 5_000L
        private val RELAY_PREFIX = byteArrayOf(0xfd.toByte(), 0x67, 0x65, 0x63, 0x69, 0x74, 0x72, 0x65)

        /** Aktarıcı yolu için eşe özel sanal adres (gerçek ağda kullanılmaz). */
        fun relayEP(pub: ByteArray): InetSocketAddress =
            InetSocketAddress(InetAddress.getByAddress(RELAY_PREFIX + pub.copyOfRange(0, 8)), 1)

        fun isRelayEP(a: InetSocketAddress?): Boolean {
            val x = a?.address as? Inet6Address ?: return false
            return x.address.copyOfRange(0, 8).contentEquals(RELAY_PREFIX)
        }
    }

    class Relay(val name: String, val addr: InetSocketAddress, val exp: Long, val token: ByteArray) {
        @Volatile var lastReg = 0L
        @Volatile var lastAck = 0L
        @Volatile var rttMs = 0.0
        fun alive(now: Long) = lastAck != 0L && now - lastAck < RELAY_DEAD_MS
    }

    class Peer(val name: String, val ip: Int, val pub: ByteArray, val initiator: Boolean, val isServer: Boolean) {
        val lock = Any()
        @Volatile var candidates: List<InetSocketAddress> = emptyList()
        @Volatile var endpoint: InetSocketAddress? = null
        @Volatile var cur: MeshCrypto.Session? = null
        @Volatile var prev: MeshCrypto.Session? = null
        @Volatile var next: MeshCrypto.Session? = null
        @Volatile var pending: MeshCrypto.Pending? = null
        @Volatile var lastInit = 0L
        @Volatile var lastPunch = 0L
        @Volatile var lastTs: ByteArray? = null
        @Volatile var lastRx = 0L
        @Volatile var lastTx = 0L
        @Volatile var rttMs = 0L
        @Volatile var lastDirectRx = 0L
        @Volatile var lastUpgrade = 0L
        fun direct(now: Long): Boolean {
            val c = cur ?: return false
            val dead = if (isServer) SERVER_DEAD_MS else PEER_DEAD_MS
            return endpoint != null && now - lastRx < dead && !c.expired(now)
        }
    }

    private class Ref(val peer: Peer, val s: MeshCrypto.Session)

    private val peers = ConcurrentHashMap<Int, Peer>()
    private val byKey = ConcurrentHashMap<String, Peer>()
    private val idx = ConcurrentHashMap<Int, Ref>()
    private val pendIdx = ConcurrentHashMap<Int, Peer>()
    @Volatile var serverPeer: Peer? = null
        private set
    @Volatile private var srvUdp: InetSocketAddress? = null
    @Volatile private var nodeId: ByteArray? = null
    @Volatile private var pingKey: ByteArray? = null
    @Volatile var publicEndpoint: String? = null
        private set
    val filter = PacketFilter()
    @Volatile private var relays: List<Relay> = emptyList()
    @Volatile var home: Relay? = null
        private set
    @Volatile private var running = true
    private val sendLock = Any()
    private var initWindow = 0L
    private var initCount = 0

    private fun b64(b: ByteArray) = Base64.getEncoder().encodeToString(b)

    fun start() {
        Thread({ recvLoop() }, "gecit-mesh-rx").apply { isDaemon = true; start() }
        Thread({
            var lastPing = 0L
            while (running) {
                val now = System.currentTimeMillis()
                try {
                    if (now - lastPing > 15_000) { ping(); lastPing = now }
                    tickRelays(now, false)
                    for (p in peers.values) tick(p, now)
                } catch (_: Exception) {}
                try { Thread.sleep(500) } catch (_: InterruptedException) { break }
            }
        }, "gecit-mesh-tick").apply { isDaemon = true; start() }
    }

    fun close() { running = false; socket.close() }

    /** Sunucuya bildirilecek yerel UDP adresleri. */
    fun localEndpoints(): List<String> {
        val port = socket.localPort
        val out = ArrayList<String>()
        try {
            for (ni in NetworkInterface.getNetworkInterfaces()) {
                if (!ni.isUp || ni.isLoopback) continue
                for (a in ni.inetAddresses) {
                    if (a !is Inet4Address || a.isLinkLocalAddress) continue
                    val v = Ip.at(a.address, 0)
                    if (v == selfIp || subnet.contains(v)) continue
                    out.add("${a.hostAddress}:$port")
                }
            }
        } catch (_: Exception) {}
        return out
    }

    private fun raw(b: ByteArray, to: InetSocketAddress) {
        if (isRelayEP(to)) return
        try { synchronized(sendLock) { socket.send(DatagramPacket(b, b.size, to)) } } catch (_: Exception) {}
    }

    /** Gerçek adrese ya da (sanal adresse) en yakın aktarıcı üzerinden gönderir. */
    private fun rawP(b: ByteArray, to: InetSocketAddress, pub: ByteArray): Boolean {
        if (!isRelayEP(to)) { raw(b, to); return true }
        val h = home ?: return false
        if (b.size + 33 > 4096) return false
        val out = ByteArray(33 + b.size)
        out[0] = MSG_RELAY_SEND
        pub.copyInto(out, 1)
        b.copyInto(out, 33)
        raw(out, h.addr)
        return true
    }

    // ---- aktarıcılar ----

    private fun setRelays(list: List<Any?>) {
        Thread {
            val old = relays.associateBy { it.name }
            val out = ArrayList<Relay>()
            for (e in list) {
                val o = e.obj()
                val name = o["name"].str() ?: continue
                val tok = o["token"].str()?.let { hex(it) } ?: continue
                val exp = (o["exp"] as? Double)?.toLong() ?: continue
                val addr = o["addr"].str() ?: continue
                val host = addr.substringBeforeLast(':')
                val port = addr.substringAfterLast(':').toIntOrNull() ?: continue
                val ia = runCatching { InetAddress.getAllByName(host).firstOrNull { it is Inet4Address } }.getOrNull() ?: continue
                if (tok.size != 16) continue
                val r = Relay(name, InetSocketAddress(ia, port), exp, tok)
                old[name]?.takeIf { it.addr == r.addr }?.let { r.lastReg = it.lastReg; r.lastAck = it.lastAck; r.rttMs = it.rttMs }
                out.add(r)
            }
            relays = out
            tickRelays(System.currentTimeMillis(), true)
        }.apply { isDaemon = true; start() }
    }

    private fun tickRelays(now: Long, force: Boolean) {
        val l = relays
        if (l.isEmpty()) { home = null; return }
        var best: Relay? = null
        for (r in l) {
            val every = if (r.alive(now)) RELAY_REG_MS else 3_000L
            if (force || now - r.lastReg >= every) {
                r.lastReg = now
                val b = ByteBuffer.allocate(1 + 32 + 8 + 16 + 8)
                b.put(MSG_RELAY_REG).put(static.pub).putLong(r.exp).put(r.token).putLong(System.nanoTime())
                raw(b.array(), r.addr)
            }
            if (r.alive(now) && (best == null || r.rttMs < best.rttMs)) best = r
        }
        home = best
    }

    private fun relayByAddr(a: InetSocketAddress): Relay? = relays.firstOrNull { it.addr == a }

    private fun handleRelayAck(b: ByteArray, n: Int, src: InetSocketAddress) {
        val r = relayByAddr(src) ?: return
        if (n != 9) return
        val rtt = (System.nanoTime() - ByteBuffer.wrap(b, 1, 8).long) / 1e6
        if (rtt < 0 || rtt > 10_000) return
        r.lastAck = System.currentTimeMillis()
        r.rttMs = if (r.rttMs == 0.0) rtt else (r.rttMs * 3 + rtt) / 4
    }

    private fun handleRelayed(b: ByteArray, n: Int, src: InetSocketAddress) {
        if (n < 34 || relayByAddr(src) == null) return
        val p = byKey[b64(b.copyOfRange(1, 33))] ?: return
        if (p.isServer) return
        val inner = b.copyOfRange(33, n)
        val v = relayEP(p.pub)
        when (inner[0]) {
            MeshCrypto.MSG_DATA -> handleData(inner, inner.size, v)
            MeshCrypto.MSG_INIT -> handleInit(inner, v)
            MeshCrypto.MSG_RESP -> handleResp(inner, v)
        }
    }

    /** Dolaşım kuralı + doğrudan yol önceliği (p.lock altında). */
    private fun setEndpoint(p: Peer, src: InetSocketAddress, now: Long) {
        if (!isRelayEP(src)) { p.endpoint = src; p.lastDirectRx = now; return }
        val e = p.endpoint
        if (e != null && !isRelayEP(e) && now - p.lastDirectRx < DIRECT_PREFER_MS) return
        p.endpoint = src
    }

    // ---- kontrol kanalından gelenler ----

    fun onHello(h: Map<String, Any?>) {
        val id = h["id"].str()?.let { hex(it) } ?: return
        val pk = h["ping_key"].str()?.let { hex(it) } ?: return
        val port = (h["udp_port"] as? Double)?.toInt() ?: return
        if (id.size != 16 || pk.size != 32 || port !in 1..65535) return
        nodeId = id; pingKey = pk
        val udp = InetSocketAddress(server, port)
        srvUdp = udp
        ping()
        val key = h["server_key"].str()?.let { runCatching { Base64.getDecoder().decode(it) }.getOrNull() } ?: return
        (h["relays"] as? List<*>)?.let { setRelays(it) }
        val gw = Ip.parse(h["gateway"].str()) ?: return
        if (key.size != 32) return
        val old = serverPeer
        if (old != null && old.pub.contentEquals(key)) { old.candidates = listOf(udp); return }
        old?.let { removePeer(it) }
        val sp = Peer("sunucu", gw, key, initiator = true, isServer = true)
        sp.candidates = listOf(udp)
        peers[gw] = sp
        byKey[b64(key)] = sp
        serverPeer = sp
    }

    fun onPeers(msg: Map<String, Any?>) {
        val aclJson = msg["acl"]
        filter.acl = if (aclJson is Map<*, *>) runCatching { Acl(aclJson.obj()) }.getOrNull() else null
        (msg["relays"] as? List<*>)?.let { setRelays(it) }
        if (!peerMode) return
        val seen = HashSet<Int>()
        for (e in msg["peers"].list()) {
            val o = e.obj()
            val ip = Ip.parse(o["ip"].str()) ?: continue
            val pub = o["key"].str()?.let { runCatching { Base64.getDecoder().decode(it) }.getOrNull() } ?: continue
            if (ip == selfIp || pub.size != 32 || pub.contentEquals(static.pub) || ip == serverPeer?.ip) continue
            val cands = o["endpoints"].list().mapNotNull { ep -> parseEp(ep.str()) }.filter { !subnet.contains(Ip.at(it.address.address, 0)) }
            seen.add(ip)
            var p = peers[ip]
            if (p != null && !p.pub.contentEquals(pub)) { removePeer(p); p = null }
            if (p == null) {
                p = Peer(o["name"].str() ?: "?", ip, pub, MeshCrypto.compare(static.pub, pub) < 0, false)
                peers[ip] = p
                byKey[b64(pub)] = p
            }
            p.candidates = cands
            p.lastInit = 0; p.lastPunch = 0
        }
        for ((ip, p) in peers) if (!p.isServer && ip !in seen) removePeer(p)
    }

    private fun parseEp(s: String?): InetSocketAddress? {
        val host = s?.substringBeforeLast(':') ?: return null
        val port = s.substringAfterLast(':').toIntOrNull() ?: return null
        val v = Ip.parse(host) ?: return null
        return InetSocketAddress(InetAddress.getByAddress(ByteBuffer.allocate(4).putInt(v).array()), port)
    }

    private fun removePeer(p: Peer) {
        peers.remove(p.ip, p)
        byKey.remove(b64(p.pub), p)
        idx.entries.removeIf { it.value.peer === p }
        pendIdx.entries.removeIf { it.value === p }
        if (serverPeer === p) serverPeer = null
    }

    // ---- gönderme ----

    /** Paket doğrudan eşe ya da sunucuya UDP ile gönderildiyse true (değilse TLS'e düş). */
    fun send(pkt: ByteArray, len: Int): Boolean {
        val dst = Ip.dst(pkt, len) ?: return false
        val now = System.currentTimeMillis()
        val p = peers[dst]
        if (p != null && sendTo(p, pkt, len, now)) return true
        val sp = serverPeer
        if (sp != null && sp !== p && sendTo(sp, pkt, len, now)) return true
        return false
    }

    private fun sendTo(p: Peer, pkt: ByteArray, len: Int, now: Long): Boolean {
        if (!p.direct(now)) return false
        val c = p.cur ?: return false
        val to = p.endpoint ?: return false
        p.lastTx = now
        return try { rawP(c.encrypt(pkt, 0, len), to, p.pub) } catch (_: Exception) { false }
    }

    private fun keepalive(p: Peer) {
        val c = p.cur ?: return
        val to = p.endpoint ?: return
        p.lastTx = System.currentTimeMillis()
        try { rawP(c.encrypt(ByteArray(0), 0, 0), to, p.pub) } catch (_: Exception) {}
    }

    private fun ping() {
        val id = nodeId ?: return
        val key = pingKey ?: return
        val to = srvUdp ?: return
        val b = ByteBuffer.allocate(41)
        b.put(MSG_PING).put(id).putLong(System.currentTimeMillis() / 1000)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        mac.update(b.array(), 0, 25)
        b.put(mac.doFinal(), 0, 16)
        raw(b.array(), to)
    }

    private fun tick(p: Peer, now: Long) {
        for (s in listOf(p.prev, p.cur, p.next)) {
            if (s != null && s.expired(now)) {
                idx.remove(s.localIdx)
                if (p.prev === s) p.prev = null
                if (p.cur === s) p.cur = null
                if (p.next === s) p.next = null
            }
        }
        val dead = if (p.isServer) SERVER_DEAD_MS else PEER_DEAD_MS
        if (p.cur != null && now - p.lastRx > dead) p.endpoint = null
        val targets = LinkedHashSet<InetSocketAddress>()
        p.endpoint?.let { targets.add(it) }
        targets.addAll(p.candidates)
        if (!p.isServer && home != null) targets.add(relayEP(p.pub)) // doğrudan olmazsa aktarıcı
        if (targets.isEmpty() || nodeId == null) return
        val c = p.cur
        val needKey = c == null || p.endpoint == null || now - c.createdMs > MeshCrypto.REKEY_AFTER_MS
        // Aktarıcıdayken doğrudan yolu düzenli aralıklarla yeniden dene.
        val upgrade = isRelayEP(p.endpoint) && p.direct(now) && !needKey && now - p.lastUpgrade > UPGRADE_MS && p.candidates.isNotEmpty()
        if (p.initiator && (needKey && now - p.lastInit > INIT_RETRY_MS || upgrade)) {
            val (msg, pend) = MeshCrypto.createInit(static, p.pub, now)
            p.pending?.let { pendIdx.remove(it.idx) }
            p.pending = pend
            p.lastInit = now
            pendIdx[pend.idx] = p
            if (upgrade) p.lastUpgrade = now
            for (t in targets) if (!upgrade || !isRelayEP(t)) rawP(msg, t, p.pub)
        }
        if (!p.initiator && (c == null || p.endpoint == null || upgrade) && now - p.lastPunch > PUNCH_MS) {
            p.lastPunch = now
            if (upgrade) p.lastUpgrade = now
            val pk = byteArrayOf(MSG_PUNCH) + static.pub
            for (t in targets) raw(pk, t) // aktarıcıya delme paketi gönderilmez
        }
        val ka = if (p.isServer) SERVER_KEEPALIVE_MS else PEER_KEEPALIVE_MS
        if (p.direct(now) && now - p.lastTx > ka) keepalive(p)
    }

    // ---- alma ----

    private fun recvLoop() {
        val buf = ByteArray(4096)
        val dp = DatagramPacket(buf, buf.size)
        while (running) {
            try {
                dp.setLength(buf.size)
                socket.receive(dp)
            } catch (e: SocketException) {
                if (!running) return else continue
            } catch (_: Exception) { continue }
            val n = dp.length
            if (n < 1) continue
            val src = InetSocketAddress(dp.address, dp.port)
            val srcIp = (dp.address as? Inet4Address)?.let { Ip.at(it.address, 0) } ?: continue
            if (subnet.contains(srcIp)) continue // tünelin içinden gelen P2P: döngü
            try {
                when (buf[0]) {
                    MeshCrypto.MSG_DATA -> handleData(buf, n, src)
                    MeshCrypto.MSG_INIT -> handleInit(buf.copyOf(n), src)
                    MeshCrypto.MSG_RESP -> handleResp(buf.copyOf(n), src)
                    MSG_PUNCH -> handlePunch(buf, n, src)
                    MSG_RELAY_RECV -> handleRelayed(buf, n, src)
                    MSG_RELAY_ACK -> handleRelayAck(buf, n, src)
                    MSG_PONG -> if (n == 7 && dp.address == server) {
                        publicEndpoint = "${Ip.fmt(Ip.at(buf, 1))}:${((buf[5].toInt() and 255) shl 8) or (buf[6].toInt() and 255)}"
                    }
                }
            } catch (_: Exception) {}
        }
    }

    private fun handleInit(msg: ByteArray, src: InetSocketAddress) {
        val now = System.currentTimeMillis()
        if (now - initWindow > 1000) { initWindow = now; initCount = 0 }
        if (++initCount > 100) return
        val ir = MeshCrypto.consumeInit(static, msg)
        val p = byKey[b64(ir.peerPub)] ?: return
        if (p.isServer) return
        synchronized(p.lock) {
            val last = p.lastTs
            if (last != null && MeshCrypto.compare(ir.ts, last) <= 0) return
            val (resp, s) = MeshCrypto.createResp(ir)
            p.lastTs = ir.ts
            p.next?.let { idx.remove(it.localIdx) }
            p.next = s
            idx[s.localIdx] = Ref(p, s)
            rawP(resp, src, p.pub)
        }
    }

    private fun handleResp(msg: ByteArray, src: InetSocketAddress) {
        if (msg.size != MeshCrypto.RESP_LEN) return
        val i = ByteBuffer.wrap(msg).order(ByteOrder.LITTLE_ENDIAN).getInt(5)
        val p = pendIdx[i] ?: return
        synchronized(p.lock) {
            val pend = p.pending ?: return
            if (pend.idx != i) return
            val s = MeshCrypto.consumeResp(static, pend, msg)
            p.pending = null
            pendIdx.remove(i)
            p.prev?.let { idx.remove(it.localIdx) }
            p.prev = p.cur
            p.cur = s
            val now = System.currentTimeMillis()
            setEndpoint(p, src, now)
            p.lastRx = now
            p.rttMs = now - pend.sentMs
            idx[s.localIdx] = Ref(p, s)
        }
        keepalive(p) // karşı taraf yeni anahtarı onaylasın
    }

    private fun handlePunch(b: ByteArray, n: Int, src: InetSocketAddress) {
        if (n != 33) return
        val p = byKey[b64(b.copyOfRange(1, 33))] ?: return
        if (p.isServer) return
        if (src !in p.candidates && p.candidates.size < 24) p.candidates = listOf(src) + p.candidates
        if (p.initiator && !p.direct(System.currentTimeMillis())) p.lastInit = 0
        if (p.initiator && isRelayEP(p.endpoint)) p.lastUpgrade = 0 // karşı taraf doğrudan yolu deniyor
    }

    private fun handleData(b: ByteArray, n: Int, src: InetSocketAddress) {
        if (n < MeshCrypto.DATA_HDR) return
        val i = (b[1].toInt() and 255) or ((b[2].toInt() and 255) shl 8) or ((b[3].toInt() and 255) shl 16) or ((b[4].toInt() and 255) shl 24)
        val ref = idx[i] ?: return
        val plain = ref.s.decrypt(b, n)
        val p = ref.peer
        val now = System.currentTimeMillis()
        synchronized(p.lock) {
            if (p.next === ref.s) { // yanıtlayıcı: anahtar onaylandı
                p.prev?.let { idx.remove(it.localIdx) }
                p.prev = p.cur; p.cur = p.next; p.next = null
            }
            setEndpoint(p, src, now)
            p.lastRx = now
        }
        if (plain.isEmpty()) return
        val s = Ip.src(plain, plain.size) ?: return
        val d = Ip.dst(plain, plain.size) ?: return
        if (d != selfIp) return
        if (!p.isServer) {
            if (s != p.ip) return // eş yalnızca kendi IP'siyle gönderebilir
            if (!filter.check(plain, plain.size, p.ip)) return // erişim kuralları
        }
        onPacket(plain)
    }

    // ---- durum ----

    class PeerInfo(val name: String, val ip: String, val direct: Boolean, val rttMs: Long, val relay: String?)

    fun peerInfo(): List<PeerInfo> {
        val now = System.currentTimeMillis()
        return peers.values.filter { !it.isServer }.map {
            val up = it.direct(now)
            val relayed = up && isRelayEP(it.endpoint)
            PeerInfo(it.name, Ip.fmt(it.ip), up && !relayed, it.rttMs, if (relayed) home?.name ?: "?" else null)
        }.sortedBy { it.name }
    }

    fun udpActive(): Boolean = serverPeer?.direct(System.currentTimeMillis()) == true

    private fun hex(s: String): ByteArray? {
        if (s.length % 2 != 0) return null
        return try { ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() } } catch (_: NumberFormatException) { null }
    }
}
