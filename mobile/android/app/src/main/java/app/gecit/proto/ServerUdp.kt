package app.gecit.proto

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.SocketException

/**
 * VPN UDP hızlı yolu (istemci tarafı): sunucuyla şifreli UDP oturumu.
 * Aktifken paketler UDP'den gider; değilse çağıran TLS tüneline düşer.
 * Go sürümündeki mesh_client.go'nun sunucu eşi mantığıyla aynıdır.
 */
class ServerUdp(
    private val socket: DatagramSocket,
    private val server: InetSocketAddress,
    private val serverPub: ByteArray,
    private val static: MeshCrypto.KeyPair,
    private val onPacket: (ByteArray) -> Unit,
) {
    @Volatile private var cur: MeshCrypto.Session? = null
    @Volatile private var prev: MeshCrypto.Session? = null
    @Volatile private var pending: MeshCrypto.Pending? = null
    @Volatile private var lastRx = 0L
    @Volatile private var lastTx = 0L
    @Volatile private var lastInit = 0L
    @Volatile private var running = true
    private val sendLock = Any()

    companion object {
        const val DEAD_AFTER_MS = 20_000L
        const val KEEPALIVE_MS = 5_000L
        const val INIT_RETRY_MS = 3_000L
    }

    fun active(now: Long = System.currentTimeMillis()): Boolean {
        val c = cur ?: return false
        return now - lastRx < DEAD_AFTER_MS && !c.expired(now)
    }

    fun start() {
        Thread({ recvLoop() }, "gecit-udp-rx").apply { isDaemon = true; start() }
        Thread({
            while (running) {
                try { tick() } catch (_: Exception) {}
                try { Thread.sleep(500) } catch (_: InterruptedException) { break }
            }
        }, "gecit-udp-tick").apply { isDaemon = true; start() }
    }

    fun close() { running = false; socket.close() }

    private fun raw(b: ByteArray) {
        synchronized(sendLock) { socket.send(DatagramPacket(b, b.size, server)) }
    }

    private fun tick() {
        val now = System.currentTimeMillis()
        val c = cur
        val needKey = c == null || !active(now) || now - c.createdMs > MeshCrypto.REKEY_AFTER_MS
        if (needKey && now - lastInit > INIT_RETRY_MS) {
            val (msg, p) = MeshCrypto.createInit(static, serverPub, now)
            pending = p
            lastInit = now
            raw(msg)
        }
        if (active(now) && now - lastTx > KEEPALIVE_MS) keepalive()
    }

    private fun keepalive() {
        val c = cur ?: return
        lastTx = System.currentTimeMillis()
        raw(c.encrypt(ByteArray(0), 0, 0))
    }

    /** Paketi UDP ile göndermeyi dener; oturum yoksa false (TLS'e düş). */
    fun send(pkt: ByteArray, len: Int): Boolean {
        val now = System.currentTimeMillis()
        if (!active(now)) return false
        val c = cur ?: return false
        return try {
            raw(c.encrypt(pkt, 0, len))
            lastTx = now
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun recvLoop() {
        val buf = ByteArray(4096)
        val dp = DatagramPacket(buf, buf.size)
        while (running) {
            try {
                dp.setLength(buf.size)
                socket.receive(dp)
            } catch (e: SocketException) {
                if (!running) return else continue
            } catch (_: Exception) {
                continue
            }
            if (dp.address != server.address || dp.port != server.port || dp.length < 1) continue
            try {
                when (buf[0]) {
                    MeshCrypto.MSG_RESP -> {
                        val p = pending ?: continue
                        val s = MeshCrypto.consumeResp(static, p, buf.copyOf(dp.length))
                        pending = null
                        prev = cur
                        cur = s
                        lastRx = System.currentTimeMillis()
                        keepalive() // sunucunun yeni anahtarı onaylaması için
                    }
                    MeshCrypto.MSG_DATA -> {
                        if (dp.length < MeshCrypto.DATA_HDR) continue
                        val idx = (buf[1].toInt() and 0xff) or ((buf[2].toInt() and 0xff) shl 8) or
                            ((buf[3].toInt() and 0xff) shl 16) or ((buf[4].toInt() and 0xff) shl 24)
                        val s = listOfNotNull(cur, prev).firstOrNull { it.localIdx == idx } ?: continue
                        val plain = s.decrypt(buf, dp.length)
                        lastRx = System.currentTimeMillis()
                        if (plain.isNotEmpty()) onPacket(plain)
                    }
                }
            } catch (_: CryptoException) {
            } catch (_: Exception) {
            }
        }
    }
}
