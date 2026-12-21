package app.gecit

import app.gecit.proto.Json
import app.gecit.proto.obj
import app.gecit.proto.str
import java.io.BufferedInputStream
import java.io.IOException
import java.net.Socket
import java.util.Base64
import javax.net.ssl.SSLSocket

/**
 * Sunucunun kontrol kanalı (GET /mesh, NDJSON akışı): cihaz kendini anahtarı ve
 * yerel adresleriyle kaydeder; sunucu UDP anahtarını, eş listesini ve erişim
 * kurallarını bildirir. Kopunca yeniden bağlanır.
 */
class MeshControl(
    private val p: Profile,
    private val protect: (Socket) -> Boolean,
    private val myPub: ByteArray,
    private val peerMode: Boolean,
    private val endpoints: () -> List<String>,
    private val onHello: (Map<String, Any?>) -> Unit,
    private val onPeers: (Map<String, Any?>) -> Unit,
) {
    @Volatile private var running = true
    @Volatile private var sock: SSLSocket? = null

    fun stop() { running = false; try { sock?.close() } catch (_: IOException) {} }

    fun loop() {
        var backoff = 1000L
        while (running) {
            val start = System.currentTimeMillis()
            try { once() } catch (_: Exception) {}
            if (!running) break
            if (System.currentTimeMillis() - start > 30_000) backoff = 1000
            try { Thread.sleep(backoff) } catch (_: InterruptedException) { break }
            backoff = minOf(backoff * 2, 30_000)
        }
    }

    private fun once() {
        val s = TunnelConnection.openTls(p, protect)
        sock = s
        try {
            val eps = endpoints().joinToString(",")
            s.outputStream.write(("GET /mesh HTTP/1.1\r\nHost: ${p.sni}\r\nUser-Agent: Mozilla/5.0\r\n" +
                "Authorization: Bearer ${p.token}\r\nX-Mesh-Key: ${Base64.getEncoder().encodeToString(myPub)}\r\n" +
                "X-Mesh-Endpoints: $eps\r\nX-Mesh-Exit: 0\r\nX-Mesh-Peer: ${if (peerMode) "1" else "0"}\r\n" +
                "X-Mesh-Routes: \r\n\r\n").toByteArray())
            s.outputStream.flush()
            val input = BufferedInputStream(s.inputStream)
            val status = TunnelConnection.readLineFrom(input)
            if (!status.startsWith("HTTP/1.1 200")) throw IOException("mesh: $status")
            while (TunnelConnection.readLineFrom(input).isNotEmpty()) { /* başlıklar */ }
            s.soTimeout = 60_000 // sunucu 25 sn'de bir ping gönderir
            while (running) {
                val line = TunnelConnection.readLineFrom(input, 4 shl 20)
                val msg = try { Json.parse(line).obj() } catch (_: Exception) { continue }
                when (msg["type"].str()) {
                    "hello" -> onHello(msg)
                    "peers" -> onPeers(msg)
                }
            }
        } finally {
            try { s.close() } catch (_: IOException) {}
        }
    }
}
