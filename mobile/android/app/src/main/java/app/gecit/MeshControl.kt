package app.gecit

import java.io.BufferedInputStream
import java.io.IOException
import java.net.Socket
import java.util.Base64
import javax.net.ssl.SSLSocket

/**
 * Sunucunun kontrol kanalı (GET /mesh, NDJSON akışı). Telefon kendini UDP anahtarıyla
 * kaydeder ve sunucunun UDP hızlı yol anahtarını öğrenir. P2P'ye katılmaz (X-Mesh-Peer: 0).
 */
class MeshControl(
    private val p: Profile,
    private val protect: (Socket) -> Boolean,
    private val myPub: ByteArray,
    private val onHello: (Hello) -> Unit,
) {
    class Hello(val serverKey: ByteArray, val gateway: String, val udpPort: Int)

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
            s.outputStream.write(("GET /mesh HTTP/1.1\r\nHost: ${p.sni}\r\nUser-Agent: Mozilla/5.0\r\n" +
                "Authorization: Bearer ${p.token}\r\nX-Mesh-Key: ${Base64.getEncoder().encodeToString(myPub)}\r\n" +
                "X-Mesh-Endpoints: \r\nX-Mesh-Exit: 0\r\nX-Mesh-Peer: 0\r\nX-Mesh-Routes: \r\n\r\n").toByteArray())
            s.outputStream.flush()
            val input = BufferedInputStream(s.inputStream)
            val status = TunnelConnection.readLineFrom(input)
            if (!status.startsWith("HTTP/1.1 200")) throw IOException("mesh: $status")
            while (TunnelConnection.readLineFrom(input).isNotEmpty()) { /* başlıklar */ }
            s.soTimeout = 60_000 // sunucu 25 sn'de bir ping gönderir
            while (running) {
                val line = TunnelConnection.readLineFrom(input)
                if (!line.contains("\"type\":\"hello\"")) continue
                val key = field(line, "server_key") ?: continue
                val gw = field(line, "gateway") ?: continue
                val port = Regex("\"udp_port\":(\\d+)").find(line)?.groupValues?.get(1)?.toIntOrNull() ?: continue
                val k = try { Base64.getDecoder().decode(key) } catch (_: IllegalArgumentException) { continue }
                if (k.size == 32 && port in 1..65535) onHello(Hello(k, gw, port))
            }
        } finally {
            try { s.close() } catch (_: IOException) {}
        }
    }

    private fun field(json: String, name: String): String? =
        Regex("\"$name\":\"([^\"]*)\"").find(json)?.groupValues?.get(1)
}
