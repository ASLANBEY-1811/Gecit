package app.gecit

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

class AuthException(msg: String) : IOException(msg)
class PinException(msg: String) : IOException(msg)

/** Sunucunun el sıkışmada bildirdiği tünel ayarları. */
data class TunnelInfo(
    val address: String, val prefix: Int, val gateway: String,
    val mtu: Int, val dns: String?, val routes: List<Pair<String, Int>>,
    val domain: String? = null, // MagicDNS alanı (ör. "gecit")
)

/**
 * Geçit protokolü (Go sürümüyle birebir):
 * TLS 1.3 + sertifika parmak izi, ardından WebSocket benzeri HTTP yükseltmesi,
 * sonra [2 bayt uzunluk][IP paketi] çerçeveleri. Uzunluk 0 = keepalive.
 */
class TunnelConnection(private val socket: SSLSocket, val info: TunnelInfo, private val input: DataInputStream) {
    private val out = BufferedOutputStream(socket.outputStream, 64 * 1024)

    @Synchronized
    fun send(packet: ByteArray, len: Int) {
        out.write(len ushr 8); out.write(len and 0xff)
        out.write(packet, 0, len)
        out.flush()
    }

    @Synchronized
    fun keepalive() { out.write(0); out.write(0); out.flush() }

    /** Bir paket okur; keepalive için 0 döner. */
    fun receive(buf: ByteArray): Int {
        val n = input.readUnsignedShort()
        if (n > buf.size) throw IOException("frame too big")
        input.readFully(buf, 0, n)
        return n
    }

    fun close() { try { socket.close() } catch (_: IOException) {} }

    companion object {
        private class PinTrust(private val pin: String) : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = throw SecurityException()
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                val got = MessageDigest.getInstance("SHA-256").digest(chain[0].encoded)
                    .joinToString("") { "%02x".format(it) }
                if (!MessageDigest.isEqual(got.toByteArray(), pin.toByteArray())) throw PinException("certificate pin mismatch")
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }

        private fun readLine(i: InputStream, max: Int = 8192): String {
            val b = ByteArrayOutputStream()
            while (true) {
                val c = i.read()
                if (c < 0) throw IOException("connection closed")
                if (c == '\n'.code) break
                if (c != '\r'.code) b.write(c)
                if (b.size() > max) throw IOException("line too long")
            }
            return b.toString(Charsets.UTF_8.name())
        }

        /** TLS 1.3 bağlantısı + sertifika parmak izi doğrulaması (tünel ve kontrol kanalı için). */
        fun openTls(p: Profile, protect: (Socket) -> Boolean): SSLSocket {
            val raw = Socket()
            // protect() yalnızca dosya tanımlayıcısı olan sokette çalışır: Java soketi bunu ilk
            // bind/connect'te oluşturur. Önce bağla (geçici port), sonra VPN dışına al.
            raw.bind(null)
            if (!protect(raw)) { raw.close(); throw IOException("protect failed") }
            raw.tcpNoDelay = true
            raw.keepAlive = true
            raw.connect(InetSocketAddress(p.host, p.port), 10_000)
            val ctx = SSLContext.getInstance("TLS")
            // Pin varsa yalnızca o sertifika; yoksa sistem CA'ları + ad doğrulaması (Let's Encrypt vb.).
            ctx.init(null, if (p.pin.isEmpty()) null else arrayOf(PinTrust(p.pin)), null)
            val s = ctx.socketFactory.createSocket(raw, p.sni, p.port, true) as SSLSocket
            s.enabledProtocols = s.supportedProtocols.filter { it == "TLSv1.3" }.toTypedArray()
                .ifEmpty { throw IOException("TLS 1.3 not supported") }
            val isIp = p.sni.contains(':') || p.sni.all { it.isDigit() || it == '.' }
            s.sslParameters = s.sslParameters.apply {
                if (!isIp) serverNames = listOf(SNIHostName(p.sni)) // IP adresi SNI olamaz
                if (p.pin.isEmpty()) endpointIdentificationAlgorithm = "HTTPS"
                applicationProtocols = arrayOf("http/1.1")
            }
            s.soTimeout = 10_000
            try { s.startHandshake() } catch (e: Exception) {
                s.close()
                var c: Throwable? = e
                while (c != null) { if (c is PinException) throw c; c = c.cause }
                throw e
            }
            return s
        }

        internal fun readLineFrom(i: InputStream, max: Int = 8192): String = readLine(i, max)

        /** protect: soketi VPN dışına alır (VpnService.protect). */
        fun open(p: Profile, protect: (Socket) -> Boolean): TunnelConnection {
            val s = openTls(p, protect)
            s.outputStream.write(("GET /ws HTTP/1.1\r\nHost: ${p.sni}\r\nUser-Agent: Mozilla/5.0\r\n" +
                "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n" +
                "Authorization: Bearer ${p.token}\r\n\r\n").toByteArray())
            s.outputStream.flush()
            val input = DataInputStream(BufferedInputStream(s.inputStream, 64 * 1024))
            val status = readLine(input)
            val headers = HashMap<String, String>()
            while (true) {
                val l = readLine(input)
                if (l.isEmpty()) break
                val i = l.indexOf(':')
                if (i > 0) headers[l.substring(0, i).trim().lowercase()] = l.substring(i + 1).trim()
            }
            if (!status.startsWith("HTTP/1.1 101")) { s.close(); throw AuthException(status) }
            val addr = headers["x-tunnel-addr"] ?: throw IOException("no address")
            val (ip, bits) = addr.split('/').let { it[0] to it[1].toInt() }
            val routes = (headers["x-tunnel-routes"] ?: "").split(',').mapNotNull { r ->
                r.trim().split('/').takeIf { it.size == 2 }?.let { it[0] to it[1].toInt() }
            }
            val mtu = headers["x-tunnel-mtu"]?.toIntOrNull()?.takeIf { it in 576..9000 } ?: 1400
            s.soTimeout = 75_000
            return TunnelConnection(s, TunnelInfo(ip, bits, headers["x-tunnel-gateway"] ?: "",
                mtu, headers["x-tunnel-dns"], routes,
                headers["x-tunnel-domain"]?.lowercase()?.takeIf { d -> d.matches(Regex("[a-z0-9][a-z0-9.-]{0,31}")) }), input)
        }
    }
}
