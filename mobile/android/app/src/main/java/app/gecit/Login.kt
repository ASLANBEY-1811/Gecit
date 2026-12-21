package app.gecit

import app.gecit.proto.Json
import app.gecit.proto.obj
import app.gecit.proto.str
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

/**
 * Hesapla giriş (RFC 8628 cihaz yetkilendirmesi gibi): sunucudan kod alınır, kullanıcı
 * tarayıcıda onaylar, uygulama gecit:// bağlantı adresini alır.
 * Sunucu: "vpn.ornek.com", "vpn.ornek.com:8443" ya da kendinden imzalı için "adres#parmakizi".
 */
class Login(target: String) {
    class Code(val userCode: String, val url: String, val deviceCode: String, val interval: Long, val expiresMs: Long)
    class LoginException(msg: String) : Exception(msg)

    private val host: String
    private val port: Int
    private val pin: String

    init {
        var s = target.trim().removePrefix("https://").trimEnd('/')
        var p = ""
        s.indexOf('#').takeIf { it >= 0 }?.let { p = s.substring(it + 1).trim().lowercase(); s = s.substring(0, it) }
        if (p.isNotEmpty() && (p.length != 64 || !p.all { it in "0123456789abcdef" }))
            throw LoginException("fingerprint")
        val i = s.lastIndexOf(':')
        if (i > 0 && !s.contains(']') && s.substring(i + 1).all { it.isDigit() }) {
            host = s.substring(0, i); port = s.substring(i + 1).toInt()
        } else { host = s; port = 443 }
        if (host.isEmpty() || host.any { it in "/?@ " }) throw LoginException("address")
        if (p.isEmpty() && Profile.isIpLiteral(host)) throw LoginException("ip_needs_fingerprint")
        pin = p
    }

    private val base get() = "https://" + (if (port == 443) host else "$host:$port")

    private fun post(path: String, body: String): Pair<Int, Map<String, Any?>> {
        val c = URL(base + path).openConnection() as HttpsURLConnection
        if (pin.isNotEmpty()) {
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, arrayOf(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = throw SecurityException()
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                    val got = MessageDigest.getInstance("SHA-256").digest(chain[0].encoded).joinToString("") { "%02x".format(it) }
                    if (!MessageDigest.isEqual(got.toByteArray(), pin.toByteArray())) throw PinException("certificate pin mismatch")
                }
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }), null)
            c.sslSocketFactory = ctx.socketFactory
            c.hostnameVerifier = javax.net.ssl.HostnameVerifier { _, _ -> true } // parmak izi doğrulandı
        }
        c.requestMethod = "POST"
        c.connectTimeout = 10_000; c.readTimeout = 20_000
        c.doOutput = true
        c.setRequestProperty("Content-Type", "application/json")
        c.setRequestProperty("X-Gecit", "1")
        try {
            c.outputStream.use { it.write(body.toByteArray()) }
            val code = c.responseCode
            val text = (if (code >= 400) c.errorStream else c.inputStream)?.bufferedReader()?.use { it.readText() } ?: ""
            if (code == HttpURLConnection.HTTP_NOT_FOUND || c.contentType?.startsWith("application/json") != true)
                throw LoginException("not_enabled")
            val m = runCatching { Json.parse(text).obj() }.getOrDefault(emptyMap())
            return code to m
        } finally { c.disconnect() }
    }

    private fun q(s: String) = "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

    class AppLogin(val uri: String, val email: String)

    /** Uygulamanın kendi giriş ekranı: e-posta + parola (ya da yeni hesap) ile doğrudan cihaz ekler. */
    fun appLogin(email: String, password: String, signup: Boolean, deviceName: String, installId: String): AppLogin {
        val body = "{\"email\":${q(email)},\"password\":${q(password)},\"signup\":$signup," +
            "\"device\":${q(deviceName)},\"install_id\":${q(installId)}}"
        val (code, m) = post("/api/v1/app/login", body)
        if (code != 200) throw LoginException(m["error"].str() ?: "HTTP $code")
        val uri = m["uri"].str() ?: throw LoginException("response")
        val p = Profile.parse(uri) ?: throw LoginException("response")
        if (pin.isNotEmpty() && p.pin != pin) throw PinException("certificate pin mismatch")
        return AppLogin(uri, m["email"].str() ?: email)
    }

    fun start(deviceName: String): Code {
        val (code, m) = post("/api/v1/device/code", "{\"name\":${q(deviceName)}}")
        if (code != 200) throw LoginException(m["error"].str() ?: "HTTP $code")
        val dc = m["device_code"].str() ?: throw LoginException("response")
        val uc = m["user_code"].str() ?: throw LoginException("response")
        val iv = ((m["interval"] as? Double)?.toLong() ?: 2L).coerceIn(1, 10)
        val exp = ((m["expires_in"] as? Double)?.toLong() ?: 600L) * 1000
        return Code(uc, "$base/giris?kod=$uc", dc, iv, System.currentTimeMillis() + exp)
    }

    /** Onaylanana dek bekler; gecit:// adresini döner. cancelled() true olursa null. */
    fun await(c: Code, cancelled: () -> Boolean): String? {
        while (System.currentTimeMillis() < c.expiresMs) {
            Thread.sleep(c.interval * 1000)
            if (cancelled()) return null
            val (code, m) = try { post("/api/v1/device/token", "{\"device_code\":${q(c.deviceCode)}}") }
                catch (e: IOException) { if (e is PinException) throw e; continue } // ağ kesintisi: tekrar dene
            when (code) {
                200 -> {
                    val uri = m["uri"].str() ?: throw LoginException("response")
                    val p = Profile.parse(uri) ?: throw LoginException("response")
                    if (pin.isNotEmpty() && p.pin != pin) throw PinException("certificate pin mismatch")
                    return uri
                }
                202 -> {}
                else -> throw LoginException(m["error"].str() ?: "HTTP $code")
            }
        }
        throw LoginException("expired")
    }
}
