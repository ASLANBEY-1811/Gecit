package app.gecit

// JVM testi için Profile (Android sürümü android.net.Uri kullanır; doğrulama kuralları aynı).
data class Profile(
    val name: String, val host: String, val port: Int, val sni: String,
    val pin: String, val token: String, val fullTunnel: Boolean, val mesh: Boolean = true,
) {
    companion object {
        fun isIpLiteral(h: String) = h.contains(':') || h.all { it.isDigit() || it == '.' }

        fun parse(s: String): Profile? = try {
            val u = java.net.URI(s.trim())
            val q = u.rawQuery.split("&").associate { it.substringBefore("=") to java.net.URLDecoder.decode(it.substringAfter("="), "UTF-8") }
            val pin = q["pin"]?.lowercase() ?: ""
            val sni = q["sni"] ?: ""
            val ok = if (pin.isEmpty()) sni.isNotEmpty() && !isIpLiteral(sni) else pin.length == 64 && pin.all { it in "0123456789abcdef" }
            if (u.scheme != "gecit" || u.userInfo.isNullOrEmpty() || u.port <= 0 || !ok) null
            else Profile(u.fragment ?: u.host, u.host, u.port, sni.ifEmpty { u.host }, pin, u.userInfo, true, q["mesh"] == "1")
        } catch (e: Exception) { null }
    }
}
