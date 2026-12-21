package app.gecit

// JVM testi için Profile (Android sürümü android.net.Uri kullanır).
data class Profile(
    val name: String, val host: String, val port: Int, val sni: String,
    val pin: String, val token: String, val fullTunnel: Boolean, val mesh: Boolean = true,
) {
    companion object {
        fun parse(s: String): Profile {
            val u = java.net.URI(s.trim())
            val q = u.rawQuery.split("&").associate { it.substringBefore("=") to java.net.URLDecoder.decode(it.substringAfter("="), "UTF-8") }
            return Profile(u.fragment ?: u.host, u.host, u.port, q["sni"] ?: u.host, q["pin"]!!, u.userInfo, true)
        }
    }
}
