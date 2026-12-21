package app.gecit

import android.content.Context
import android.net.Uri

/** gecit:// bağlantı adresinden okunan sunucu profili (masaüstü sürümle aynı biçim). */
data class Profile(
    val name: String,
    val host: String,
    val port: Int,
    val sni: String,
    val pin: String,
    val token: String,
    val fullTunnel: Boolean,
    val mesh: Boolean = true, // cihazlar arası doğrudan bağlantı (P2P)
) {
    fun toUri(): String = Uri.Builder().scheme("gecit")
        .encodedAuthority("$token@${if (host.contains(':')) "[$host]" else host}:$port")
        .appendQueryParameter("sni", sni).apply { if (pin.isNotEmpty()) appendQueryParameter("pin", pin) }
        .appendQueryParameter("full", if (fullTunnel) "1" else "0")
        .appendQueryParameter("mesh", if (mesh) "1" else "0")
        .fragment(name).build().toString()

    companion object {
        fun parse(s: String): Profile? = try {
            val u = Uri.parse(s.trim())
            val pin = u.getQueryParameter("pin")?.lowercase() ?: ""
            val token = u.userInfo ?: ""
            val host = u.host ?: ""
            val sni = u.getQueryParameter("sni") ?: ""
            // Pin yoksa sertifika sistem CA'larıyla doğrulanır: bunun için alan adı (SNI) gerekir.
            val pinOk = if (pin.isEmpty()) sni.isNotEmpty() && !isIpLiteral(sni)
                else pin.length == 64 && pin.all { it in "0123456789abcdef" }
            if (u.scheme != "gecit" || host.isEmpty() || u.port <= 0 || token.isEmpty() || !pinOk) null
            else Profile(
                name = u.fragment ?: host, host = host, port = u.port,
                sni = u.getQueryParameter("sni") ?: host, pin = pin, token = token,
                fullTunnel = u.getQueryParameter("full") != "0",
                mesh = u.getQueryParameter("mesh") == "1",
            )
        } catch (e: Exception) { null }

        fun isIpLiteral(h: String) = h.contains(':') || h.all { it.isDigit() || it == '.' }

        private const val PREFS = "gecit"

        fun load(ctx: Context): Profile? =
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("profile", null)?.let { parse(it) }

        /** Çıkış: profil ve hesap bilgisi silinir (kurulum kimliği kalır: tekrar girişte aynı cihaz). */
        fun clear(ctx: Context) {
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().remove("profile").apply() // e-posta, tekrar girişte hazır gelsin
        }

        fun save(ctx: Context, p: Profile) {
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("profile", p.toUri()).apply()
        }
    }
}
