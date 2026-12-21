package app.gecit.proto

// Erişim kuralları + bağlantı takibi — Go sürümüyle (acl.go) aynı anlam.
// Sunucu kuralları IP düzeyinde derlenmiş olarak gönderir.

object Ip {
    /** "10.8.0.2" -> Int (büyük-endian); geçersizse null. */
    fun parse(s: String?): Int? {
        val p = s?.split('.') ?: return null
        if (p.size != 4) return null
        var v = 0
        for (x in p) { val n = x.toIntOrNull() ?: return null; if (n !in 0..255) return null; v = (v shl 8) or n }
        return v
    }
    fun fmt(v: Int) = "${v ushr 24 and 255}.${v ushr 16 and 255}.${v ushr 8 and 255}.${v and 255}"
    fun at(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 255) shl 24) or ((b[off + 1].toInt() and 255) shl 16) or ((b[off + 2].toInt() and 255) shl 8) or (b[off + 3].toInt() and 255)
    fun src(p: ByteArray, len: Int): Int? = if (len >= 20 && (p[0].toInt() ushr 4) == 4) at(p, 12) else null
    fun dst(p: ByteArray, len: Int): Int? = if (len >= 20 && (p[0].toInt() ushr 4) == 4) at(p, 16) else null
    fun isPublic(a: Int): Boolean {
        val f = a ushr 24
        val s = (a ushr 16) and 255
        return !(f == 10 || f == 127 || f == 0 || f >= 224 || (f == 172 && s in 16..31) || (f == 192 && s == 168) ||
            (f == 169 && s == 254) || (f == 100 && s in 64..127))
    }
}

class Prefix(val addr: Int, val bits: Int) {
    private val mask = if (bits == 0) 0 else (-1 shl (32 - bits))
    fun contains(a: Int) = (a and mask) == (addr and mask)
    companion object {
        fun parse(s: String?): Prefix? {
            val parts = s?.split('/') ?: return null
            if (parts.size != 2) return null
            val a = Ip.parse(parts[0]) ?: return null
            val b = parts[1].toIntOrNull() ?: return null
            return if (b in 0..32) Prefix(a, b) else null
        }
    }
}

class Acl(json: Map<String, Any?>) {
    private class Target(val ips: Set<Int>, val nets: List<Prefix>, val any: Boolean, val internet: Boolean, val ports: List<IntRange>?)
    private class Rule(val from: Set<Int>, val anyFrom: Boolean, val to: List<Target>)

    private val rules: List<Rule>
    private val subnet: Prefix
    private val gw: Int
    private val routes: List<Prefix>

    init {
        subnet = Prefix.parse(json["subnet"].str()) ?: throw JsonException("acl subnet")
        gw = Ip.parse(json["gw"].str()) ?: throw JsonException("acl gw")
        routes = json["routes"].list().mapNotNull { Prefix.parse(it.str()) }
        rules = json["rules"].list().map { r ->
            val o = r.obj()
            Rule(o["from"].list().mapNotNull { Ip.parse(it.str()) }.toSet(), o["any_from"].bool(),
                o["to"].list().map { t ->
                    val x = t.obj()
                    Target(x["ips"].list().mapNotNull { Ip.parse(it.str()) }.toSet(),
                        x["nets"].list().mapNotNull { Prefix.parse(it.str()) },
                        x["any"].bool(), x["internet"].bool(), parsePorts(x["ports"].str()))
                })
        }
    }

    private fun parsePorts(s: String?): List<IntRange>? {
        if (s.isNullOrEmpty() || s == "*") return null
        return s.split(',').map { p ->
            val lo = p.substringBefore('-').trim().toInt()
            val hi = if (p.contains('-')) p.substringAfter('-').trim().toInt() else lo
            lo..hi
        }
    }

    private fun Target.portOK(port: Int) = ports == null || port == 0 || ports.any { port in it }

    fun allowed(src: Int, dst: Int, port: Int): Boolean {
        val inRoute = routes.any { it.contains(dst) }
        val internet = !subnet.contains(dst) && !inRoute
        if (dst == gw && (port == 53 || port == 0)) return true
        for (r in rules) {
            if (!r.anyFrom && src !in r.from) continue
            for (t in r.to) {
                if (internet) { if (t.internet) return true; continue }
                if (t.internet) continue
                if ((t.any && dst != gw) || dst in t.ips || t.nets.any { it.contains(dst) }) {
                    if (t.portOK(port)) return true
                }
            }
        }
        return false
    }
}

/** ACL + bağlantı takibi: yeni akışlar kurala uymalı, cevaplar serbest. */
class PacketFilter {
    @Volatile var acl: Acl? = null
    private data class Flow(val proto: Int, val src: Int, val dst: Int, val sp: Int, val dp: Int)
    private val flows = HashMap<Flow, Long>()

    private fun flow(p: ByteArray, len: Int): Flow? {
        if (len < 20 || (p[0].toInt() ushr 4) != 4) return null
        val ihl = (p[0].toInt() and 15) * 4
        if (ihl < 20 || len < ihl) return null
        val proto = p[9].toInt() and 255
        val frag = (((p[6].toInt() and 255) shl 8) or (p[7].toInt() and 255)) and 0x1fff
        var sp = 0; var dp = 0
        if ((proto == 6 || proto == 17) && frag == 0 && len >= ihl + 4) {
            sp = ((p[ihl].toInt() and 255) shl 8) or (p[ihl + 1].toInt() and 255)
            dp = ((p[ihl + 2].toInt() and 255) shl 8) or (p[ihl + 3].toInt() and 255)
        }
        if (proto == 1 && len >= ihl + 8) {
            val id = ((p[ihl + 4].toInt() and 255) shl 8) or (p[ihl + 5].toInt() and 255)
            sp = id; dp = id
        }
        return Flow(proto, Ip.at(p, 12), Ip.at(p, 16), sp, dp)
    }

    private fun ttl(f: Flow) = if (f.proto == 6) 600_000L else 120_000L

    private fun add(f: Flow, now: Long) = synchronized(flows) {
        if (flows.size >= 65536) {
            flows.entries.removeIf { it.value < now }
            if (flows.size >= 65536) flows.clear()
        }
        flows[f] = now + ttl(f)
    }

    private fun replyOK(f: Flow, now: Long): Boolean = synchronized(flows) {
        val rev = Flow(f.proto, f.dst, f.src, f.dp, f.sp)
        val exp = flows[rev] ?: return false
        if (exp < now) return false
        flows[rev] = now + ttl(f)
        true
    }

    /** Gelen P2P paketi kabul edilmeli mi. */
    fun check(p: ByteArray, len: Int, from: Int): Boolean {
        val a = acl ?: return true
        val f = flow(p, len) ?: return false
        val now = System.currentTimeMillis()
        if (f.src != from) return replyOK(f, now)
        if (replyOK(f, now)) return true
        if (!a.allowed(f.src, f.dst, f.dp)) return false
        add(f, now)
        return true
    }

    /** Bu cihazın gönderdiği paketi kaydet (cevapları içeri alınabilsin). */
    fun recordOut(p: ByteArray, len: Int) {
        if (acl == null) return
        flow(p, len)?.let { add(it, System.currentTimeMillis()) }
    }
}
