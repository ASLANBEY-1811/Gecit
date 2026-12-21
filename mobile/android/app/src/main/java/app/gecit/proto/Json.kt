package app.gecit.proto

// Küçük, bağımlılıksız JSON ayrıştırıcı (sunucunun kontrol mesajları için).
// Çıktı: Map<String, Any?>, List<Any?>, String, Double, Boolean, null.

class JsonException(msg: String) : Exception(msg)

object Json {
    fun parse(s: String): Any? {
        val p = P(s)
        val v = p.value()
        p.ws()
        if (p.i != s.length) throw JsonException("fazla veri")
        return v
    }

    private class P(val s: String) {
        var i = 0
        var depth = 0
        fun ws() { while (i < s.length && s[i].isWhitespace()) i++ }
        fun value(): Any? {
            ws()
            if (i >= s.length) throw JsonException("beklenmeyen son")
            return when (s[i]) {
                '{' -> obj()
                '[' -> arr()
                '"' -> str()
                't' -> lit("true", true)
                'f' -> lit("false", false)
                'n' -> lit("null", null)
                else -> num()
            }
        }
        fun lit(w: String, v: Any?): Any? {
            if (!s.startsWith(w, i)) throw JsonException("geçersiz")
            i += w.length
            return v
        }
        fun num(): Double {
            val st = i
            while (i < s.length && (s[i].isDigit() || s[i] in "+-.eE")) i++
            return s.substring(st, i).toDoubleOrNull() ?: throw JsonException("sayı")
        }
        fun str(): String {
            i++
            val b = StringBuilder()
            while (true) {
                if (i >= s.length) throw JsonException("dize")
                val c = s[i++]
                when (c) {
                    '"' -> return b.toString()
                    '\\' -> {
                        if (i >= s.length) throw JsonException("kaçış")
                        when (val e = s[i++]) {
                            'n' -> b.append('\n'); 't' -> b.append('\t'); 'r' -> b.append('\r')
                            'b' -> b.append('\b'); 'f' -> b.append('\u000c')
                            'u' -> {
                                if (i + 4 > s.length) throw JsonException("unicode")
                                b.append(s.substring(i, i + 4).toInt(16).toChar()); i += 4
                            }
                            else -> b.append(e)
                        }
                    }
                    else -> b.append(c)
                }
            }
        }
        fun arr(): List<Any?> {
            if (++depth > 32) throw JsonException("çok derin")
            i++
            val out = ArrayList<Any?>()
            ws()
            if (i < s.length && s[i] == ']') { i++; depth--; return out }
            while (true) {
                out.add(value()); ws()
                if (i >= s.length) throw JsonException("dizi")
                if (s[i] == ',') { i++; continue }
                if (s[i] == ']') { i++; depth--; return out }
                throw JsonException("dizi")
            }
        }
        fun obj(): Map<String, Any?> {
            if (++depth > 32) throw JsonException("çok derin")
            i++
            val out = LinkedHashMap<String, Any?>()
            ws()
            if (i < s.length && s[i] == '}') { i++; depth--; return out }
            while (true) {
                ws()
                if (i >= s.length || s[i] != '"') throw JsonException("anahtar")
                val k = str(); ws()
                if (i >= s.length || s[i] != ':') throw JsonException(":")
                i++
                out[k] = value(); ws()
                if (i >= s.length) throw JsonException("nesne")
                if (s[i] == ',') { i++; continue }
                if (s[i] == '}') { i++; depth--; return out }
                throw JsonException("nesne")
            }
        }
    }
}

@Suppress("UNCHECKED_CAST")
fun Any?.obj(): Map<String, Any?> = this as? Map<String, Any?> ?: emptyMap()
@Suppress("UNCHECKED_CAST")
fun Any?.list(): List<Any?> = this as? List<Any?> ?: emptyList()
fun Any?.str(): String? = this as? String
fun Any?.bool(): Boolean = this as? Boolean ?: false
