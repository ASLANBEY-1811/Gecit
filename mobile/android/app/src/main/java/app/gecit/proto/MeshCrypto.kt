package app.gecit.proto

// Geçit mesh/UDP şifreleme katmanı — Go sürümüyle (meshcrypto.go) bayt bayt uyumlu.
// X25519 + ML-KEM-768 (FIPS 203) hibrit el sıkışma, HKDF-SHA256, AES-256-GCM.
// Android'e bağımlı değildir (JVM'de de test edilir).

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class CryptoException(msg: String) : Exception(msg)

object MeshCrypto {
    const val MSG_INIT: Byte = 1
    const val MSG_RESP: Byte = 2
    const val MSG_DATA: Byte = 4
    const val EK_LEN = 1184
    const val CT_LEN = 1088
    const val INIT_LEN = 1 + 4 + 32 + 48 + EK_LEN + 28
    const val RESP_LEN = 1 + 4 + 4 + 32 + CT_LEN + 16
    const val DATA_HDR = 1 + 4 + 8
    const val REKEY_AFTER_MS = 120_000L
    const val REJECT_AFTER_MS = 180_000L
    private const val MAX_COUNTER = 1L shl 60
    private val PROTOCOL = "gecit-mesh-v2 X25519+MLKEM768 AESGCM SHA256".toByteArray()
    val rng = SecureRandom()

    fun sha256(vararg parts: ByteArray): ByteArray {
        val d = MessageDigest.getInstance("SHA-256")
        for (p in parts) d.update(p)
        return d.digest()
    }

    private fun hkdf(ikm: ByteArray, salt: ByteArray, info: String, len: Int): ByteArray {
        val g = HKDFBytesGenerator(SHA256Digest())
        g.init(HKDFParameters(ikm, salt, info.toByteArray()))
        val out = ByteArray(len)
        g.generateBytes(out, 0, len)
        return out
    }

    /** kdf: (yeni ck, anahtar) */
    private fun kdf(ck: ByteArray, ikm: ByteArray): Pair<ByteArray, ByteArray> {
        val out = hkdf(ikm, ck, "gecit", 64)
        return out.copyOfRange(0, 32) to out.copyOfRange(32, 64)
    }

    private val ZERO_NONCE = ByteArray(12)

    private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray): Cipher {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        c.updateAAD(aad)
        return c
    }

    private fun seal(key: ByteArray, plain: ByteArray, aad: ByteArray): ByteArray =
        gcm(Cipher.ENCRYPT_MODE, key, ZERO_NONCE, aad).doFinal(plain)

    private fun open(key: ByteArray, ct: ByteArray, aad: ByteArray): ByteArray = try {
        gcm(Cipher.DECRYPT_MODE, key, ZERO_NONCE, aad).doFinal(ct)
    } catch (e: AEADBadTagException) {
        throw CryptoException("decrypt")
    }

    class KeyPair(val priv: X25519PrivateKeyParameters) {
        val pub: ByteArray = priv.generatePublicKey().encoded
        companion object { fun generate() = KeyPair(X25519PrivateKeyParameters(rng)) }
    }

    fun dh(priv: X25519PrivateKeyParameters, pub: ByteArray): ByteArray {
        val a = X25519Agreement()
        a.init(priv)
        val out = ByteArray(32)
        try {
            a.calculateAgreement(X25519PublicKeyParameters(pub, 0), out, 0)
        } catch (e: IllegalStateException) {
            throw CryptoException("low-order point")
        }
        if (out.all { it == 0.toByte() }) throw CryptoException("low-order point")
        return out
    }

    private fun le32(v: Int): ByteArray = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(v).array()

    private fun tai64n(nowMs: Long): ByteArray {
        val b = ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN)
        b.putLong(nowMs / 1000 + (1L shl 62))
        b.putInt(((nowMs % 1000) * 1_000_000).toInt())
        return b.array()
    }

    fun randIdx(): Int = rng.nextInt() or 1

    class Pending(
        val idx: Int, val eph: KeyPair, val kem: MLKEMPrivateKeyParameters,
        val ck: ByteArray, val h: ByteArray, val sentMs: Long,
    )

    /** Mesaj 1'i üretir (başlatıcı). respPub: karşı tarafın statik X25519 açık anahtarı. */
    fun createInit(static: KeyPair, respPub: ByteArray, nowMs: Long): Pair<ByteArray, Pending> {
        var ck = sha256(PROTOCOL)
        var h = sha256(ck, respPub)
        val e = KeyPair.generate()
        val idx = randIdx()
        val msg = ByteBuffer.allocate(INIT_LEN)
        msg.put(MSG_INIT).put(le32(idx)).put(e.pub)
        h = sha256(h, e.pub)
        var (ck1, k1) = kdf(ck, dh(e.priv, respPub))
        ck = ck1
        val encS = seal(k1, static.pub, h)
        h = sha256(h, encS)
        msg.put(encS)
        val gen = MLKEMKeyPairGenerator()
        gen.init(MLKEMKeyGenerationParameters(rng, MLKEMParameters.ml_kem_768))
        val kp = gen.generateKeyPair()
        val ek = (kp.public as MLKEMPublicKeyParameters).encoded
        if (ek.size != EK_LEN) throw CryptoException("ML-KEM key size ${ek.size}")
        h = sha256(h, ek)
        msg.put(ek)
        val (ck2, k2) = kdf(ck, dh(static.priv, respPub))
        ck = ck2
        val encT = seal(k2, tai64n(nowMs), h)
        h = sha256(h, encT)
        msg.put(encT)
        return msg.array() to Pending(idx, e, kp.private as MLKEMPrivateKeyParameters, ck, h, nowMs)
    }

    /** Mesaj 2'yi doğrular ve taşıma anahtarlarını kurar (başlatıcı). */
    fun consumeResp(static: KeyPair, p: Pending, msg: ByteArray): Session {
        if (msg.size != RESP_LEN || msg[0] != MSG_RESP) throw CryptoException("resp size")
        val bb = ByteBuffer.wrap(msg).order(ByteOrder.LITTLE_ENDIAN)
        val remoteIdx = bb.getInt(1)
        if (bb.getInt(5) != p.idx) throw CryptoException("resp idx")
        val ePub = msg.copyOfRange(9, 41)
        var h = sha256(p.h, ePub)
        var (ck, _) = kdf(p.ck, dh(p.eph.priv, ePub))
        val ct = msg.copyOfRange(41, 41 + CT_LEN)
        h = sha256(h, ct)
        val ss = MLKEMExtractor(p.kem).extractSecret(ct)
        ck = kdf(ck, ss).first
        val (ck4, k4) = kdf(ck, dh(static.priv, ePub))
        open(k4, msg.copyOfRange(41 + CT_LEN, RESP_LEN), h)
        val keys = hkdf(ByteArray(0), ck4, "gecit transport", 64)
        // Başlatıcı: i->r ile gönderir, r->i ile alır.
        return Session(keys.copyOfRange(0, 32), keys.copyOfRange(32, 64), p.idx, remoteIdx)
    }

    class InitResult(
        val senderIdx: Int, val peerPub: ByteArray, val ts: ByteArray,
        val ephPub: ByteArray, val kemEK: ByteArray, val ck: ByteArray, val h: ByteArray,
    )

    /** Mesaj 1'i doğrular (yanıtlayıcı). */
    fun consumeInit(static: KeyPair, msg: ByteArray): InitResult {
        if (msg.size != INIT_LEN || msg[0] != MSG_INIT) throw CryptoException("init size")
        var ck = sha256(PROTOCOL)
        var h = sha256(ck, static.pub)
        val senderIdx = ByteBuffer.wrap(msg).order(ByteOrder.LITTLE_ENDIAN).getInt(1)
        val ephPub = msg.copyOfRange(5, 37)
        h = sha256(h, ephPub)
        val (ck1, k1) = kdf(ck, dh(static.priv, ephPub))
        ck = ck1
        val encS = msg.copyOfRange(37, 85)
        val peerPub = open(k1, encS, h)
        h = sha256(h, encS)
        val ek = msg.copyOfRange(85, 85 + EK_LEN)
        h = sha256(h, ek)
        val (ck2, k2) = kdf(ck, dh(static.priv, peerPub))
        val encT = msg.copyOfRange(85 + EK_LEN, INIT_LEN)
        val ts = open(k2, encT, h)
        h = sha256(h, encT)
        return InitResult(senderIdx, peerPub, ts, ephPub, ek, ck2, h)
    }

    /** Mesaj 2'yi üretir ve oturumu kurar (yanıtlayıcı). */
    fun createResp(ir: InitResult): Pair<ByteArray, Session> {
        val e = KeyPair.generate()
        val idx = randIdx()
        var h = sha256(ir.h, e.pub)
        var ck = kdf(ir.ck, dh(e.priv, ir.ephPub)).first
        val enc = MLKEMGenerator(rng).generateEncapsulated(MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, ir.kemEK))
        val ct = enc.encapsulation
        if (ct.size != CT_LEN) throw CryptoException("ML-KEM ct size ${ct.size}")
        h = sha256(h, ct)
        ck = kdf(ck, enc.secret).first
        val (ck4, k4) = kdf(ck, dh(e.priv, ir.peerPub))
        val tag = seal(k4, ByteArray(0), h)
        val msg = ByteBuffer.allocate(RESP_LEN)
        msg.put(MSG_RESP).put(le32(idx)).put(le32(ir.senderIdx)).put(e.pub).put(ct).put(tag)
        val keys = hkdf(ByteArray(0), ck4, "gecit transport", 64)
        // Yanıtlayıcı: r->i ile gönderir, i->r ile alır.
        return msg.array() to Session(keys.copyOfRange(32, 64), keys.copyOfRange(0, 32), idx, ir.senderIdx)
    }

    /** İşaretsiz bayt sırasıyla karşılaştırma (Go bytes.Compare). */
    fun compare(a: ByteArray, b: ByteArray): Int {
        for (i in 0 until minOf(a.size, b.size)) {
            val x = a[i].toInt() and 0xff; val y = b[i].toInt() and 0xff
            if (x != y) return x - y
        }
        return a.size - b.size
    }

    /** Taşıma oturumu: bir yönde gönderme, diğer yönde alma anahtarı. */
    class Session(sendKey: ByteArray, recvKey: ByteArray, val localIdx: Int, val remoteIdx: Int) {
        private val sendKey = SecretKeySpec(sendKey, "AES")
        private val recvKey = SecretKeySpec(recvKey, "AES")
        val createdMs = System.currentTimeMillis()
        private val counter = AtomicLong(0)
        private val window = ReplayFilter()

        fun expired(nowMs: Long) = nowMs - createdMs > REJECT_AFTER_MS

        fun encrypt(payload: ByteArray, off: Int, len: Int): ByteArray {
            val ctr = counter.getAndIncrement()
            if (ctr >= MAX_COUNTER) throw CryptoException("counter")
            val out = ByteArray(DATA_HDR + len + 16)
            val bb = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
            out[0] = MSG_DATA
            bb.putInt(1, remoteIdx)
            bb.putLong(5, ctr)
            val nonce = ByteArray(12)
            ByteBuffer.wrap(nonce).order(ByteOrder.LITTLE_ENDIAN).putLong(4, ctr)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, sendKey, GCMParameterSpec(128, nonce))
            c.updateAAD(out, 0, DATA_HDR)
            c.doFinal(payload, off, len, out, DATA_HDR)
            return out
        }

        /** Çözülen yükü döner (keepalive için boş dizi). */
        fun decrypt(pkt: ByteArray, len: Int): ByteArray {
            if (len < DATA_HDR + 16) throw CryptoException("short")
            val bb = ByteBuffer.wrap(pkt).order(ByteOrder.LITTLE_ENDIAN)
            val ctr = bb.getLong(5)
            if (ctr < 0 || ctr >= MAX_COUNTER) throw CryptoException("counter")
            val nonce = ByteArray(12)
            ByteBuffer.wrap(nonce).order(ByteOrder.LITTLE_ENDIAN).putLong(4, ctr)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, recvKey, GCMParameterSpec(128, nonce))
            c.updateAAD(pkt, 0, DATA_HDR)
            val plain = try {
                c.doFinal(pkt, DATA_HDR, len - DATA_HDR)
            } catch (e: AEADBadTagException) {
                throw CryptoException("decrypt")
            }
            // Pencere yalnızca doğrulanmış paketten sonra güncellenir.
            synchronized(window) { if (!window.check(ctr)) throw CryptoException("replay") }
            return plain
        }
    }

    /** RFC 6479 tarzı kayan pencere (2048) — Go sürümüyle aynı mantık. */
    class ReplayFilter {
        private val blocks = 2048 / 64
        private val bitmap = LongArray(blocks)
        private var last = 0L
        private var init = false

        fun check(ctr: Long): Boolean {
            if (!init) {
                init = true; last = ctr
                bitmap[((ctr / 64) % blocks).toInt()] = bitmap[((ctr / 64) % blocks).toInt()] or (1L shl (ctr % 64).toInt())
                return true
            }
            if (ctr + 2048 - 64 <= last) return false
            if (ctr > last) {
                val cur = last / 64
                val diff = minOf(ctr / 64 - cur, blocks.toLong())
                for (i in 1..diff) bitmap[((cur + i) % blocks).toInt()] = 0
                last = ctr
            }
            val idx = ((ctr / 64) % blocks).toInt()
            val bit = 1L shl (ctr % 64).toInt()
            if (bitmap[idx] and bit != 0L) return false
            bitmap[idx] = bitmap[idx] or bit
            return true
        }
    }
}
