package app.gecit

// Kotlin (Android protokol katmanı) <-> Go sunucusu birlikte çalışma testi.
//   udp <uri> <done>                 : sunucuya kuantum sonrası UDP hızlı yol
//   mesh <uri> <done> <role> <pub>   : Go eşiyle doğrudan P2P (role: initiator|responder)
//   login <hedef> <done> <kod>       : hesapla giriş (kodu dosyaya yazar, onayı bekler, tünel kurar)

import app.gecit.proto.Ip
import app.gecit.proto.Mesh
import app.gecit.proto.MeshCrypto
import app.gecit.proto.Prefix
import java.io.File
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.system.exitProcess

fun ipv4Udp(src: String, dst: String, payload: String): ByteArray {
    val body = payload.toByteArray()
    val p = ByteArray(28 + body.size)
    p[0] = 0x45; p[8] = 64; p[9] = 17
    p[2] = (p.size shr 8).toByte(); p[3] = p.size.toByte()
    InetAddress.getByName(src).address.copyInto(p, 12)
    InetAddress.getByName(dst).address.copyInto(p, 16)
    p[25] = (8 + body.size).toByte()
    body.copyInto(p, 28)
    return p
}

fun fail(msg: String): Nothing { System.err.println("HATA: $msg"); exitProcess(1) }

fun waitFor(ms: Long, cond: () -> Boolean): Boolean {
    val end = System.currentTimeMillis() + ms
    while (!cond()) { if (System.currentTimeMillis() > end) return false; Thread.sleep(100) }
    return true
}

fun main(args: Array<String>) {
    val mode = args[0]
    if (mode == "login") {
        val l = Login(File(args[1]).readText().trim())
        val c = l.start("Pixel 9 Pro")
        File(args[3]).writeText(c.userCode)
        println("✓ giriş kodu alındı: ${c.userCode}")
        val uri = l.await(c) { false } ?: fail("giriş iptal")
        val p = Profile.parse(uri) ?: fail("geçersiz bağlantı adresi")
        println("✓ onaylandı, profil: ${p.name}")
        val conn = TunnelConnection.open(p) { true }
        println("✓ hesapla alınan adresle tünel: ${conn.info.address}")
        conn.close()
        File(args[2]).writeText("ok")
        exitProcess(0)
    }
    val p = Profile.parse(File(args[1]).readText()) ?: fail("geçersiz uri")
    val conn = TunnelConnection.open(p) { true }
    println("✓ TLS tüneli: ${conn.info.address}/${conn.info.prefix}")
    var static = MeshCrypto.KeyPair.generate()
    if (mode == "mesh") { // istenen rolü anahtar sırasıyla seç
        val other = Base64.getDecoder().decode(File(args[4]).readText().trim())
        val wantInit = args[3] == "initiator"
        while ((MeshCrypto.compare(static.pub, other) < 0) != wantInit) static = MeshCrypto.KeyPair.generate()
    }
    val self = Ip.parse(conn.info.address)!!
    val reply = CountDownLatch(1)
    val want = if (mode == "mesh") "go-p2p" else "go-reply-udp"
    val mesh = Mesh(DatagramSocket(), static, self, Prefix(self, conn.info.prefix), InetAddress.getByName(p.host), mode == "mesh") { plain ->
        if (String(plain, Charsets.ISO_8859_1).contains(want)) reply.countDown()
    }
    mesh.start()
    val ctl = MeshControl(p, { true }, static.pub, mode == "mesh", { mesh.localEndpoints() }, mesh::onHello, mesh::onPeers)
    thread(isDaemon = true) { ctl.loop() }
    if (!waitFor(20_000) { mesh.udpActive() }) fail("sunucuya UDP el sıkışması tamamlanmadı")
    println("✓ sunucuya kuantum sonrası UDP hızlı yol")
    val pkt: ByteArray
    if (mode == "mesh") {
        val relay = args.size > 5 && args[5] == "relay"
        if (relay) {
            if (!waitFor(30_000) { mesh.peerInfo().any { it.name == "beta" && it.relay == "Frankfurt" } })
                fail("beta ile aktarıcı üzerinden bağlantı kurulamadı (${args[3]}); aktarıcı: ${mesh.home?.name}")
            println("✓ beta ile aktarıcı üzerinden uçtan uca şifreli bağlantı (telefon ${args[3]}, ${"%.1f".format(mesh.home!!.rttMs)} ms)")
        } else {
            if (!waitFor(30_000) { mesh.peerInfo().any { it.name == "beta" && it.direct } }) fail("beta ile doğrudan P2P kurulamadı (${args[3]})")
            println("✓ beta ile doğrudan P2P (telefon ${args[3]})")
        }
        pkt = ipv4Udp(conn.info.address, "10.8.0.3", "kotlin-p2p")
    } else {
        pkt = ipv4Udp(conn.info.address, "8.8.8.8", "kotlin-udp")
    }
    val end = System.currentTimeMillis() + 30_000
    while (reply.count > 0 && System.currentTimeMillis() < end) {
        if (!mesh.send(pkt, pkt.size)) fail("UDP/P2P gönderilemedi")
        reply.await(500, TimeUnit.MILLISECONDS)
    }
    if (reply.count > 0) fail("Go tarafının paketi gelmedi")
    println("✓ iki yönde şifreli paket ($mode)")
    File(args[2]).writeText("ok")
    mesh.close(); ctl.stop(); conn.close()
    exitProcess(0)
}
