package app.gecit

// Kotlin istemcisi <-> Go sunucusu: TLS tüneli, kontrol kanalı, kuantum sonrası
// hibrit UDP el sıkışması ve iki yönde şifreli paket.

import app.gecit.proto.MeshCrypto
import app.gecit.proto.ServerUdp
import java.io.File
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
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

fun main(args: Array<String>) {
    val p = Profile.parse(File(args[0]).readText())
    val conn = TunnelConnection.open(p) { true }
    println("✓ TLS tüneli: ${conn.info.address}/${conn.info.prefix}")
    val static = MeshCrypto.KeyPair.generate()
    var hello: MeshControl.Hello? = null
    val gotHello = CountDownLatch(1)
    val ctl = MeshControl(p, { true }, static.pub) { h -> hello = h; gotHello.countDown() }
    thread(isDaemon = true) { ctl.loop() }
    if (!gotHello.await(20, TimeUnit.SECONDS)) fail("kontrol kanalından hello gelmedi")
    val h = hello!!
    println("✓ kontrol kanalı: sunucu UDP :${h.udpPort}, ağ geçidi ${h.gateway}")
    val reply = CountDownLatch(1)
    val udp = ServerUdp(DatagramSocket(), InetSocketAddress(p.host, h.udpPort), h.serverKey, static) { plain ->
        if (String(plain, Charsets.ISO_8859_1).contains("go-reply-udp")) reply.countDown()
    }
    udp.start()
    val until = System.currentTimeMillis() + 20_000
    while (!udp.active() && System.currentTimeMillis() < until) Thread.sleep(100)
    if (!udp.active()) fail("UDP el sıkışması tamamlanmadı (X25519 + ML-KEM-768)")
    println("✓ kuantum sonrası hibrit UDP el sıkışması tamam")
    val pkt = ipv4Udp(conn.info.address, "8.8.8.8", "kotlin-udp")
    val end = System.currentTimeMillis() + 30_000
    while (reply.count > 0 && System.currentTimeMillis() < end) {
        if (!udp.send(pkt, pkt.size)) fail("UDP gönderilemedi")
        reply.await(500, TimeUnit.MILLISECONDS)
    }
    if (reply.count > 0) fail("Go sunucusunun cevabı UDP'den gelmedi")
    println("✓ iki yönde şifreli UDP paketi")
    File(args[1]).writeText("ok")
    udp.close(); ctl.stop(); conn.close()
    exitProcess(0)
}
