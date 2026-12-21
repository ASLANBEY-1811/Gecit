package app.gecit
// JVM üzerinde Android Tunnel.kt'yi Go sunucusuna karşı deneyen test düzeneği
data class Profile(val name: String, val host: String, val port: Int, val sni: String, val pin: String, val token: String, val fullTunnel: Boolean)
fun main(args: Array<String>) {
    val (host, port, sni, pin, token) = args
    val p = Profile("t", host, port.toInt(), sni, pin, token, true)
    val c = TunnelConnection.open(p) { true }
    println("INFO ${c.info}")
    // 10.8.0.2 -> 8.8.8.8 UDP paketi gönder
    val pkt = ByteArray(28 + 5)
    pkt[0] = 0x45; pkt[3] = pkt.size.toByte(); pkt[8] = 64; pkt[9] = 17
    byteArrayOf(10,8,0,2).copyInto(pkt, 12); byteArrayOf(10,8,0,1).copyInto(pkt, 16)
    // UDP 40000 -> 9999, sağlama toplamı 0 (IPv4'te izinli)
    pkt[20] = (40000 shr 8).toByte(); pkt[21] = (40000 and 0xff).toByte(); pkt[22] = (9999 shr 8).toByte(); pkt[23] = (9999 and 0xff).toByte()
    pkt[25] = (8 + 5).toByte()
    "KOTLN".toByteArray().copyInto(pkt, 28)
    var sum = 0
    for (i in 0 until 20 step 2) sum += ((pkt[i].toInt() and 0xff) shl 8) or (pkt[i+1].toInt() and 0xff)
    while (sum shr 16 != 0) sum = (sum and 0xffff) + (sum shr 16)
    sum = sum.inv() and 0xffff
    pkt[10] = (sum shr 8).toByte(); pkt[11] = (sum and 0xff).toByte()
    c.send(pkt, pkt.size); c.keepalive()
    Thread.sleep(500)
    if (args.size > 5) {
        try { TunnelConnection.open(p.copy(token = "yanlis")) { true }; println("BADTOKEN-ACCEPTED") } catch (e: AuthException) { println("BADTOKEN-REJECTED") }
        try { TunnelConnection.open(p.copy(pin = "0".repeat(64))) { true }; println("BADPIN-ACCEPTED") } catch (e: PinException) { println("BADPIN-REJECTED") } catch (e: Exception) { println("BADPIN-OTHER $e") }
    }
    c.close()
}
