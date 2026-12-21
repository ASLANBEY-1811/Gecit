package app.gecit

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import app.gecit.proto.Ip
import app.gecit.proto.Mesh
import app.gecit.proto.MeshCrypto
import app.gecit.proto.Prefix
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class GecitVpnService : VpnService() {
    enum class State { DISCONNECTED, CONNECTING, CONNECTED, ERROR }

    companion object {
        const val ACTION_CONNECT = "app.gecit.CONNECT"
        const val ACTION_DISCONNECT = "app.gecit.DISCONNECT"
        @Volatile var state = State.DISCONNECTED
        @Volatile var error: String? = null
        @Volatile var tunnelIp: String? = null
        @Volatile var udpActive = false
        @Volatile var peersDirect = 0
        @Volatile var peersTotal = 0
        @Volatile var peers: List<Mesh.PeerInfo> = emptyList()
        val rx = AtomicLong()
        val tx = AtomicLong()
    }

    @Volatile private var running = false
    private var worker: Thread? = null
    @Volatile private var tun: ParcelFileDescriptor? = null
    private val current = AtomicReference<TunnelConnection?>()
    // Mesh motoru: sunucuya UDP hızlı yol + cihazlar arası P2P; kontrol kanalı anahtar ve eşleri bildirir.
    @Volatile private var control: MeshControl? = null
    @Volatile private var mesh: Mesh? = null
    private val tunWriteLock = Any()
    @Volatile private var tunOut: FileOutputStream? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) { stop(); return START_NOT_STICKY }
        val p = Profile.load(this) ?: return START_NOT_STICKY
        startForegroundCompat(p)
        if (!running) {
            running = true
            worker = Thread({ loop(p) }, "gecit-tunnel").apply { start() }
        }
        return START_STICKY
    }

    override fun onRevoke() { stop() }
    override fun onDestroy() { stop(); super.onDestroy() }

    private fun stop() {
        running = false
        // Kapatma ağa son mesajı gönderir (TLS close_notify): Android ana iş parçacığında ağ
        // işlemine izin vermez (NetworkOnMainThreadException), bu yüzden ayrı iş parçacığında.
        val c = control; control = null
        val m = mesh; mesh = null
        val conn = current.getAndSet(null)
        val t = tun; tun = null
        udpActive = false; peersDirect = 0; peersTotal = 0; peers = emptyList()
        worker?.interrupt()
        Thread({
            try { c?.stop() } catch (_: Exception) {}
            try { m?.close() } catch (_: Exception) {}
            try { conn?.close() } catch (_: Exception) {}
            try { t?.close() } catch (_: Exception) {}
        }, "gecit-stop").start()
        state = State.DISCONNECTED; tunnelIp = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun loop(p: Profile) {
        var backoff = 1000L
        rx.set(0); tx.set(0); error = null
        while (running) {
            state = State.CONNECTING
            var conn: TunnelConnection? = null
            try {
                conn = TunnelConnection.open(p) { protect(it) }
                if (tun == null) {
                    tun = establish(p, conn.info) ?: throw java.io.IOException("VPN permission missing")
                    tunOut = FileOutputStream(tun!!.fileDescriptor)
                    startTunReader(tun!!)
                    startMesh(p, conn.info)
                }
                current.set(conn)
                tunnelIp = conn.info.address
                state = State.CONNECTED; error = null
                backoff = 1000
                pump(conn, tun!!)
            } catch (e: AuthException) {
                error = getString(R.string.auth_failed); state = State.ERROR; running = false
            } catch (e: PinException) {
                error = getString(R.string.pin_failed); state = State.ERROR; running = false
            } catch (e: Exception) {
                if (!running) break
                error = e.message
                state = State.CONNECTING
                try { Thread.sleep(backoff) } catch (_: InterruptedException) { break }
                backoff = minOf(backoff * 2, 30_000)
            } finally {
                current.compareAndSet(conn, null)
                conn?.close()
            }
        }
        if (state == State.ERROR) {
            try { tun?.close() } catch (_: Exception) {}
            tun = null
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun establish(p: Profile, i: TunnelInfo): ParcelFileDescriptor? {
        val b = Builder().setSession("Geçit").setMtu(i.mtu).addAddress(i.address, i.prefix)
        for ((dst, bits) in i.routes) b.addRoute(dst, bits)
        if (p.fullTunnel) {
            b.addRoute("0.0.0.0", 0)
            // IPv6 sızıntısını önle: tüm IPv6 trafiğini tünele alıp düşür.
            b.addAddress("fd67:6563:6974::2", 64).addRoute("::", 0)
        }
        // DNS: tam tünelde tüm sorgular; MagicDNS varsa cihaz adları (ör. ev-pc.gecit) da çözülür.
        if (p.fullTunnel || i.domain != null) i.dns?.let { b.addDnsServer(it) }
        i.domain?.let { b.addSearchDomain(it) }
        b.addDisallowedApplication(packageName)
        b.setConfigureIntent(PendingIntent.getActivity(this, 0,
            Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
        return b.establish()
    }

    /** TUN'dan okuyup o anki bağlantıya gönderir; bağlantı yokken paketler düşer. */
    private fun startTunReader(fd: ParcelFileDescriptor) {
        Thread({
            val inp = FileInputStream(fd.fileDescriptor)
            val buf = ByteArray(65535)
            try {
                while (running) {
                    val n = inp.read(buf)
                    if (n <= 0) continue
                    if (buf[0].toInt() ushr 4 != 4) continue // IPv6: düşür
                    // Önce doğrudan eş (P2P) ya da sunucuya UDP hızlı yol; yoksa TLS tüneli.
                    val m = mesh
                    if (m != null) {
                        m.filter.recordOut(buf, n) // kendi başlattığımız akışların cevapları içeri alınsın
                        if (m.send(buf, n)) { tx.addAndGet(n.toLong()); continue }
                    }
                    val c = current.get() ?: continue
                    try { c.send(buf, n); tx.addAndGet(n.toLong()) } catch (e: Exception) { c.close() }
                }
            } catch (_: Exception) {}
        }, "gecit-tun").start()
    }

    private fun writeTun(b: ByteArray, len: Int) {
        val out = tunOut ?: return
        synchronized(tunWriteLock) { out.write(b, 0, len) }
    }

    /** Mesh motorunu başlatır: sunucuya UDP hızlı yol + (açıksa) cihazlar arası P2P. */
    private fun startMesh(p: Profile, info: TunnelInfo) {
        val self = Ip.parse(info.address) ?: return
        try {
            val static = MeshCrypto.KeyPair.generate()
            val sock = DatagramSocket()
            protect(sock)
            val m = Mesh(sock, static, self, Prefix(self, info.prefix), InetAddress.getByName(p.host), p.mesh) { plain ->
                rx.addAndGet(plain.size.toLong())
                try { writeTun(plain, plain.size) } catch (_: Exception) {}
            }
            m.start()
            mesh = m
            val ctl = MeshControl(p, { protect(it) }, static.pub, p.mesh, { m.localEndpoints() }, m::onHello, m::onPeers)
            control = ctl
            Thread({ ctl.loop() }, "gecit-control").apply { isDaemon = true; start() }
        } catch (_: Exception) { return }
        Thread({ // arayüz için durum
            while (running) {
                val m = mesh
                udpActive = m?.udpActive() == true
                val ps = m?.peerInfo().orEmpty()
                peers = ps
                peersTotal = ps.size
                peersDirect = ps.count { it.direct || it.relay != null } // doğrudan ya da aktarıcı (uçtan uca şifreli)
                try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
            }
            udpActive = false
        }, "gecit-mesh-status").apply { isDaemon = true; start() }
    }

    private fun pump(c: TunnelConnection, fd: ParcelFileDescriptor) {
        val ka = Thread({
            try { while (true) { Thread.sleep(20_000); c.keepalive() } } catch (_: Exception) {}
        }, "gecit-keepalive").apply { isDaemon = true; start() }
        try {
            val buf = ByteArray(65535)
            while (running) {
                val n = c.receive(buf)
                if (n == 0) continue
                rx.addAndGet(n.toLong())
                writeTun(buf, n)
            }
        } finally { ka.interrupt() }
    }

    private fun startForegroundCompat(p: Profile) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel("vpn", getString(R.string.notif_channel), NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val n = Notification.Builder(this, "vpn")
            .setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.notif_text, p.name))
            .setContentIntent(open).setOngoing(true).build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(1, n)
    }
}
