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
import java.io.FileInputStream
import java.io.FileOutputStream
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
        val rx = AtomicLong()
        val tx = AtomicLong()
    }

    @Volatile private var running = false
    private var worker: Thread? = null
    @Volatile private var tun: ParcelFileDescriptor? = null
    private val current = AtomicReference<TunnelConnection?>()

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
        current.getAndSet(null)?.close()
        worker?.interrupt()
        try { tun?.close() } catch (_: Exception) {}
        tun = null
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
                    startTunReader(tun!!)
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
                    val c = current.get() ?: continue
                    try { c.send(buf, n); tx.addAndGet(n.toLong()) } catch (e: Exception) { c.close() }
                }
            } catch (_: Exception) {}
        }, "gecit-tun").start()
    }

    private fun pump(c: TunnelConnection, fd: ParcelFileDescriptor) {
        val out = FileOutputStream(fd.fileDescriptor)
        val ka = Thread({
            try { while (true) { Thread.sleep(20_000); c.keepalive() } } catch (_: Exception) {}
        }, "gecit-keepalive").apply { isDaemon = true; start() }
        try {
            val buf = ByteArray(65535)
            while (running) {
                val n = c.receive(buf)
                if (n == 0) continue
                rx.addAndGet(n.toLong())
                out.write(buf, 0, n)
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
