package app.gecit

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.Gravity
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

class MainActivity : Activity() {
    private lateinit var gate: GateView
    private lateinit var status: TextView
    private lateinit var err: TextView
    private lateinit var stats: TextView
    private lateinit var profileLabel: TextView
    private lateinit var linkBox: LinearLayout
    private lateinit var link: EditText
    private lateinit var full: CheckBox
    private val ui = Handler(Looper.getMainLooper())
    private val tick = object : Runnable { override fun run() { render(); ui.postDelayed(this, 1000) } }

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        val d = resources.displayMetrics.density
        val pad = (24 * d).toInt()
        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; gravity = Gravity.CENTER_HORIZONTAL; setPadding(pad, pad * 2, pad, pad) }
        gate = GateView(this).apply { setOnClickListener { toggle() } }
        status = TextView(this).apply { textSize = 16f; gravity = Gravity.CENTER; setPadding(0, pad / 2, 0, 0) }
        err = TextView(this).apply { textSize = 14f; gravity = Gravity.CENTER; setTextColor(0xFFB8322A.toInt()) }
        stats = TextView(this).apply { textSize = 15f; gravity = Gravity.CENTER; setPadding(0, pad, 0, pad) }
        profileLabel = TextView(this).apply { textSize = 14f; gravity = Gravity.CENTER }
        full = CheckBox(this).apply {
            text = getString(R.string.full_tunnel)
            setOnCheckedChangeListener { _, v -> Profile.load(this@MainActivity)?.let { Profile.save(this@MainActivity, it.copy(fullTunnel = v)) } }
        }
        val change = Button(this, null, android.R.attr.borderlessButtonStyle).apply {
            text = getString(R.string.change); setOnClickListener { linkBox.visibility = android.view.View.VISIBLE }
        }
        link = EditText(this).apply { hint = getString(R.string.paste_hint); inputType = InputType.TYPE_TEXT_VARIATION_URI; isSingleLine = true }
        linkBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(TextView(this@MainActivity).apply { text = getString(R.string.paste_label) })
            addView(link)
            addView(Button(this@MainActivity).apply { text = getString(R.string.save); setOnClickListener { saveLink(link.text.toString()) } })
        }
        listOf(gate, status, err, stats, profileLabel, full, change, linkBox).forEach { col.addView(it) }
        setContentView(ScrollView(this).apply { addView(col) })
        if (Build.VERSION.SDK_INT >= 33) requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        handleIntent(intent)
    }

    override fun onNewIntent(i: Intent) { super.onNewIntent(i); handleIntent(i) }

    private fun handleIntent(i: Intent?) {
        i?.data?.takeIf { it.scheme == "gecit" }?.let { saveLink(it.toString()) }
    }

    private fun saveLink(s: String) {
        val p = Profile.parse(s)
        if (p == null) { Toast.makeText(this, R.string.bad_link, Toast.LENGTH_LONG).show(); return }
        Profile.save(this, p); link.setText("")
        Toast.makeText(this, R.string.saved, Toast.LENGTH_SHORT).show()
        render()
    }

    override fun onResume() { super.onResume(); ui.post(tick) }
    override fun onPause() { super.onPause(); ui.removeCallbacks(tick) }

    private fun toggle() {
        when (GecitVpnService.state) {
            GecitVpnService.State.CONNECTED, GecitVpnService.State.CONNECTING ->
                startService(Intent(this, GecitVpnService::class.java).setAction(GecitVpnService.ACTION_DISCONNECT))
            else -> {
                if (Profile.load(this) == null) return
                val ask = VpnService.prepare(this)
                if (ask != null) startActivityForResult(ask, 7) else start()
            }
        }
    }

    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    override fun onActivityResult(req: Int, res: Int, data: Intent?) {
        if (req == 7 && res == RESULT_OK) start()
    }

    private fun start() {
        val i = Intent(this, GecitVpnService::class.java).setAction(GecitVpnService.ACTION_CONNECT)
        startForegroundService(i)
    }

    private fun fmt(n: Long): String {
        var v = n.toDouble(); val u = arrayOf("B", "KB", "MB", "GB", "TB"); var i = 0
        while (v >= 1024 && i < u.size - 1) { v /= 1024; i++ }
        return if (i == 0) "$n B" else "%.1f %s".format(v, u[i])
    }

    private fun render() {
        val p = Profile.load(this)
        val st = GecitVpnService.state
        gate.state = st
        gate.label = getString(when (st) {
            GecitVpnService.State.CONNECTED -> R.string.disconnect
            GecitVpnService.State.CONNECTING -> R.string.connecting
            else -> R.string.connect
        })
        gate.isEnabled = p != null
        status.text = if (p == null) getString(R.string.no_profile) else getString(when (st) {
            GecitVpnService.State.CONNECTED -> R.string.st_connected
            GecitVpnService.State.CONNECTING -> R.string.st_connecting
            GecitVpnService.State.ERROR -> R.string.st_error
            else -> R.string.st_disconnected
        })
        err.text = if (st == GecitVpnService.State.ERROR || st == GecitVpnService.State.CONNECTING) GecitVpnService.error ?: "" else ""
        stats.text = if (st == GecitVpnService.State.CONNECTED)
            "${getString(R.string.ip)}: ${GecitVpnService.tunnelIp}\n${getString(R.string.down)}: ${fmt(GecitVpnService.rx.get())}   ${getString(R.string.up)}: ${fmt(GecitVpnService.tx.get())}\n" +
                getString(if (GecitVpnService.udpActive) R.string.via_udp else R.string.via_tls) +
                (if (GecitVpnService.peersTotal > 0) "\n" + getString(R.string.devices_line, GecitVpnService.peersTotal, GecitVpnService.peersDirect) else "")
        else ""
        profileLabel.text = p?.let { getString(R.string.profile_label, "${it.name} (${it.host})") } ?: ""
        full.visibility = if (p == null) android.view.View.GONE else android.view.View.VISIBLE
        if (p != null && full.isChecked != p.fullTunnel) full.isChecked = p.fullTunnel
        full.isEnabled = st == GecitVpnService.State.DISCONNECTED || st == GecitVpnService.State.ERROR
        if (p == null) linkBox.visibility = android.view.View.VISIBLE
        else if (link.text.isEmpty() && !link.hasFocus()) linkBox.visibility = android.view.View.GONE
    }
}
