package app.gecit

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.Locale
import java.util.UUID

/**
 * İki ekran:
 *  - Giriş: e-posta + parola (ya da yeni hesap). Her cihazda aynı hesapla giriş yapılır,
 *    hepsi kendiliğinden aynı yalıtılmış ağa katılır.
 *  - Ana ekran: bağlan kemeri, durum, hız ve "Cihazlarım" listesi.
 */
class MainActivity : Activity() {
    private val ui = Handler(Looper.getMainLooper())
    private val tick = object : Runnable { override fun run() { renderMain(); ui.postDelayed(this, 1000) } }
    private val d by lazy { resources.displayMetrics.density }
    private fun dp(v: Int) = (v * d).toInt()
    private fun c(id: Int) = getColor(id)
    private val prefs by lazy { getSharedPreferences("gecit", MODE_PRIVATE) }
    private val tr get() = Locale.getDefault().language == "tr"

    // ana ekran
    private var gate: GateView? = null
    private lateinit var status: TextView
    private lateinit var err: TextView
    private lateinit var statsCard: LinearLayout
    private lateinit var statDown: TextView
    private lateinit var statUp: TextView
    private lateinit var statIp: TextView
    private lateinit var statPath: TextView
    private lateinit var full: Switch
    private lateinit var devList: LinearLayout
    private lateinit var devHint: TextView

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        if (Build.VERSION.SDK_INT >= 33) requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        showScreen()
        handleIntent(intent)
    }

    override fun onNewIntent(i: Intent) { super.onNewIntent(i); handleIntent(i) }
    override fun onResume() { super.onResume(); ui.post(tick) }
    override fun onPause() { super.onPause(); ui.removeCallbacks(tick) }

    private fun handleIntent(i: Intent?) {
        i?.data?.takeIf { it.scheme == "gecit" }?.let { addLink(it.toString()) }
    }

    private fun showScreen() {
        gate = null
        lastDevices = null
        setContentView(if (Profile.load(this) == null) buildLogin() else buildMain())
        renderMain()
    }

    // ---------------- ortak parçalar ----------------

    private fun rounded(color: Int, radius: Int, stroke: Int? = null) = GradientDrawable().apply {
        setColor(color); cornerRadius = dp(radius).toFloat(); stroke?.let { setStroke(dp(1), it) }
    }

    private fun text(size: Float, color: Int = c(R.color.ink), bold: Boolean = false, s: CharSequence = "") =
        TextView(this).apply {
            textSize = size; setTextColor(color); text = s
            if (bold) typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            setLineSpacing(0f, 1.15f)
        }

    private fun lp(w: Int = ViewGroup.LayoutParams.MATCH_PARENT, h: Int = ViewGroup.LayoutParams.WRAP_CONTENT,
                   top: Int = 0, bottom: Int = 0) = LinearLayout.LayoutParams(w, h).apply { topMargin = dp(top); bottomMargin = dp(bottom) }

    private fun logo(size: Int) = ImageView(this).apply {
        setImageResource(R.drawable.ic_mark)
        background = rounded(c(R.color.logo_bg), size / 4)
        scaleType = ImageView.ScaleType.FIT_CENTER
        val pad = dp(size) / 9
        setPadding(pad, pad, pad, pad)
        layoutParams = LinearLayout.LayoutParams(dp(size), dp(size))
        contentDescription = getString(R.string.app_name)
    }

    private fun field(label: String, hint: String, type: Int): Pair<LinearLayout, EditText> {
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val l = text(14f, c(R.color.muted), s = label)
        val e = EditText(this).apply {
            this.hint = hint; inputType = type; isSingleLine = true; textSize = 16f
            contentDescription = label // ekran okuyucular (ve otomatik testler) alanı adıyla bulur
            setTextColor(c(R.color.ink)); setHintTextColor(c(R.color.muted))
            background = rounded(c(R.color.bg), 12, c(R.color.line))
            setPadding(dp(14), dp(12), dp(14), dp(12))
        }
        box.addView(l, lp(bottom = 6)); box.addView(e, lp())
        return box to e
    }

    private fun primary(label: String, onClick: () -> Unit) = Button(this, null, 0, android.R.style.Widget_Material_Button_Borderless).apply {
        text = label; isAllCaps = false; textSize = 16f
        setTextColor(c(R.color.on_cobalt)); typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        background = rounded(c(R.color.cobalt), 14)
        stateListAnimator = null
        minHeight = dp(52)
        setOnClickListener { onClick() }
    }

    private fun linkButton(label: String, onClick: () -> Unit) = TextView(this).apply {
        text = label; textSize = 15f; setTextColor(c(R.color.cobalt)); gravity = Gravity.CENTER
        setPadding(dp(8), dp(12), dp(8), dp(12)); isClickable = true; isFocusable = true
        val ta = obtainStyledAttributes(intArrayOf(android.R.attr.selectableItemBackground))
        foreground = ta.getDrawable(0); ta.recycle()
        setOnClickListener { onClick() }
    }

    private fun card() = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = rounded(c(R.color.surface), 20, c(R.color.line))
        setPadding(dp(20), dp(20), dp(20), dp(20))
    }

    private fun scroll(content: View) = ScrollView(this).apply {
        isFillViewport = true
        addView(content)
        setOnApplyWindowInsetsListener { v, ins ->
            @Suppress("DEPRECATION")
            v.setPadding(0, ins.systemWindowInsetTop, 0, ins.systemWindowInsetBottom); ins
        }
    }

    /** Sunucu iletileri "Türkçe / English" biçimindedir. */
    private fun serverMsg(m: String?): String {
        if (m == null) return ""
        val i = m.indexOf(" / ")
        return if (i < 0) m else if (tr) m.substring(0, i) else m.substring(i + 3)
    }

    private fun hideKeyboard(v: View) {
        (getSystemService(INPUT_METHOD_SERVICE) as InputMethodManager).hideSoftInputFromWindow(v.windowToken, 0)
    }

    // ---------------- giriş ekranı ----------------

    private var signup = false

    private fun buildLogin(): View {
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(24), dp(40), dp(24), dp(24))
        }
        col.addView(logo(76))
        col.addView(text(32f, bold = true, s = getString(R.string.app_name)).apply { gravity = Gravity.CENTER },
            lp(top = 18).apply { width = ViewGroup.LayoutParams.WRAP_CONTENT })
        col.addView(text(16f, c(R.color.muted), s = getString(R.string.tagline)).apply { gravity = Gravity.CENTER }, lp(top = 6, bottom = 28))

        val card = card()
        // Giriş yap | Hesap oluştur
        val seg = LinearLayout(this).apply { background = rounded(c(R.color.bg), 12); setPadding(dp(4), dp(4), dp(4), dp(4)) }
        val tLogin = text(15f, bold = true, s = getString(R.string.tab_login)).apply { gravity = Gravity.CENTER; setPadding(0, dp(10), 0, dp(10)) }
        val tSign = text(15f, bold = true, s = getString(R.string.tab_signup)).apply { gravity = Gravity.CENTER; setPadding(0, dp(10), 0, dp(10)) }
        seg.addView(tLogin, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        seg.addView(tSign, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        card.addView(seg, lp(bottom = 18))

        val (emailBox, email) = field(getString(R.string.email), "ad@ornek.com",
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS)
        email.setText(prefs.getString("email", ""))
        val (passBox, pass) = field(getString(R.string.password), "", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
        val passLabel = passBox.getChildAt(0) as TextView
        card.addView(emailBox, lp(bottom = 14)); card.addView(passBox, lp(bottom = 14))

        // Sunucu: merkezi hizmet adresi derlemeye gömülüyse gizli ("Kendi sunucum" altında)
        val defServer = BuildConfig.DEFAULT_SERVER
        val (serverBox, server) = field(getString(R.string.server), getString(R.string.server_hint), InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        server.setText(prefs.getString("server", null) ?: defServer)
        serverBox.addView(text(13f, c(R.color.muted), s = getString(R.string.server_help)), lp(top = 6))
        serverBox.visibility = if (defServer.isEmpty() || prefs.getString("server", defServer) != defServer) View.VISIBLE else View.GONE
        card.addView(serverBox, lp(bottom = 14))

        val error = text(14f, c(R.color.red)).apply { visibility = View.GONE }
        card.addView(error, lp(bottom = 10))
        lateinit var go: Button
        go = primary(getString(R.string.do_login)) {
            hideKeyboard(go)
            val e = email.text.toString().trim(); val p = pass.text.toString(); val sv = server.text.toString().trim()
            val problem = when {
                e.isEmpty() -> getString(R.string.err_email)
                p.isEmpty() -> getString(R.string.err_password)
                sv.isEmpty() -> { serverBox.visibility = View.VISIBLE; getString(R.string.err_server) }
                else -> null
            }
            if (problem != null) { error.text = problem; error.visibility = View.VISIBLE; return@primary }
            error.visibility = View.GONE
            go.isEnabled = false; go.text = getString(R.string.working); go.alpha = 0.7f
            doLogin(sv, e, p, signup) { msg ->
                go.isEnabled = true; go.alpha = 1f
                go.text = getString(if (signup) R.string.do_signup else R.string.do_login)
                error.text = msg; error.visibility = View.VISIBLE
            }
        }
        card.addView(go, lp())
        pass.setOnEditorActionListener { _, a, _ -> if (a == EditorInfo.IME_ACTION_DONE) { go.performClick(); true } else false }

        fun setMode(s: Boolean) {
            signup = s
            tLogin.background = if (!s) rounded(c(R.color.surface), 9) else null
            tSign.background = if (s) rounded(c(R.color.surface), 9) else null
            tLogin.setTextColor(c(if (!s) R.color.ink else R.color.muted))
            tSign.setTextColor(c(if (s) R.color.ink else R.color.muted))
            passLabel.text = getString(if (s) R.string.password_new else R.string.password)
            pass.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            go.text = getString(if (s) R.string.do_signup else R.string.do_login)
            error.visibility = View.GONE
        }
        tLogin.setOnClickListener { setMode(false) }
        tSign.setOnClickListener { setMode(true) }
        setMode(false)
        col.addView(card, lp())

        col.addView(text(14f, c(R.color.muted), s = getString(R.string.same_account)).apply { gravity = Gravity.CENTER }, lp(top = 18))

        // Gelişmiş: kendi sunucum / bağlantı adresi
        val adv = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; gravity = Gravity.CENTER_HORIZONTAL }
        if (defServer.isNotEmpty()) adv.addView(linkButton(getString(R.string.own_server)) {
            serverBox.visibility = if (serverBox.visibility == View.VISIBLE) View.GONE else View.VISIBLE
        })
        val linkBox = card().apply { visibility = View.GONE }
        val (lb, link) = field(getString(R.string.paste_label), getString(R.string.paste_hint), InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        linkBox.addView(lb, lp(bottom = 12))
        linkBox.addView(primary(getString(R.string.save)) { addLink(link.text.toString()) }, lp())
        adv.addView(linkButton(getString(R.string.add_link)) {
            linkBox.visibility = if (linkBox.visibility == View.VISIBLE) View.GONE else View.VISIBLE
            if (linkBox.visibility == View.VISIBLE) link.requestFocus()
        })
        adv.addView(linkBox, lp(top = 8))
        col.addView(adv, lp(top = 12))
        return scroll(col)
    }

    private fun doLogin(server: String, email: String, pass: String, signup: Boolean, onError: (String) -> Unit) {
        val install = prefs.getString("install_id", null) ?: UUID.randomUUID().toString().also { prefs.edit().putString("install_id", it).apply() }
        val device = (Build.MODEL ?: "android").ifBlank { "android" }
        Thread {
            val res = runCatching { Login(server).appLogin(email, pass, signup, device, install) }
            ui.post {
                res.onSuccess { r ->
                    val p = Profile.parse(r.uri)
                    if (p == null) { onError(getString(R.string.bad_link)); return@post }
                    Profile.save(this, p)
                    prefs.edit().putString("email", r.email).putString("server", server).apply()
                    showScreen()
                    toggle() // giriş yapınca hemen bağlan
                }.onFailure { e -> onError(loginError(e)) }
            }
        }.start()
    }

    private fun loginError(e: Throwable): String = when {
        e is PinException -> getString(R.string.err_pin)
        e is UnknownHostException || e is ConnectException || e is SocketTimeoutException -> getString(R.string.err_network)
        e is Login.LoginException && e.message == "not_enabled" -> getString(R.string.login_not_enabled)
        e is Login.LoginException && e.message == "ip_needs_fingerprint" -> getString(R.string.login_ip_fp)
        e is Login.LoginException && (e.message == "address" || e.message == "fingerprint") -> getString(R.string.login_bad_address)
        e is Login.LoginException -> serverMsg(e.message)
        e is java.io.IOException -> getString(R.string.err_network)
        else -> e.message ?: e.javaClass.simpleName
    }

    private fun addLink(s: String) {
        val p = Profile.parse(s.trim())
        if (p == null) { Toast.makeText(this, R.string.bad_link, Toast.LENGTH_LONG).show(); return }
        Profile.save(this, p)
        Toast.makeText(this, R.string.saved, Toast.LENGTH_SHORT).show()
        showScreen()
    }

    // ---------------- ana ekran ----------------

    private fun buildMain(): View {
        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(12), dp(20), dp(24)) }
        // üst çubuk: logo + ad + hesap
        val top = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        top.addView(logo(34))
        top.addView(text(21f, bold = true, s = getString(R.string.app_name)), LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(12) })
        val acct = text(14f, c(R.color.ink), bold = true, s = getString(R.string.account)).apply {
            background = rounded(c(R.color.surface), 18, c(R.color.line)); setPadding(dp(16), dp(8), dp(16), dp(8))
            setOnClickListener { accountMenu(this) }
        }
        top.addView(acct)
        col.addView(top, lp(bottom = 8))

        // kemer
        val g = GateView(this).apply { setOnClickListener { toggle() } }
        gate = g
        col.addView(FrameLayout(this).apply { addView(g, FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.CENTER)) }, lp(top = 16))
        status = text(18f, bold = true).apply { gravity = Gravity.CENTER }
        col.addView(status, lp(top = 6))
        err = text(14f, c(R.color.red)).apply { gravity = Gravity.CENTER }
        col.addView(err, lp(top = 4))

        // istatistikler
        statsCard = card()
        val row1 = LinearLayout(this)
        fun stat(label: Int): TextView {
            val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            box.addView(text(13f, c(R.color.muted), s = getString(label)))
            val v = text(19f, bold = true)
            box.addView(v, lp(top = 2))
            row1.addView(box, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            return v
        }
        statDown = stat(R.string.down); statUp = stat(R.string.up)
        statsCard.addView(row1)
        val row2 = LinearLayout(this)
        val ipBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        ipBox.addView(text(13f, c(R.color.muted), s = getString(R.string.ip)))
        statIp = text(16f, bold = true).apply { typeface = Typeface.MONOSPACE }
        ipBox.addView(statIp, lp(top = 2))
        row2.addView(ipBox, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        val pathBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        pathBox.addView(text(13f, c(R.color.muted), s = getString(R.string.path)))
        statPath = text(15f, bold = true)
        pathBox.addView(statPath, lp(top = 2))
        row2.addView(pathBox, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        statsCard.addView(row2, lp(top = 16))
        col.addView(statsCard, lp(top = 20))

        // tüm trafik
        val opt = card()
        val optRow = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        val optText = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        optText.addView(text(16f, bold = true, s = getString(R.string.full_tunnel)))
        optText.addView(text(13f, c(R.color.muted), s = getString(R.string.full_tunnel_help)), lp(top = 2))
        optRow.addView(optText, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        full = Switch(this).apply {
            thumbTintList = ColorStateList(arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf()), intArrayOf(c(R.color.tile), c(R.color.surface)))
            trackTintList = ColorStateList(arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf()), intArrayOf(c(R.color.tile_soft), c(R.color.line)))
            setOnCheckedChangeListener { _, v ->
                val p = Profile.load(this@MainActivity) ?: return@setOnCheckedChangeListener
                if (p.fullTunnel == v) return@setOnCheckedChangeListener
                Profile.save(this@MainActivity, p.copy(fullTunnel = v))
                // bağlıysa yeni ayarla yeniden bağlan
                if (GecitVpnService.state == GecitVpnService.State.CONNECTED) {
                    startService(Intent(this@MainActivity, GecitVpnService::class.java).setAction(GecitVpnService.ACTION_DISCONNECT))
                    ui.postDelayed({ start() }, 800)
                }
            }
        }
        optRow.addView(full)
        opt.addView(optRow)
        col.addView(opt, lp(top = 14))

        // cihazlarım
        val dev = card()
        dev.addView(text(17f, bold = true, s = getString(R.string.my_devices)))
        devList = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        dev.addView(devList, lp(top = 8))
        devHint = text(14f, c(R.color.muted))
        dev.addView(devHint, lp(top = 6))
        col.addView(dev, lp(top = 14))
        return scroll(col)
    }

    private fun accountMenu(anchor: View) {
        val pm = PopupMenu(this, anchor)
        val email = prefs.getString("email", null)
        if (email != null) pm.menu.add(0, 0, 0, getString(R.string.signed_in_as, email)).isEnabled = false
        Profile.load(this)?.let { pm.menu.add(0, 1, 1, it.host).isEnabled = false }
        pm.menu.add(0, 2, 2, getString(R.string.sign_out))
        pm.setOnMenuItemClickListener {
            if (it.itemId == 2) {
                AlertDialog.Builder(this).setMessage(R.string.sign_out_confirm)
                    .setPositiveButton(R.string.sign_out) { _, _ -> signOut() }
                    .setNegativeButton(R.string.cancel, null).show()
            }
            true
        }
        pm.show()
    }

    private fun signOut() {
        startService(Intent(this, GecitVpnService::class.java).setAction(GecitVpnService.ACTION_DISCONNECT))
        Profile.clear(this)
        showScreen()
    }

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
        startForegroundService(Intent(this, GecitVpnService::class.java).setAction(GecitVpnService.ACTION_CONNECT))
    }

    private fun fmt(n: Long): String {
        var v = n.toDouble(); val u = arrayOf("B", "KB", "MB", "GB", "TB"); var i = 0
        while (v >= 1024 && i < u.size - 1) { v /= 1024; i++ }
        return if (i == 0) "$n B" else "%.1f %s".format(v, u[i])
    }

    /** Metni yalnızca değişince yazar (gereksiz yeniden çizim ve ekran okuyucu uyarısı olmasın). */
    private fun TextView.put(v: CharSequence) { if (text.toString() != v.toString()) text = v }
    private fun View.show(v: Boolean) { val w = if (v) View.VISIBLE else View.GONE; if (visibility != w) visibility = w }
    private var lastDevices: List<String>? = null

    private fun renderMain() {
        val g = gate ?: return
        val p = Profile.load(this) ?: return
        val st = GecitVpnService.state
        val on = st == GecitVpnService.State.CONNECTED
        g.state = st
        g.label = getString(when (st) {
            GecitVpnService.State.CONNECTED -> R.string.disconnect
            GecitVpnService.State.CONNECTING -> R.string.connecting
            else -> R.string.connect
        })
        status.put(getString(when (st) {
            GecitVpnService.State.CONNECTED -> R.string.st_connected
            GecitVpnService.State.CONNECTING -> R.string.st_connecting
            GecitVpnService.State.ERROR -> R.string.st_error
            else -> R.string.st_disconnected
        }))
        status.setTextColor(c(if (on) R.color.tile else R.color.ink))
        val e = if (st == GecitVpnService.State.ERROR || st == GecitVpnService.State.CONNECTING) GecitVpnService.error ?: "" else ""
        err.put(e); err.show(e.isNotEmpty())
        statsCard.show(on)
        if (on) {
            statDown.put(fmt(GecitVpnService.rx.get())); statUp.put(fmt(GecitVpnService.tx.get()))
            statIp.put(GecitVpnService.tunnelIp ?: "—")
            statPath.put(getString(if (GecitVpnService.udpActive) R.string.via_udp else R.string.via_tls))
        }
        if (full.isChecked != p.fullTunnel) full.isChecked = p.fullTunnel

        // cihazlar: liste yalnızca değişince yeniden kurulur
        val peers = if (on) GecitVpnService.peers else emptyList()
        val rows = ArrayList<Triple<String, String, Boolean>>()
        if (on) rows.add(Triple(getString(R.string.this_device) + " · " + p.name, GecitVpnService.tunnelIp ?: "", true))
        for (x in peers) {
            val how = when {
                x.direct -> getString(R.string.peer_direct)
                x.relay != null -> getString(R.string.peer_relay, x.relay)
                else -> getString(R.string.peer_server)
            }
            // gecikme 10 ms adımlarla: her ölçümde liste titremesin
            val rtt = if ((x.direct || x.relay != null) && x.rttMs > 0) "  ·  ${maxOf(1, (x.rttMs + 5) / 10 * 10)} ms" else ""
            rows.add(Triple(x.name, x.ip + "  ·  " + how + rtt, x.direct || x.relay != null))
        }
        val key = rows.map { "${it.first}|${it.second}|${it.third}" }
        if (key != lastDevices) {
            lastDevices = key
            devList.removeAllViews()
            for ((n, sub, live) in rows) devList.addView(deviceRow(n, sub, live, null))
        }
        val hint = when {
            !on -> getString(R.string.devices_offline)
            peers.isEmpty() -> getString(R.string.devices_none)
            else -> ""
        }
        devHint.put(hint); devHint.show(hint.isNotEmpty())
    }

    private fun deviceRow(name: String, sub: String, live: Boolean, @Suppress("UNUSED_PARAMETER") x: Any?): View {
        val row = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL; setPadding(0, dp(10), 0, dp(10)) }
        row.addView(View(this).apply {
            background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(c(if (live) R.color.tile else R.color.line)) }
        }, LinearLayout.LayoutParams(dp(10), dp(10)).apply { marginEnd = dp(14) })
        val t = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        t.addView(text(16f, bold = true, s = name))
        t.addView(text(13f, c(R.color.muted), s = sub).apply { typeface = Typeface.MONOSPACE }, lp(top = 2))
        row.addView(t, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        return row
    }
}
