package app.gecit

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PathMeasure
import android.view.View
import android.view.animation.LinearInterpolator

/** Ana bağlantı düğmesi: bağlanınca dolan kemer (masaüstü arayüzüyle aynı). */
class GateView(ctx: Context) : View(ctx) {
    var state = GecitVpnService.State.DISCONNECTED
        set(v) { if (field != v) { field = v; updateAnim(); invalidate() } }
    var label = ""
        set(v) { field = v; contentDescription = v; invalidate() }

    private val d = resources.displayMetrics.density
    private val track = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; strokeWidth = 22 * d; strokeCap = Paint.Cap.ROUND; color = 0x332A4A6B }
    private val fill = Paint(track).apply { color = 0xFF138A80.toInt() }
    private val text = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = 20 * d; textAlign = Paint.Align.CENTER; isFakeBoldText = true }
    private val path = Path(); private val seg = Path()
    private var phase = 0f
    private val anim = ValueAnimator.ofFloat(0f, 1f).apply {
        duration = 1400; repeatCount = ValueAnimator.INFINITE; interpolator = LinearInterpolator()
        addUpdateListener { phase = it.animatedValue as Float; invalidate() }
    }

    init { isClickable = true; isFocusable = true }

    private fun updateAnim() { if (state == GecitVpnService.State.CONNECTING) anim.start() else anim.cancel() }

    override fun onMeasure(w: Int, h: Int) = setMeasuredDimension((220 * d).toInt(), (242 * d).toInt())

    override fun onDraw(c: Canvas) {
        val s = width / 200f
        path.reset()
        path.moveTo(30 * s, 210 * s); path.lineTo(30 * s, 95 * s)
        path.arcTo(30 * s, 25 * s, 170 * s, 165 * s, 180f, 180f, false)
        path.lineTo(170 * s, 210 * s)
        c.drawPath(path, track)
        val pm = PathMeasure(path, false); val len = pm.length
        seg.reset()
        when (state) {
            GecitVpnService.State.CONNECTED -> { fill.color = 0xFF138A80.toInt(); c.drawPath(path, fill) }
            GecitVpnService.State.ERROR -> { fill.color = 0x66B8322A; c.drawPath(path, fill) }
            GecitVpnService.State.CONNECTING -> {
                fill.color = 0xFF138A80.toInt()
                val start = phase * len; pm.getSegment(start, minOf(start + len * 0.2f, len), seg, true)
                c.drawPath(seg, fill)
            }
            else -> {}
        }
        val night = (resources.configuration.uiMode and android.content.res.Configuration.UI_MODE_NIGHT_MASK) == android.content.res.Configuration.UI_MODE_NIGHT_YES
        text.color = if (night) 0xFFE5EDF1.toInt() else 0xFF14213D.toInt()
        c.drawText(label, width / 2f, height * 0.52f, text)
    }
}
