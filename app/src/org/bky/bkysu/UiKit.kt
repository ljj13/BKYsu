package org.bky.bkysu

import android.content.Context
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView

/** Small hand-built View helpers. The whole UI uses plain android.widget views. */
internal class UiKit(val ctx: Context) {
    val night: Boolean = (ctx.resources.configuration.uiMode
            and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
    val surface: Int = color("#FFFFFF", "#242424")
    val ink: Int = color("#101010", "#F4F4F4")
    val subtle: Int = color("#525252", "#BDBDBD")
    val blue: Int = Color.parseColor("#2878F7")

    fun color(light: String, dark: String): Int = Color.parseColor(if (night) dark else light)

    fun dp(n: Int): Int = Math.round(ctx.resources.displayMetrics.density * n)

    fun shape(fill: Int, radius: Int): GradientDrawable {
        val d = GradientDrawable()
        d.setColor(fill)
        d.cornerRadius = dp(radius).toFloat()
        return d
    }

    fun pad(view: View, x: Int, y: Int) {
        view.setPadding(dp(x), dp(y), dp(x), dp(y))
    }

    fun action(view: View, fill: Int, radius: Int, click: Runnable) {
        view.background = RippleDrawable(ColorStateList.valueOf(0x20888888), shape(fill, radius), null)
        view.setOnClickListener { click.run() }
    }

    fun action(view: View, click: Runnable) {
        action(view, Color.TRANSPARENT, 16, click)
    }

    fun column(): LinearLayout {
        val l = LinearLayout(ctx)
        l.orientation = LinearLayout.VERTICAL
        return l
    }

    fun row(): LinearLayout {
        val l = LinearLayout(ctx)
        l.orientation = LinearLayout.HORIZONTAL
        l.gravity = Gravity.CENTER_VERTICAL
        return l
    }

    fun put(parent: LinearLayout, child: View, gap: Int) {
        put(parent, child, gap, MATCH, 0f)
    }

    fun put(parent: LinearLayout, child: View, gap: Int, width: Int, weight: Float) {
        val lp = LinearLayout.LayoutParams(width, WRAP, weight)
        lp.topMargin = dp(gap)
        parent.addView(child, lp)
    }

    fun label(value: String, size: Int, tint: Int, medium: Boolean): TextView {
        val v = TextView(ctx)
        v.text = value
        v.setTextSize(size.toFloat())
        v.setTextColor(tint)
        v.includeFontPadding = false
        if (medium) v.typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        return v
    }

    fun label(value: String): TextView = label(value, 17, ink, false)

    fun pair(title: String, summary: String): LinearLayout {
        val c = column()
        put(c, label(title, 18, ink, true), 0)
        put(c, label(summary, 14, subtle, false), 2)
        return c
    }

    /**
     * Preference-style card row. toggle == null renders a chevron; true/false
     * renders the on/off switch look.
     */
    fun preference(title: String, summary: String, toggle: Boolean?, click: Runnable): LinearLayout {
        val r = row()
        pad(r, 16, 12)
        val text = pair(title, summary)
        text.setPaddingRelative(0, 0, dp(12), 0)
        put(r, text, 0, 0, 1f)
        if (toggle == null) {
            r.addView(mark("arrow", color("#999999", "#898989")), LinearLayout.LayoutParams(dp(20), dp(20)))
        } else {
            val track = FrameLayout(ctx)
            track.background = shape(if (toggle) blue else color("#E6E6E6", "#505054"), 16)
            val knob = View(ctx)
            knob.background = shape(Color.WHITE, 16)
            val kp = FrameLayout.LayoutParams(dp(21), dp(21),
                    Gravity.CENTER_VERTICAL or (if (toggle) Gravity.END else Gravity.START))
            kp.setMargins(dp(4), 0, dp(4), 0)
            track.addView(knob, kp)
            r.addView(track, LinearLayout.LayoutParams(dp(49), dp(29)))
            r.contentDescription = title + "，" + summary + "，" + (if (toggle) "已开启" else "已关闭")
        }
        action(r, if (toggle == null) surface else Color.TRANSPARENT, 16, click)
        return r
    }

    fun mark(kind: String, tint: Int): View = MarkView(ctx, kind, tint)

    private class MarkView(ctx: Context, private val kind: String, tint: Int) : View(ctx) {
        private val pen = Paint(Paint.ANTI_ALIAS_FLAG)
        private val path = Path()

        init {
            pen.color = tint
            pen.style = Paint.Style.STROKE
            pen.strokeCap = Paint.Cap.ROUND
            pen.strokeJoin = Paint.Join.ROUND
        }

        override fun onDraw(canvas: Canvas) {
            canvas.scale(width / 24f, height / 24f)
            pen.strokeWidth = 2f
            path.reset()
            if ("arrow" == kind) {
                path.moveTo(9f, 6f)
                path.lineTo(15f, 12f)
                path.lineTo(9f, 18f)
                canvas.drawPath(path, pen)
                return
            }
            canvas.drawCircle(12f, 12f, 10f, pen)
            if ("wait" == kind) {
                canvas.drawLine(12f, 7f, 12f, 12.5f, pen)
                canvas.drawPoint(12f, 16f, pen)
            } else if ("clock" == kind) {
                path.moveTo(12f, 7f)
                path.lineTo(12f, 12f)
                path.lineTo(15f, 14f)
                canvas.drawPath(path, pen)
            } else {
                path.moveTo(7.5f, 12f)
                path.lineTo(10.5f, 15f)
                path.lineTo(16.5f, 9f)
                canvas.drawPath(path, pen)
            }
        }
    }

    companion object {
        const val MATCH = ViewGroup.LayoutParams.MATCH_PARENT
        const val WRAP = ViewGroup.LayoutParams.WRAP_CONTENT
    }
}
