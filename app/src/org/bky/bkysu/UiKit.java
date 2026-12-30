package org.bky.bkysu;

import android.content.Context;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Small hand-built View helpers. The whole UI uses plain android.widget views. */
final class UiKit {
    static final int MATCH = ViewGroup.LayoutParams.MATCH_PARENT;
    static final int WRAP = ViewGroup.LayoutParams.WRAP_CONTENT;

    final Context ctx;
    final boolean night;
    final int surface;
    final int ink;
    final int subtle;
    final int blue;

    UiKit(Context ctx) {
        this.ctx = ctx;
        this.night = (ctx.getResources().getConfiguration().uiMode
                & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        this.surface = color("#FFFFFF", "#242424");
        this.ink = color("#101010", "#F4F4F4");
        this.subtle = color("#525252", "#BDBDBD");
        this.blue = Color.parseColor("#2878F7");
    }

    int color(String light, String dark) {
        return Color.parseColor(night ? dark : light);
    }

    int dp(int n) {
        return Math.round(ctx.getResources().getDisplayMetrics().density * n);
    }

    GradientDrawable shape(int fill, int radius) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(dp(radius));
        return d;
    }

    void pad(View view, int x, int y) {
        view.setPadding(dp(x), dp(y), dp(x), dp(y));
    }

    void action(View view, int fill, int radius, Runnable click) {
        view.setBackground(new RippleDrawable(ColorStateList.valueOf(0x20888888), shape(fill, radius), null));
        view.setOnClickListener(v -> click.run());
    }

    void action(View view, Runnable click) {
        action(view, Color.TRANSPARENT, 16, click);
    }

    LinearLayout column() {
        LinearLayout l = new LinearLayout(ctx);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    LinearLayout row() {
        LinearLayout l = new LinearLayout(ctx);
        l.setOrientation(LinearLayout.HORIZONTAL);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }

    void put(LinearLayout parent, View child, int gap) {
        put(parent, child, gap, MATCH, 0f);
    }

    void put(LinearLayout parent, View child, int gap, int width, float weight) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(width, WRAP, weight);
        lp.topMargin = dp(gap);
        parent.addView(child, lp);
    }

    TextView label(String value, int size, int tint, boolean medium) {
        TextView v = new TextView(ctx);
        v.setText(value);
        v.setTextSize(size);
        v.setTextColor(tint);
        v.setIncludeFontPadding(false);
        if (medium) v.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        return v;
    }

    TextView label(String value) {
        return label(value, 17, ink, false);
    }

    LinearLayout pair(String title, String summary) {
        LinearLayout c = column();
        put(c, label(title, 18, ink, true), 0);
        put(c, label(summary, 14, subtle, false), 2);
        return c;
    }

    /**
     * Preference-style card row. toggle == null renders a chevron; true/false
     * renders the on/off switch look.
     */
    LinearLayout preference(String title, String summary, Boolean toggle, Runnable click) {
        LinearLayout r = row();
        pad(r, 16, 12);
        LinearLayout text = pair(title, summary);
        text.setPaddingRelative(0, 0, dp(12), 0);
        put(r, text, 0, 0, 1f);
        if (toggle == null) {
            r.addView(mark("arrow", color("#999999", "#898989")), new LinearLayout.LayoutParams(dp(20), dp(20)));
        } else {
            FrameLayout track = new FrameLayout(ctx);
            track.setBackground(shape(toggle ? blue : color("#E6E6E6", "#505054"), 16));
            View knob = new View(ctx);
            knob.setBackground(shape(Color.WHITE, 16));
            FrameLayout.LayoutParams kp = new FrameLayout.LayoutParams(dp(21), dp(21),
                    Gravity.CENTER_VERTICAL | (toggle ? Gravity.END : Gravity.START));
            kp.setMargins(dp(4), 0, dp(4), 0);
            track.addView(knob, kp);
            r.addView(track, new LinearLayout.LayoutParams(dp(49), dp(29)));
            r.setContentDescription(title + "，" + summary + "，" + (toggle ? "已开启" : "已关闭"));
        }
        action(r, toggle == null ? surface : Color.TRANSPARENT, 16, click);
        return r;
    }

    View mark(String kind, int tint) {
        return new MarkView(ctx, kind, tint);
    }

    private static final class MarkView extends View {
        private final String kind;
        private final Paint pen;
        private final Path path = new Path();

        MarkView(Context ctx, String kind, int tint) {
            super(ctx);
            this.kind = kind;
            pen = new Paint(Paint.ANTI_ALIAS_FLAG);
            pen.setColor(tint);
            pen.setStyle(Paint.Style.STROKE);
            pen.setStrokeCap(Paint.Cap.ROUND);
            pen.setStrokeJoin(Paint.Join.ROUND);
        }

        @Override protected void onDraw(Canvas canvas) {
            canvas.scale(getWidth() / 24f, getHeight() / 24f);
            pen.setStrokeWidth(2f);
            path.reset();
            if ("arrow".equals(kind)) {
                path.moveTo(9f, 6f);
                path.lineTo(15f, 12f);
                path.lineTo(9f, 18f);
                canvas.drawPath(path, pen);
                return;
            }
            canvas.drawCircle(12f, 12f, 10f, pen);
            if ("wait".equals(kind)) {
                canvas.drawLine(12f, 7f, 12f, 12.5f, pen);
                canvas.drawPoint(12f, 16f, pen);
            } else if ("clock".equals(kind)) {
                path.moveTo(12f, 7f);
                path.lineTo(12f, 12f);
                path.lineTo(15f, 14f);
                canvas.drawPath(path, pen);
            } else {
                path.moveTo(7.5f, 12f);
                path.lineTo(10.5f, 15f);
                path.lineTo(16.5f, 9f);
                canvas.drawPath(path, pen);
            }
        }
    }
}
