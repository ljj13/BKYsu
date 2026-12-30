package org.bky.bkysu;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import rikka.shizuku.Shizuku;

/**
 * BKYsu 1.0.0 single-screen client. All views are plain android.widget views
 * and all transports run off the main thread.
 */
public class MainActivity extends Activity implements BkysuBackend.Listener,
        Shizuku.OnRequestPermissionResultListener {
    private static final int REQ_SHIZUKU = 4101;

    private UiKit ui;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "bkysu-ui-status");
        t.setDaemon(true);
        return t;
    });
    private final SimpleDateFormat clock = new SimpleDateFormat("HH:mm:ss", Locale.getDefault());
    private final ArrayDeque<String> logs = new ArrayDeque<>();
    private final LinkedHashMap<String, String> runtime = new LinkedHashMap<>();

    private BkysuBackend.Status status;
    private String statusError = "";
    private boolean refreshQueued;
    private boolean destroyed;
    private boolean runActive;
    private boolean runFinished;
    private boolean runOk;
    private int runProgress;
    private String runTitle = "";
    private String runDetail = "";
    private String runSummary = "";
    private boolean pendingShizukuRun;

    private FrameLayout host;
    private FrameLayout sheet;
    private String panel = "";
    private Runnable updatePanel;
    private ScrollView scroll;
    private LinearLayout page;
    private TextView runButton;
    private TextView heroStatus;
    private TextView heroSummary;

    private TextView keyState;
    private TextView keyFingerprint;
    private TextView keyPublic;
    private TextView keyActionStatus;
    private TextView keyLogPreview;
    private TextView provisionButton;

    private final Runnable pollStatus = new Runnable() {
        @Override public void run() {
            if (destroyed) return;
            if (!active()) refreshStatus();
            handler.postDelayed(this, 4000L);
        }
    };

    private boolean active() { return runActive; }

    private boolean busy() {
        return active() || (status != null && status.running) || BkysuBackend.isBusy();
    }

    private String channel() {
        return (status != null && status.localSelected) ? "本机 ADB 回环" : "Shizuku";
    }

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        ui = new UiKit(this);
        buildShell();
        Bundle state = saved;
        scroll.post(() -> scroll.scrollTo(0, state == null ? 0 : state.getInt("scroll", 0)));
        home();
        ensureKey();
        if (saved != null) {
            String p = saved.getString("panel", "");
            if (!p.isEmpty()) showPanel(p);
        }
    }

    private void buildShell() {
        host = new FrameLayout(this);
        host.setBackgroundColor(ui.color("#F4F5F7", "#121212"));
        LinearLayout root = ui.column();
        host.addView(root, new FrameLayout.LayoutParams(UiKit.MATCH, UiKit.MATCH));
        host.setFitsSystemWindows(false);

        final TextView compactTitle = ui.label("BKYsu 1.0.0", 20, ui.ink, true);
        compactTitle.setGravity(Gravity.CENTER);
        compactTitle.setMinimumHeight(ui.dp(56));
        compactTitle.setAlpha(0f);
        ui.put(root, compactTitle, 0);

        final LinearLayout heading = ui.row();
        ui.pad(heading, 14, 5);
        ui.put(heading, ui.label("BKYsu 1.0.0", 32, ui.ink, false), 0, 0, 1f);
        heading.addView(ui.label("LIVE", 12, ui.subtle, true));

        page = ui.column();
        LinearLayout body = ui.column();
        ui.put(body, heading, 0);
        ui.put(body, page, 8);

        scroll = new ScrollView(this);
        scroll.setVerticalScrollBarEnabled(false);
        scroll.addView(body, new FrameLayout.LayoutParams(UiKit.MATCH, UiKit.WRAP));
        scroll.addOnLayoutChangeListener((v, l, t, r, b, ol, ot, or, ob) -> {
            int required = scroll.getHeight() + heading.getHeight();
            if (body.getMinimumHeight() != required) body.setMinimumHeight(required);
        });
        scroll.setOnScrollChangeListener((v, scrollX, scrollY, oldX, oldY) -> {
            float fraction = Math.max(0f, Math.min(1f, scrollY / (float) Math.max(1, heading.getHeight())));
            heading.setAlpha(1f - fraction);
            compactTitle.setAlpha(fraction);
        });
        root.addView(scroll, new LinearLayout.LayoutParams(UiKit.MATCH, 0, 1f));

        if (Build.VERSION.SDK_INT >= 30) {
            getWindow().setDecorFitsSystemWindows(false);
            host.setOnApplyWindowInsetsListener((view, insets) -> {
                android.graphics.Insets bars = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                return insets;
            });
        }
        root.addOnLayoutChangeListener((v, l, t, r, b, ol, ot, or, ob) -> {
            int side = Math.max(ui.dp(12),
                    (v.getWidth() - v.getPaddingLeft() - v.getPaddingRight() - ui.dp(820)) / 2);
            if (body.getPaddingLeft() != side) body.setPadding(side, 0, side, ui.dp(12));
        });
        setContentView(host);
    }

    @Override protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putString("panel", panel);
        out.putInt("scroll", scroll.getScrollY());
    }

    @Override protected void onResume() {
        super.onResume();
        try {
            Shizuku.addRequestPermissionResultListener(this);
        } catch (Throwable ignored) {
        }
        handler.removeCallbacks(pollStatus);
        if (!active()) refreshStatus();
        handler.postDelayed(pollStatus, 4000L);
    }

    @Override protected void onPause() {
        handler.removeCallbacks(pollStatus);
        try {
            Shizuku.removeRequestPermissionResultListener(this);
        } catch (Throwable ignored) {
        }
        super.onPause();
    }

    @Override protected void onDestroy() {
        destroyed = true;
        handler.removeCallbacksAndMessages(null);
        io.shutdownNow();
        super.onDestroy();
    }

    private String message(Throwable t) {
        if (t == null) return "";
        String text = t.getMessage();
        return (text == null || text.trim().isEmpty()) ? t.getClass().getSimpleName() : text;
    }

    private void ensureKey() {
        Context app = getApplicationContext();
        io.execute(() -> {
            try {
                AdbKeyStore.identity(app);
            } catch (Throwable ignored) {
            }
            handler.post(() -> {
                if (destroyed) return;
                refreshStatus();
                if (updatePanel != null) updatePanel.run();
            });
        });
    }

    private void refreshStatus() {
        if (destroyed || refreshQueued || active()) return;
        refreshQueued = true;
        final Context app = getApplicationContext();
        io.execute(() -> {
            BkysuBackend.Status next = null;
            String failure = "";
            try {
                next = BkysuBackend.status(app);
            } catch (Throwable t) {
                failure = message(t);
            }
            final BkysuBackend.Status result = next;
            final String error = failure;
            handler.post(() -> {
                refreshQueued = false;
                if (destroyed) return;
                if (result != null) {
                    status = result;
                    statusError = "";
                } else {
                    statusError = error;
                }
                home();
                if (updatePanel != null) updatePanel.run();
            });
        });
    }

    private String guardSummary(BkysuBackend.Status s) {
        if (s == null) return "正在检查";
        if (!s.automaticBlockReason.isEmpty()) return "已熔断 · " + s.automaticBlockReason;
        if (s.guardRunning) return "运行中 · 定时检查，可按开机周期自动恢复";
        if (s.guardEnabled) return "已启用 · 等待前台服务启动";
        return "已关闭";
    }

    private void home() {
        if (destroyed || page == null) return;
        page.removeAllViews();
        final BkysuBackend.Status s = status;
        final boolean working = active();
        final boolean failed = !working && runFinished && !runOk;
        int fill;
        if (s == null) fill = ui.color("#FFF0DB", "#3E2F1B");
        else if (working) fill = ui.color("#DCEEFF", "#1A2F42");
        else if (failed) fill = ui.color("#FFE4E4", "#3D2020");
        else if (s.rootActive) fill = ui.color("#DFFAE4", "#1A3825");
        else fill = ui.color("#FFF0DB", "#3E2F1B");

        FrameLayout hero = new FrameLayout(this);
        hero.setMinimumHeight(ui.dp(110));
        hero.setClipToOutline(true);
        ui.action(hero, fill, 16, () -> showPanel("advanced"));
        View icon;
        int iconColor;
        if (working || (s != null && s.rootActive)) {
            icon = ui.mark(working ? "clock" : "ready", working ? ui.blue : Color.parseColor("#36D167"));
            iconColor = working ? ui.blue : Color.parseColor("#36D167");
        } else {
            icon = ui.mark("wait", Color.parseColor("#F5A623"));
            iconColor = Color.parseColor("#F5A623");
        }
        FrameLayout.LayoutParams ip = new FrameLayout.LayoutParams(ui.dp(110), ui.dp(110),
                Gravity.BOTTOM | Gravity.END);
        ip.gravity = Gravity.BOTTOM | Gravity.END;
        ip.setMargins(0, 0, -ui.dp(27), -ui.dp(31));
        hero.addView(icon, ip);
        LinearLayout texts = ui.column();
        texts.setPaddingRelative(ui.dp(16), ui.dp(14), ui.dp(120), ui.dp(14));
        heroStatus = ui.label("", 22, ui.ink, true);
        heroSummary = ui.label("", 15, ui.ink, false);
        ui.put(texts, heroStatus, 0);
        ui.put(texts, heroSummary, 2);
        hero.addView(texts, new FrameLayout.LayoutParams(UiKit.MATCH, UiKit.WRAP));
        ui.put(page, hero, 0);

        LinearLayout deviceCard = ui.column();
        deviceCard.setBackground(ui.shape(ui.surface, 16));
        ui.pad(deviceCard, 16, 16);
        String soc = Build.VERSION.SDK_INT >= 31 ? Build.SOC_MODEL : Build.HARDWARE;
        String device;
        String man = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER.trim();
        String model = Build.MODEL == null ? "" : Build.MODEL.trim();
        if (man.isEmpty() || man.equalsIgnoreCase(Build.UNKNOWN)) device = model;
        else if (model.isEmpty() || model.equalsIgnoreCase(Build.UNKNOWN)) device = man;
        else if (model.toLowerCase(Locale.US).startsWith(man.toLowerCase(Locale.US))) device = model;
        else device = man + " " + model;
        if (device.trim().isEmpty()) device = "未知设备";
        String transportText = s == null ? "正在检查" : (s.localSelected ? "本机 ADB 回环（127.0.0.1:5555）" : "Shizuku");
        String rootText = s == null ? "正在检查" : (s.rootActive ? "原生 root 可用（uid=0）" : "未检测到原生 root");
        String moduleText = s == null ? "正在检查" : (s.moduleLoaded ? "BKYsu 内核模块已加载" : "未加载 / 待激活");
        String[][] deviceRows = new String[][]{
                {"设备", device},
                {"处理器", soc == null || soc.trim().isEmpty() ? "未知" : soc},
                {"内核", System.getProperty("os.version", "未知")},
                {"当前通道", transportText},
                {"根状态", rootText},
                {"模块状态", moduleText}
        };
        for (int i = 0; i < deviceRows.length; i++) {
            LinearLayout pair = ui.pair(deviceRows[i][0], deviceRows[i][1]);
            TextView valueView = (TextView) pair.getChildAt(1);
            valueView.setTextIsSelectable(true);
            ui.put(deviceCard, pair, i == 0 ? 0 : 18);
        }
        ui.put(page, deviceCard, 12);

        LinearLayout prefs = ui.column();
        prefs.setBackground(ui.shape(ui.surface, 16));

        String shizukuText;
        if (s == null) shizukuText = "正在检查";
        else if (!s.shizukuBinder) shizukuText = "未运行";
        else if (!s.shizukuGranted) shizukuText = "在线 · 尚未授权";
        else shizukuText = "在线 · 已授权";
        shizukuText += (s != null && !s.localSelected) ? " · 当前通道" : " · 未选择";
        Boolean shizukuToggle = s == null ? null : Boolean.valueOf(!s.localSelected);
        ui.put(prefs, ui.preference("通过 Shizuku 执行", shizukuText, shizukuToggle,
                () -> selectTransport(false)), 0);

        String adbText;
        if (s == null) adbText = "正在检查";
        else if (s.localSelected && !s.provisioned) adbText = "尚未登记 · 点击主按钮发起本机握手";
        else if (s.provisioned && s.localSelected) adbText = s.localProbeOk ? "已登记 · 回环自检通过" : "已登记 · 回环待检查";
        else if (s.provisioned) adbText = "已登记 · 当前未选择";
        else adbText = "尚未登记 · 当前未选择";
        Boolean adbToggle = s == null ? null : Boolean.valueOf(s.localSelected);
        ui.put(prefs, ui.preference("本机 ADB 自恢复", adbText, adbToggle,
                () -> selectTransport(true)), 0);

        Boolean guardToggle = s == null ? null : Boolean.valueOf(s.guardRunning || s.guardEnabled);
        ui.put(prefs, ui.preference("前台守护", guardSummary(s), guardToggle, this::toggleGuard), 0);
        ui.put(page, prefs, 12);

        String fp = (s != null && s.keyExists) ? s.fingerprint : (s == null ? "读取中" : "首次打开时生成");
        ui.put(page, ui.preference("本机 ADB 密钥与配对",
                "RSA 2048 · SHA-256 " + fp + " · 本机握手 / 公钥写入 / 无线调试说明",
                null, () -> showKeyPanel()), 12);

        ui.put(page, ui.preference("高级选项与运行日志",
                "真实执行进度、运行时参数与通道日志", null, () -> showPanel("advanced")), 12);

        runButton = ui.label("", 17, Color.WHITE, true);
        runButton.setGravity(Gravity.CENTER);
        ui.pad(runButton, 14, 12);
        ui.action(runButton, ui.blue, 16, () -> onPrimary());
        ui.put(page, runButton, 12);

        String chain = "Bootstrap Carrier → BKYsu Kernel Module → native su / KernelSU 管理器";
        TextView foot = ui.label(chain, 13, ui.subtle, false);
        foot.setGravity(Gravity.CENTER);
        ui.pad(foot, 8, 6);
        ui.put(page, foot, 10);
        updateHome();
    }

    private void updateHome() {
        if (heroStatus == null || runButton == null) return;
        final BkysuBackend.Status s = status;
        final boolean working = active();
        final boolean waiting = s != null && s.localSelected && !s.provisioned;

        String title;
        String summary;
        if (working) {
            title = "正在执行 · " + runProgress + "%";
            summary = joinNonBlank(runTitle, runDetail);
        } else if (s == null) {
            title = statusError.isEmpty() ? "正在读取真实状态" : "状态读取失败";
            summary = statusError.isEmpty() ? "正在核对执行通道、授权与原生 su 状态" : statusError;
        } else if (s.running) {
            title = "后台正在执行引导";
            summary = "由前台守护或其他入口发起；本页暂未接收该次回调";
        } else if (runFinished && runOk) {
            title = "激活完成";
            summary = runSummary.isEmpty() ? "原生 su 与开机阶段已完成" : runSummary;
        } else if (runFinished && !runOk) {
            title = "激活未完成";
            summary = runSummary.isEmpty() ? "请打开日志查看失败阶段" : runSummary;
        } else if (waiting) {
            title = "待完成本机 ADB 握手";
            summary = "首次运行请点击主按钮；系统 RSA 授权后自动执行激活并登记 5555";
        } else if (s.rootActive) {
            title = "原生 root 已就绪";
            summary = channel() + " · 原生 su 可用 · 内核模块已加载";
        } else if (s.localSelected && !s.localProbeOk) {
            title = "本机 ADB 待检查";
            summary = s.localProbeDetail.isEmpty() ? "本机 ADB 回环认证未通过" : s.localProbeDetail;
        } else if (s.localSelected) {
            title = "本机 ADB 已登记 · 等待激活";
            summary = "回环可用 · 原生 root 尚未就绪";
        } else if (s.shizukuBinder && !s.shizukuGranted) {
            title = "Shizuku 待授权";
            summary = "点击主按钮请求 Shizuku 权限，授权后自动开始一键激活";
        } else if (s.shizukuBinder) {
            title = "Shizuku 已授权 · 等待激活";
            summary = "点击主按钮执行完整引导链路";
        } else {
            title = "等待选择执行通道";
            summary = "Shizuku 未运行 · 可启动 Shizuku，或切换到本机 ADB 并完成 5555 握手";
        }
        heroStatus.setText(title);
        heroSummary.setText(summary);

        boolean blocked = busy() || s == null;
        runButton.setEnabled(!blocked);
        runButton.setAlpha(blocked ? 0.55f : 1f);
        if (working) runButton.setText("正在执行…");
        else if (s == null) runButton.setText("正在读取状态");
        else if (s.localSelected) runButton.setText(s.provisioned ? "重新执行激活链路" : "发起本机握手并激活");
        else runButton.setText("一键激活（Shizuku 引导）");
    }

    private static String joinNonBlank(String a, String b) {
        boolean ha = a != null && !a.trim().isEmpty();
        boolean hb = b != null && !b.trim().isEmpty();
        if (ha && hb) return a + " · " + b;
        return ha ? a : (hb ? b : "");
    }

    private void onPrimary() {
        if (busy()) return;
        BkysuBackend.Status s = status;
        if (s == null) return;
        if (s.localSelected) {
            beginActivation();
            return;
        }
        if (!s.shizukuBinder) {
            toast("Shizuku 未运行，请先启动 Shizuku 服务，或切换到本机 ADB");
            return;
        }
        if (!s.shizukuGranted) {
            requestShizukuPermission(true);
            return;
        }
        beginActivation();
    }

    private void selectTransport(boolean useLocal) {
        if (busy()) {
            toast("任务正在执行，暂不能切换执行通道");
            return;
        }
        LocalAdb.setMode(this, useLocal ? LocalAdb.MODE_LOCAL : LocalAdb.MODE_SHIZUKU);
        status = null;
        statusError = "";
        resetRunView();
        home();
        if (!useLocal) requestShizukuPermission(false);
        refreshStatus();
    }

    private void toggleGuard() {
        BkysuBackend.Status s = status;
        if (s == null) return;
        if (active()) {
            toast("任务正在执行，暂不能切换前台守护");
            return;
        }
        boolean enable = !(s.guardRunning || s.guardEnabled);
        try {
            BkysuBackend.setGuardEnabled(this, enable);
            note("已请求" + (enable ? "开启" : "关闭") + "前台守护", ActivationPipeline.LOG_INFO);
        } catch (Throwable t) {
            note("前台守护操作失败：" + message(t), ActivationPipeline.LOG_ERROR);
            toast("前台守护操作失败：" + message(t));
        }
        home();
        handler.postDelayed(() -> {
            if (!destroyed) refreshStatus();
        }, 700L);
    }

    private void requestShizukuPermission(boolean startAfterGrant) {
        try {
            if (!Shizuku.pingBinder()) {
                toast("Shizuku 未运行");
                pendingShizukuRun = false;
                refreshStatus();
                return;
            }
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                pendingShizukuRun = false;
                if (startAfterGrant) beginActivation();
                return;
            }
            pendingShizukuRun = startAfterGrant;
            Shizuku.requestPermission(REQ_SHIZUKU);
        } catch (Throwable t) {
            pendingShizukuRun = false;
            toast("请求 Shizuku 授权失败：" + message(t));
        }
    }

    @Override public void onRequestPermissionResult(int requestCode, int grantResult) {
        if (requestCode != REQ_SHIZUKU) return;
        handler.post(() -> {
            if (destroyed) return;
            boolean start = pendingShizukuRun;
            pendingShizukuRun = false;
            refreshStatus();
            if (grantResult == PackageManager.PERMISSION_GRANTED) {
                note("Shizuku 已授权", ActivationPipeline.LOG_OK);
                if (start) beginActivation();
            } else {
                toast("Shizuku 授权被拒绝");
                note("Shizuku 授权被拒绝", ActivationPipeline.LOG_WARN);
            }
        });
    }

    private String levelName(int level) {
        switch (level) {
            case ActivationPipeline.LOG_OK: return "成功";
            case ActivationPipeline.LOG_WARN: return "警告";
            case ActivationPipeline.LOG_ERROR: return "错误";
            case ActivationPipeline.LOG_STEP: return "步骤";
            default: return "信息";
        }
    }

    private void note(String line, int level) {
        logs.addLast(clock.format(new Date()) + " [" + levelName(level) + "] " + line);
        while (logs.size() > 240) logs.removeFirst();
    }

    @Override public void onLog(String line, int level) {
        handler.post(() -> {
            if (destroyed) return;
            note(line, level);
            if (updatePanel != null) updatePanel.run();
        });
    }

    @Override public void onStage(int progress, String title, String detail, boolean failed) {
        handler.post(() -> {
            if (destroyed || !runActive) return;
            runProgress = Math.max(0, Math.min(100, progress));
            runTitle = title == null ? "" : title;
            runDetail = detail == null ? "" : detail;
            updateHome();
            if (updatePanel != null) updatePanel.run();
        });
    }

    @Override public void onRuntime(String key, String value) {
        handler.post(() -> {
            if (destroyed) return;
            runtime.put(key, value);
            if (updatePanel != null) updatePanel.run();
        });
    }

    @Override public void onFinished(boolean ok, String summary) {
        handler.post(() -> {
            if (destroyed || !runActive) return;
            finishWork(ok, summary);
        });
    }

    private void resetRunView() {
        runFinished = false;
        runOk = false;
        runProgress = 0;
        runTitle = "";
        runDetail = "";
        runSummary = "";
        logs.clear();
        runtime.clear();
    }

    private void beginActivation() {
        if (busy()) return;
        resetRunView();
        runActive = true;
        runProgress = 0;
        runTitle = "提交激活任务";
        runDetail = "等待通道回调";
        home();
        showPanel("advanced");
        note("开始执行：Bootstrap Carrier → BKYsu Kernel Module → native su / KernelSU 管理器", ActivationPipeline.LOG_STEP);
        if (updatePanel != null) updatePanel.run();
        try {
            BkysuBackend.activateSelectedAsync(this, this, null);
        } catch (Throwable t) {
            finishWork(false, "入口异常：" + message(t));
        }
    }

    private void beginNativeProvision() {
        final BkysuBackend.Status s = status;
        if (busy() || s == null || !s.rootActive) {
            toast("需要先获得原生 root 才能写入公钥");
            return;
        }
        resetRunView();
        runActive = true;
        runProgress = 5;
        runTitle = "写入公钥并开启 5555";
        runDetail = "通过原生 su 登记本机 ADB 密钥";
        home();
        showPanel("advanced");
        note("开始通过原生 su 写入公钥并开启 5555", ActivationPipeline.LOG_STEP);
        if (updatePanel != null) updatePanel.run();
        BkysuBackend.provisionNativeAsync(this, LocalAdb.mode(this), this, ok -> handler.post(() -> {
            if (destroyed || !runActive) return;
            finishWork(Boolean.TRUE.equals(ok), Boolean.TRUE.equals(ok)
                    ? "本机 ADB 公钥已写入并开启 5555" : "原生 su 写入公钥未完成");
        }));
    }

    private void finishWork(boolean ok, String summary) {
        if (ok) runProgress = 100;
        runActive = false;
        runFinished = true;
        runOk = ok;
        runSummary = (summary == null || summary.trim().isEmpty())
                ? (ok ? "执行流程完成" : "执行流程未完成") : summary;
        home();
        if (updatePanel != null) updatePanel.run();
        refreshStatus();
    }

    @SuppressWarnings("deprecation")
    @Override public void onBackPressed() {
        if (sheet != null) dismissPanel();
        else super.onBackPressed();
    }

    private void dismissPanel() {
        if (active()) return;
        if (sheet != null) {
            host.removeView(sheet);
            View root = host.getChildAt(0);
            if (root != null) root.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_AUTO);
        }
        updatePanel = null;
        panel = "";
        sheet = null;
        keyState = null;
        keyFingerprint = null;
        keyPublic = null;
        keyActionStatus = null;
        keyLogPreview = null;
        provisionButton = null;
    }

    private void showKeyPanel() {
        if (sheet != null) return;
        AdbKeyStore.KeyInfo info = AdbKeyStore.info(this);
        if (info.exists) {
            showPanel("key");
        } else {
            ensureKey();
            showPanel("key");
        }
    }

    private static String runtimeLabel(String key) {
        if ("transport".equals(key)) return "执行通道";
        if ("kernel".equals(key)) return "内核版本";
        if ("model".equals(key)) return "设备型号";
        if ("module_loaded".equals(key)) return "内核模块";
        if ("root".equals(key)) return "原生 su";
        if ("adb_persisted".equals(key)) return "ADB 自洽";
        if ("modules".equals(key)) return "模块列表";
        if ("guard_bound".equals(key)) return "开机熔断";
        return key;
    }

    private List<String> runtimeLines() {
        List<String> out = new ArrayList<>();
        out.add("系统    Android " + Build.VERSION.RELEASE + " · API " + Build.VERSION.SDK_INT);
        out.add("执行通道    " + ((status != null && status.localSelected) ? "本机 ADB 回环" : "Shizuku"));
        if (runtime.isEmpty()) {
            out.add("运行时参数    本次执行尚未上报");
        } else {
            for (Map.Entry<String, String> e : runtime.entrySet()) {
                out.add(runtimeLabel(e.getKey()) + "    " + e.getValue());
            }
        }
        return out;
    }

    private GradientDrawable roundedTop(int fill) {
        GradientDrawable g = ui.shape(fill, 26);
        float r = (float) ui.dp(26);
        g.setCornerRadii(new float[]{r, r, r, r, 0f, 0f, 0f, 0f});
        return g;
    }

    private TextView buttonView(String text, boolean primary, Runnable click) {
        TextView b = ui.label(text, 16, primary ? Color.WHITE : ui.blue, true);
        b.setGravity(Gravity.CENTER);
        ui.pad(b, 14, 11);
        ui.action(b, primary ? ui.blue : ui.color("#E8F1FF", "#172F50"), 14, click);
        return b;
    }

    private void showPanel(String kind) {
        if (sheet != null) return;
        if (!"key".equals(kind) && !"advanced".equals(kind)) kind = "advanced";
        panel = kind;
        final String panelKind = kind;
        final FrameLayout overlay = new FrameLayout(this);
        overlay.setBackgroundColor(0x73000000);
        overlay.setOnClickListener(v -> dismissPanel());
        sheet = overlay;
        View root = host.getChildAt(0);
        if (root != null) root.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS);

        final LinearLayout content = ui.column();
        content.setBackground(roundedTop(ui.surface));
        ui.pad(content, 16, 18);
        content.setClickable(true);

        String heading = "key".equals(kind) ? "本机 ADB 密钥与配对" : "运行日志与高级选项";
        final TextView close = ui.label("关闭", 16, ui.blue, false);
        ui.pad(close, 12, 14);
        ui.action(close, () -> dismissPanel());
        LinearLayout top = ui.row();
        ui.put(top, ui.label(heading, 21, ui.ink, true), 0, 0, 1f);
        if ("advanced".equals(kind)) {
            TextView copyLog = ui.label("复制日志", 16, ui.blue, false);
            ui.pad(copyLog, 12, 14);
            ui.action(copyLog, () -> {
                String data = logs.isEmpty() ? "尚无日志" : joinLines(logs);
                copyToClipboard("BKYsu 日志", data);
                toast("日志已复制");
            });
            top.addView(copyLog);
        }
        top.addView(close);
        ui.put(content, top, 0);

        if ("key".equals(kind)) {
            buildKeyPanel(content, close);
        } else {
            buildLogPanel(content, close);
        }

        ScrollView sc = new ScrollView(this);
        sc.setClickable(true);
        sc.setVerticalScrollBarEnabled(false);
        sc.addView(content, new FrameLayout.LayoutParams(UiKit.MATCH, UiKit.WRAP));
        int screenW = getResources().getDisplayMetrics().widthPixels;
        int screenH = getResources().getDisplayMetrics().heightPixels;
        int width = Math.min(screenW, ui.dp(920));
        int height = Math.max(ui.dp(360), (int) (screenH * 0.90f));
        FrameLayout.LayoutParams sp = new FrameLayout.LayoutParams(width, height,
                Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        overlay.addView(sc, sp);
        host.addView(overlay, new FrameLayout.LayoutParams(UiKit.MATCH, UiKit.MATCH));
        close.requestFocus();
        if (updatePanel != null) updatePanel.run();
    }

    private void buildLogPanel(LinearLayout content, TextView close) {
        final ProgressBar progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        content.addView(progress, new LinearLayout.LayoutParams(UiKit.MATCH, ui.dp(18)));
        final TextView logView = ui.label("", 14, ui.ink, false);
        logView.setMinLines(8);
        logView.setMaxLines(14);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setLineSpacing(ui.dp(6), 1f);
        logView.setTextIsSelectable(true);
        logView.setBackground(ui.shape(ui.color("#F4F5F7", "#29292B"), 14));
        ui.pad(logView, 14, 14);
        ui.put(content, logView, 12);

        ui.put(content, ui.label("执行进度", 18, ui.ink, true), 20);
        final TextView stageLine = ui.label("", 15, ui.subtle, false);
        ui.put(content, stageLine, 8);

        ui.put(content, ui.label("运行时参数", 18, ui.ink, true), 24);
        final LinearLayout runtimeBox = ui.column();
        ui.put(content, runtimeBox, 8);

        updatePanel = () -> {
            boolean working = active();
            close.setEnabled(!working);
            close.setAlpha(working ? 0.35f : 1f);
            progress.setProgress(Math.max(0, Math.min(100, runProgress)));
            String logText = logs.isEmpty()
                    ? ((status != null && status.running)
                    ? "后台正在执行引导流程；本页未接收该次回调。" : "尚无日志")
                    : joinLines(logs);
            logView.setText(logText);
            if (working) {
                stageLine.setText(runProgress + "% · " + joinNonBlank(runTitle, runDetail));
            } else if (runFinished) {
                stageLine.setText((runOk ? "已完成 · " : "未完成 · ") + runSummary);
            } else if (status != null && status.running) {
                stageLine.setText("后台执行中");
            } else {
                stageLine.setText("尚未运行；点击页面主按钮开始");
            }
            runtimeBox.removeAllViews();
            List<String> lines = runtimeLines();
            for (int i = 0; i < lines.size(); i++) {
                TextView v = ui.label(lines.get(i), 15, ui.subtle, false);
                v.setTextIsSelectable(true);
                ui.put(runtimeBox, v, i == 0 ? 0 : 8);
            }
        };
        updatePanel.run();
    }

    private void buildKeyPanel(LinearLayout content, TextView close) {
        keyState = ui.label("", 17, ui.ink, true);
        keyFingerprint = ui.label("", 15, ui.subtle, false);
        keyFingerprint.setTextIsSelectable(true);
        keyPublic = ui.label("", 13, ui.ink, false);
        keyPublic.setTypeface(Typeface.MONOSPACE);
        keyPublic.setTextIsSelectable(true);
        keyPublic.setBackground(ui.shape(ui.color("#F4F5F7", "#29292B"), 14));
        ui.pad(keyPublic, 14, 12);
        keyActionStatus = ui.label("", 15, ui.ink, true);
        keyLogPreview = ui.label("", 13, ui.subtle, false);
        keyLogPreview.setTypeface(Typeface.MONOSPACE);
        keyLogPreview.setMaxLines(6);

        ui.put(content, keyState, 12);
        ui.put(content, keyFingerprint, 6);
        ui.put(content, ui.label("RSA 2048 公钥（adbkey.pub，Android 公钥格式）", 14, ui.subtle, false), 18);
        ui.put(content, keyPublic, 6);

        final Runnable reset = () -> resetKeyFromPanel();
        final Runnable copy = () -> copyKeyFromPanel();
        LinearLayout buttons = ui.row();
        TextView resetButton = buttonView("生成 / 重置本机密钥", true, reset);
        LinearLayout.LayoutParams rp = new LinearLayout.LayoutParams(0, UiKit.WRAP, 1f);
        rp.setMargins(0, 0, ui.dp(8), 0);
        buttons.addView(resetButton, rp);
        TextView copyButton = buttonView("复制公钥", false, copy);
        buttons.addView(copyButton, new LinearLayout.LayoutParams(0, UiKit.WRAP, 1f));
        ui.put(content, buttons, 14);
        ui.put(content, ui.label("重置会生成新的 RSA 2048 密钥，立即撤销本机 ADB 登记；旧公钥将不再被接受。私钥仅保存在应用私有目录（权限 600），不会打包进 APK。",
                14, ui.subtle, false), 10);

        ui.put(content, keyActionStatus, 18);
        ui.put(content, keyLogPreview, 6);

        ui.put(content, ui.label("首次连接方式", 20, ui.ink, true), 24);

        // (a) Wireless pairing-code path: this Huawei ROM exposes no wireless
        // debugging pairing UI, so the panel explains the limitation only.
        LinearLayout wa = ui.column();
        wa.setBackground(ui.shape(ui.color("#F4F5F7", "#29292B"), 14));
        ui.pad(wa, 14, 14);
        ui.put(wa, ui.label("无线调试配对码（此机型不可用）", 17, ui.ink, true), 0);
        ui.put(wa, ui.label("此机型的华为系统设置未提供“无线调试”配对入口，无法在本机完成配对码流程。请使用下面的电脑 5555 授权，或 Shizuku 引导。",
                14, ui.subtle, false), 6);
        ui.put(content, wa, 12);

        // (b) Local 5555 handshake with the app's generated key.
        LinearLayout wb = ui.column();
        wb.setBackground(ui.shape(ui.color("#F4F5F7", "#29292B"), 14));
        ui.pad(wb, 14, 14);
        ui.put(wb, ui.label("本机 5555 握手（首次需电脑授权）", 17, ui.ink, true), 0);
        ui.put(wb, ui.label("在电脑执行 adb tcpip 5555 后点击下方按钮。系统会弹出 RSA 授权对话框，请勾选“始终允许”并点击“允许”。握手通过后将自动执行激活链路。",
                14, ui.subtle, false), 6);
        TextView handshake = buttonView("发起本机握手并激活", true, () -> {
            if (busy()) return;
            dismissPanel();
            if (LocalAdb.isLocalMode(this)) beginActivation();
            else {
                LocalAdb.setMode(this, LocalAdb.MODE_LOCAL);
                status = null;
                statusError = "";
                resetRunView();
                home();
                refreshStatus();
                beginActivation();
            }
        });
        ui.put(wb, handshake, 12);
        ui.put(content, wb, 12);

        // (c) Shizuku-guided one-key activation and native su provision action.
        LinearLayout wc = ui.column();
        wc.setBackground(ui.shape(ui.color("#F4F5F7", "#29292B"), 14));
        ui.pad(wc, 14, 14);
        ui.put(wc, ui.label("Shizuku 引导一键激活（无需电脑回环）", 17, ui.ink, true), 0);
        ui.put(wc, ui.label("Shizuku 在线并授权后，通过 Shizuku shell 执行完整链路；首次原生 root 成功后自动写入当前公钥、开启 5555 并回环复验。",
                14, ui.subtle, false), 6);
        TextView shizuku = buttonView("一键激活（Shizuku 引导）", false, () -> {
            if (busy()) return;
            dismissPanel();
            LocalAdb.setMode(this, LocalAdb.MODE_SHIZUKU);
            status = null;
            statusError = "";
            resetRunView();
            home();
            requestShizukuPermission(true);
            refreshStatus();
        });
        ui.put(wc, shizuku, 12);
        provisionButton = buttonView("通过原生 su 写入公钥并开启 5555", false, () -> {
            if (busy()) return;
            BkysuBackend.Status s = status;
            if (s == null || !s.rootActive) {
                toast("需要先获得原生 root 才能写入公钥");
                return;
            }
            dismissPanel();
            beginNativeProvision();
        });
        ui.put(wc, provisionButton, 8);
        ui.put(wc, ui.label("需要当前已具备原生 root（uid=0）。写入后会自动检查 /data/misc/adb/adb_keys、persist.adb.tcp.port、service.adb.tcp.port 并用本机公钥回环验证 root。",
                14, ui.subtle, false), 6);
        ui.put(content, wc, 12);

        ui.put(content, ui.label("首次 root 成功并写入公钥、完成回环验证后，才会记录本机 ADB 已配置。之后重启时，系统 adbd 从 /data/misc/adb/adb_keys 读取该公钥，并沿用 5555 端口。",
                14, ui.subtle, false), 14);

        updatePanel = () -> {
            boolean working = busy();
            close.setEnabled(!active());
            close.setAlpha(active() ? 0.35f : 1f);
            AdbKeyStore.KeyInfo info = AdbKeyStore.info(getApplicationContext());
            keyState.setText(info.exists
                    ? "密钥状态：已生成 · RSA " + info.bits + " 位 · 私钥权限 600"
                    : "密钥状态：尚未生成");
            keyFingerprint.setText(info.exists
                    ? "SHA-256 指纹  " + info.fingerprint
                    : "SHA-256 指纹  等待生成");
            keyPublic.setText(info.exists ? info.publicLine : "尚未生成公钥");
            if (active()) {
                keyActionStatus.setText("正在执行 · " + runProgress + "% · " + joinNonBlank(runTitle, runDetail));
            } else if (runFinished) {
                keyActionStatus.setText((runOk ? "上次执行完成：" : "上次执行未完成：") + runSummary);
            } else if (status == null) {
                keyActionStatus.setText("状态：正在读取");
            } else if (status.rootActive) {
                keyActionStatus.setText("状态：原生 root 已就绪 · " + (status.provisioned ? "本机 ADB 已登记" : "本机 ADB 尚未登记"));
            } else if (status.running) {
                keyActionStatus.setText("状态：后台正在执行引导");
            } else {
                keyActionStatus.setText("状态：尚未获得原生 root");
            }
            String preview = logs.isEmpty() ? "尚无日志" : tailLines(4);
            keyLogPreview.setText("最近日志\n" + preview);
            boolean canProvision = !working && status != null && status.rootActive;
            if (provisionButton != null) {
                provisionButton.setEnabled(canProvision);
                provisionButton.setAlpha(canProvision ? 1f : 0.45f);
            }
        };
        updatePanel.run();
    }

    private void resetKeyFromPanel() {
        if (active()) {
            toast("任务正在执行，暂不能重置密钥");
            return;
        }
        BkysuBackend.resetKeyAsync(this, info -> handler.post(() -> {
            if (destroyed) return;
            note("本机 ADB 密钥已重新生成，旧登记已撤销", ActivationPipeline.LOG_OK);
            status = null;
            statusError = "";
            Toast.makeText(this, "已生成新的 RSA 2048 密钥，旧登记已撤销", Toast.LENGTH_SHORT).show();
            if (updatePanel != null) updatePanel.run();
            home();
            refreshStatus();
        }));
    }

    private void copyKeyFromPanel() {
        AdbKeyStore.KeyInfo info = AdbKeyStore.info(getApplicationContext());
        if (!info.exists || info.publicLine == null || info.publicLine.isEmpty()) {
            toast("尚未生成公钥，请先点击“生成 / 重置本机密钥”");
            return;
        }
        copyToClipboard("BKYsu ADB 公钥", info.publicLine);
        toast("公钥已复制");
    }

    private void copyToClipboard(String label, String text) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) cm.setPrimaryClip(ClipData.newPlainText(label, text));
    }

    private static String joinLines(Iterable<String> lines) {
        StringBuilder sb = new StringBuilder();
        for (String line : lines) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(line);
        }
        return sb.toString();
    }

    private String tailLines(int count) {
        List<String> all = new ArrayList<>(logs);
        int from = Math.max(0, all.size() - count);
        return joinLines(all.subList(from, all.size()));
    }

    private void toast(String text) {
        Toast.makeText(this, text, Toast.LENGTH_SHORT).show();
    }
}
