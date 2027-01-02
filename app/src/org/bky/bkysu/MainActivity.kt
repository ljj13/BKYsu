package org.bky.bkysu

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.ArrayList
import java.util.Date
import java.util.LinkedHashMap
import java.util.Locale
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

import rikka.shizuku.Shizuku

/**
 * BKYsu single-screen client. All views are plain android.widget views
 * and all transports run off the main thread.
 */
internal class MainActivity : Activity(), BkysuBackend.Listener,
        Shizuku.OnRequestPermissionResultListener {
    private lateinit var ui: UiKit
    private val handler = Handler(Looper.getMainLooper())
    private val io: ExecutorService = Executors.newSingleThreadExecutor { r ->
        Thread(r, "bkysu-ui-status").apply { isDaemon = true }
    }
    private val clock = SimpleDateFormat("HH:mm:ss", Locale.getDefault())
    private val logs = ArrayDeque<String>()
    private val runtime = LinkedHashMap<String, String>()

    private var status: BkysuBackend.Status? = null
    private var statusError = ""
    private var refreshQueued = false
    private var destroyed = false
    private var runActive = false
    private var runFinished = false
    private var runOk = false
    private var runProgress = 0
    private var runTitle = ""
    private var runDetail = ""
    private var runSummary = ""
    private var pendingShizukuRun = false

    private var host: FrameLayout? = null
    private var sheet: FrameLayout? = null
    private var panel = ""
    private var updatePanel: Runnable? = null
    private var scroll: ScrollView? = null
    private var page: LinearLayout? = null
    private var runButton: TextView? = null
    private var heroStatus: TextView? = null
    private var heroSummary: TextView? = null

    private var keyState: TextView? = null
    private var keyFingerprint: TextView? = null
    private var keyPublic: TextView? = null
    private var keyActionStatus: TextView? = null
    private var keyLogPreview: TextView? = null
    private var provisionButton: TextView? = null

    private val pollStatus = object : Runnable {
        override fun run() {
            if (destroyed) return
            if (!active()) refreshStatus()
            handler.postDelayed(this, 4000L)
        }
    }

    private fun active(): Boolean = runActive

    private fun busy(): Boolean = active() || (status?.running == true) || BkysuBackend.isBusy()

    private fun channel(): String = if (status?.localSelected == true) "本机 ADB 回环" else "Shizuku"

    override fun onCreate(saved: Bundle?) {
        super.onCreate(saved)
        ui = UiKit(this)
        buildShell()
        val state = saved
        scroll?.post {
            scroll?.scrollTo(0, if (state == null) 0 else state.getInt("scroll", 0))
        }
        home()
        ensureKey()
        if (saved != null) {
            val p = saved.getString("panel", "") ?: ""
            if (p.isNotEmpty()) showPanel(p)
        }
    }

    private fun buildShell() {
        val hostView = FrameLayout(this)
        host = hostView
        hostView.setBackgroundColor(ui.color("#F4F5F7", "#121212"))
        val root = ui.column()
        hostView.addView(root, FrameLayout.LayoutParams(UiKit.MATCH, UiKit.MATCH))
        hostView.fitsSystemWindows = false

        val versionTitle = "BKYsu " + AppConstants.VERSION_NAME
        val compactTitle = ui.label(versionTitle, 20, ui.ink, true)
        compactTitle.gravity = Gravity.CENTER
        compactTitle.minimumHeight = ui.dp(56)
        compactTitle.alpha = 0f
        ui.put(root, compactTitle, 0)

        val heading = ui.row()
        ui.pad(heading, 14, 5)
        ui.put(heading, ui.label(versionTitle, 32, ui.ink, false), 0, 0, 1f)
        heading.addView(ui.label("LIVE", 12, ui.subtle, true))

        val pageView = ui.column()
        page = pageView
        val body = ui.column()
        ui.put(body, heading, 0)
        ui.put(body, pageView, 8)

        val scrollView = ScrollView(this)
        scroll = scrollView
        scrollView.isVerticalScrollBarEnabled = false
        scrollView.addView(body, FrameLayout.LayoutParams(UiKit.MATCH, UiKit.WRAP))
        scrollView.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            val required = scrollView.height + heading.height
            if (body.minimumHeight != required) body.minimumHeight = required
        }
        scrollView.setOnScrollChangeListener { _, _, scrollY, _, _ ->
            val fraction = Math.max(0f, Math.min(1f, scrollY / Math.max(1, heading.height).toFloat()))
            heading.alpha = 1f - fraction
            compactTitle.alpha = fraction
        }
        root.addView(scrollView, LinearLayout.LayoutParams(UiKit.MATCH, 0, 1f))

        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false)
            hostView.setOnApplyWindowInsetsListener { view, insets ->
                val bars = insets.getInsets(
                        WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                insets
            }
        }
        root.addOnLayoutChangeListener { v, _, _, _, _, _, _, _, _ ->
            val side = Math.max(ui.dp(12),
                    (v.width - v.paddingLeft - v.paddingRight - ui.dp(820)) / 2)
            if (body.paddingLeft != side) body.setPadding(side, 0, side, ui.dp(12))
        }
        setContentView(hostView)
    }

    override fun onSaveInstanceState(out: Bundle) {
        super.onSaveInstanceState(out)
        out.putString("panel", panel)
        out.putInt("scroll", scroll?.scrollY ?: 0)
    }

    override fun onResume() {
        super.onResume()
        try {
            Shizuku.addRequestPermissionResultListener(this)
        } catch (ignored: Throwable) {
        }
        handler.removeCallbacks(pollStatus)
        if (!active()) refreshStatus()
        handler.postDelayed(pollStatus, 4000L)
    }

    override fun onPause() {
        handler.removeCallbacks(pollStatus)
        try {
            Shizuku.removeRequestPermissionResultListener(this)
        } catch (ignored: Throwable) {
        }
        super.onPause()
    }

    override fun onDestroy() {
        destroyed = true
        handler.removeCallbacksAndMessages(null)
        io.shutdownNow()
        super.onDestroy()
    }

    private fun message(t: Throwable?): String {
        if (t == null) return ""
        val text = t.message
        return if (text == null || text.trim().isEmpty()) t.javaClass.simpleName else text
    }

    private fun ensureKey() {
        val app = applicationContext
        io.execute {
            try {
                AdbKeyStore.identity(app)
            } catch (ignored: Throwable) {
            }
            handler.post {
                if (destroyed) return@post
                refreshStatus()
                updatePanel?.run()
            }
        }
    }

    private fun refreshStatus() {
        if (destroyed || refreshQueued || active()) return
        refreshQueued = true
        val app = applicationContext
        io.execute {
            var next: BkysuBackend.Status? = null
            var failure = ""
            try {
                next = BkysuBackend.status(app)
            } catch (t: Throwable) {
                failure = message(t)
            }
            val result = next
            val error = failure
            handler.post {
                refreshQueued = false
                if (destroyed) return@post
                if (result != null) {
                    status = result
                    statusError = ""
                } else {
                    statusError = error
                }
                home()
                updatePanel?.run()
            }
        }
    }

    private fun guardSummary(s: BkysuBackend.Status?): String {
        if (s == null) return "正在检查"
        if (s.automaticBlockReason.isNotEmpty()) return "已熔断 · " + s.automaticBlockReason
        if (s.guardRunning) return "运行中 · 定时检查，可按开机周期自动恢复"
        if (s.guardEnabled) return "已启用 · 等待前台服务启动"
        return "已关闭"
    }

    private fun home() {
        if (destroyed) return
        val pageView = page ?: return
        pageView.removeAllViews()
        val s = status
        val working = active()
        val failed = !working && runFinished && !runOk
        val fill: Int
        if (s == null) fill = ui.color("#FFF0DB", "#3E2F1B")
        else if (working) fill = ui.color("#DCEEFF", "#1A2F42")
        else if (failed) fill = ui.color("#FFE4E4", "#3D2020")
        else if (s.rootActive) fill = ui.color("#DFFAE4", "#1A3825")
        else fill = ui.color("#FFF0DB", "#3E2F1B")

        val hero = FrameLayout(this)
        hero.minimumHeight = ui.dp(110)
        hero.clipToOutline = true
        ui.action(hero, fill, 16, Runnable { showPanel("advanced") })
        val icon: View
        if (working || (s != null && s.rootActive)) {
            val tint = if (working) ui.blue else Color.parseColor("#36D167")
            icon = ui.mark(if (working) "clock" else "ready", tint)
        } else {
            icon = ui.mark("wait", Color.parseColor("#F5A623"))
        }
        val ip = FrameLayout.LayoutParams(ui.dp(110), ui.dp(110),
                Gravity.BOTTOM or Gravity.END)
        ip.gravity = Gravity.BOTTOM or Gravity.END
        ip.setMargins(0, 0, -ui.dp(27), -ui.dp(31))
        hero.addView(icon, ip)
        val texts = ui.column()
        texts.setPaddingRelative(ui.dp(16), ui.dp(14), ui.dp(120), ui.dp(14))
        val heroStatusView = ui.label("", 22, ui.ink, true)
        val heroSummaryView = ui.label("", 15, ui.ink, false)
        heroStatus = heroStatusView
        heroSummary = heroSummaryView
        ui.put(texts, heroStatusView, 0)
        ui.put(texts, heroSummaryView, 2)
        hero.addView(texts, FrameLayout.LayoutParams(UiKit.MATCH, UiKit.WRAP))
        ui.put(pageView, hero, 0)

        val deviceCard = ui.column()
        deviceCard.background = ui.shape(ui.surface, 16)
        ui.pad(deviceCard, 16, 16)
        val soc = if (Build.VERSION.SDK_INT >= 31) Build.SOC_MODEL else Build.HARDWARE
        var device: String
        val man = Build.MANUFACTURER?.trim() ?: ""
        val model = Build.MODEL?.trim() ?: ""
        if (man.isEmpty() || man.equals(Build.UNKNOWN, ignoreCase = true)) device = model
        else if (model.isEmpty() || model.equals(Build.UNKNOWN, ignoreCase = true)) device = man
        else if (model.lowercase(Locale.US).startsWith(man.lowercase(Locale.US))) device = model
        else device = man + " " + model
        if (device.trim().isEmpty()) device = "未知设备"
        val transportText = if (s == null) "正在检查" else if (s.localSelected) "本机 ADB 回环（127.0.0.1:5555）" else "Shizuku"
        val rootText = if (s == null) "正在检查" else if (s.rootActive) "原生 root 可用（uid=0）" else "未检测到原生 root"
        val moduleText = if (s == null) "正在检查" else if (s.moduleLoaded) "BKYsu 内核模块已加载" else "未加载 / 待激活"
        val socText = if (soc == null || soc.trim().isEmpty()) "未知" else soc
        val deviceRows: Array<Array<String>> = arrayOf(
                arrayOf("设备", device),
                arrayOf("处理器", socText),
                arrayOf("内核", System.getProperty("os.version", "未知")),
                arrayOf("当前通道", transportText),
                arrayOf("根状态", rootText),
                arrayOf("模块状态", moduleText)
        )
        for (i in deviceRows.indices) {
            val pair = ui.pair(deviceRows[i][0], deviceRows[i][1])
            val valueView = pair.getChildAt(1) as TextView
            valueView.setTextIsSelectable(true)
            ui.put(deviceCard, pair, if (i == 0) 0 else 18)
        }
        ui.put(pageView, deviceCard, 12)

        val prefs = ui.column()
        prefs.background = ui.shape(ui.surface, 16)

        var shizukuText: String
        if (s == null) shizukuText = "正在检查"
        else if (!s.shizukuBinder) shizukuText = "未运行"
        else if (!s.shizukuGranted) shizukuText = "在线 · 尚未授权"
        else shizukuText = "在线 · 已授权"
        shizukuText += if (s != null && !s.localSelected) " · 当前通道" else " · 未选择"
        val shizukuToggle: Boolean? = if (s == null) null else !s.localSelected
        ui.put(prefs, ui.preference("通过 Shizuku 执行", shizukuText, shizukuToggle,
                Runnable { selectTransport(false) }), 0)

        var adbText: String
        if (s == null) adbText = "正在检查"
        else if (s.localSelected && !s.provisioned) adbText = "尚未登记 · 点击主按钮发起本机握手"
        else if (s.provisioned && s.localSelected) adbText = if (s.localProbeOk) "已登记 · 回环自检通过" else "已登记 · 回环待检查"
        else if (s.provisioned) adbText = "已登记 · 当前未选择"
        else adbText = "尚未登记 · 当前未选择"
        val adbToggle: Boolean? = if (s == null) null else s.localSelected
        ui.put(prefs, ui.preference("本机 ADB 自恢复", adbText, adbToggle,
                Runnable { selectTransport(true) }), 0)

        val guardToggle: Boolean? = if (s == null) null else (s.guardRunning || s.guardEnabled)
        ui.put(prefs, ui.preference("前台守护", guardSummary(s), guardToggle, Runnable { toggleGuard() }), 0)
        ui.put(pageView, prefs, 12)

        val fp = if (s != null && s.keyExists) s.fingerprint else if (s == null) "读取中" else "首次打开时生成"
        ui.put(pageView, ui.preference("本机 ADB 密钥与配对",
                "RSA 2048 · SHA-256 " + fp + " · 本机握手 / 公钥写入 / 无线调试说明",
                null, Runnable { showKeyPanel() }), 12)

        ui.put(pageView, ui.preference("高级选项与运行日志",
                "真实执行进度、运行时参数与通道日志", null, Runnable { showPanel("advanced") }), 12)

        val runButtonView = ui.label("", 17, Color.WHITE, true)
        runButtonView.gravity = Gravity.CENTER
        ui.pad(runButtonView, 14, 12)
        ui.action(runButtonView, ui.blue, 16, Runnable { onPrimary() })
        runButton = runButtonView
        ui.put(pageView, runButtonView, 12)

        val chain = "Bootstrap Carrier → BKYsu Kernel Module → native su / KernelSU 管理器"
        val foot = ui.label(chain, 13, ui.subtle, false)
        foot.gravity = Gravity.CENTER
        ui.pad(foot, 8, 6)
        ui.put(pageView, foot, 10)
        updateHome()
    }

    private fun updateHome() {
        val heroStatusView = heroStatus ?: return
        val heroSummaryView = heroSummary ?: return
        val runButtonView = runButton ?: return
        val s = status
        val working = active()
        val waiting = s != null && s.localSelected && !s.provisioned

        var title: String
        var summary: String
        if (working) {
            title = "正在执行 · " + runProgress + "%"
            summary = joinNonBlank(runTitle, runDetail)
        } else if (s == null) {
            title = if (statusError.isEmpty()) "正在读取真实状态" else "状态读取失败"
            summary = if (statusError.isEmpty()) "正在核对执行通道、授权与原生 su 状态" else statusError
        } else if (s.running) {
            title = "后台正在执行引导"
            summary = "由前台守护或其他入口发起；本页暂未接收该次回调"
        } else if (runFinished && runOk) {
            title = "激活完成"
            summary = if (runSummary.isEmpty()) "原生 su 与开机阶段已完成" else runSummary
        } else if (runFinished && !runOk) {
            title = "激活未完成"
            summary = if (runSummary.isEmpty()) "请打开日志查看失败阶段" else runSummary
        } else if (waiting) {
            title = "待完成本机 ADB 握手"
            summary = "首次运行请点击主按钮；系统 RSA 授权后自动执行激活并登记 5555"
        } else if (s.rootActive) {
            title = "原生 root 已就绪"
            summary = channel() + " · 原生 su 可用 · 内核模块已加载"
        } else if (s.localSelected && !s.localProbeOk) {
            title = "本机 ADB 待检查"
            summary = if (s.localProbeDetail.isEmpty()) "本机 ADB 回环认证未通过" else s.localProbeDetail
        } else if (s.localSelected) {
            title = "本机 ADB 已登记 · 等待激活"
            summary = "回环可用 · 原生 root 尚未就绪"
        } else if (s.shizukuBinder && !s.shizukuGranted) {
            title = "Shizuku 待授权"
            summary = "点击主按钮请求 Shizuku 权限，授权后自动开始一键激活"
        } else if (s.shizukuBinder) {
            title = "Shizuku 已授权 · 等待激活"
            summary = "点击主按钮执行完整引导链路"
        } else {
            title = "等待选择执行通道"
            summary = "Shizuku 未运行 · 可启动 Shizuku，或切换到本机 ADB 并完成 5555 握手"
        }
        heroStatusView.text = title
        heroSummaryView.text = summary

        val blocked = busy() || s == null
        runButtonView.isEnabled = !blocked
        runButtonView.alpha = if (blocked) 0.55f else 1f
        if (working) runButtonView.text = "正在执行…"
        else if (s == null) runButtonView.text = "正在读取状态"
        else if (s.localSelected) runButtonView.text = if (s.provisioned) "重新执行激活链路" else "发起本机握手并激活"
        else runButtonView.text = "一键激活（Shizuku 引导）"
    }

    private fun onPrimary() {
        if (busy()) return
        val s = status ?: return
        if (s.localSelected) {
            beginActivation()
            return
        }
        if (!s.shizukuBinder) {
            toast("Shizuku 未运行，请先启动 Shizuku 服务，或切换到本机 ADB")
            return
        }
        if (!s.shizukuGranted) {
            requestShizukuPermission(true)
            return
        }
        beginActivation()
    }

    private fun selectTransport(useLocal: Boolean) {
        if (busy()) {
            toast("任务正在执行，暂不能切换执行通道")
            return
        }
        LocalAdb.setMode(this, if (useLocal) LocalAdb.MODE_LOCAL else LocalAdb.MODE_SHIZUKU)
        status = null
        statusError = ""
        resetRunView()
        home()
        if (!useLocal) requestShizukuPermission(false)
        refreshStatus()
    }

    private fun toggleGuard() {
        val s = status ?: return
        if (active()) {
            toast("任务正在执行，暂不能切换前台守护")
            return
        }
        val enable = !(s.guardRunning || s.guardEnabled)
        try {
            BkysuBackend.setGuardEnabled(this, enable)
            note("已请求" + (if (enable) "开启" else "关闭") + "前台守护", ActivationPipeline.LOG_INFO)
        } catch (t: Throwable) {
            note("前台守护操作失败：" + message(t), ActivationPipeline.LOG_ERROR)
            toast("前台守护操作失败：" + message(t))
        }
        home()
        handler.postDelayed(Runnable {
            if (!destroyed) refreshStatus()
        }, 700L)
    }

    private fun requestShizukuPermission(startAfterGrant: Boolean) {
        try {
            if (!Shizuku.pingBinder()) {
                toast("Shizuku 未运行")
                pendingShizukuRun = false
                refreshStatus()
                return
            }
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                pendingShizukuRun = false
                if (startAfterGrant) beginActivation()
                return
            }
            pendingShizukuRun = startAfterGrant
            Shizuku.requestPermission(REQ_SHIZUKU)
        } catch (t: Throwable) {
            pendingShizukuRun = false
            toast("请求 Shizuku 授权失败：" + message(t))
        }
    }

    override fun onRequestPermissionResult(requestCode: Int, grantResult: Int) {
        if (requestCode != REQ_SHIZUKU) return
        handler.post {
            if (destroyed) return@post
            val start = pendingShizukuRun
            pendingShizukuRun = false
            refreshStatus()
            if (grantResult == PackageManager.PERMISSION_GRANTED) {
                note("Shizuku 已授权", ActivationPipeline.LOG_OK)
                if (start) beginActivation()
            } else {
                toast("Shizuku 授权被拒绝")
                note("Shizuku 授权被拒绝", ActivationPipeline.LOG_WARN)
            }
        }
    }

    private fun levelName(level: Int): String {
        return when (level) {
            ActivationPipeline.LOG_OK -> "成功"
            ActivationPipeline.LOG_WARN -> "警告"
            ActivationPipeline.LOG_ERROR -> "错误"
            ActivationPipeline.LOG_STEP -> "步骤"
            else -> "信息"
        }
    }

    private fun note(line: String, level: Int) {
        logs.addLast(clock.format(Date()) + " [" + levelName(level) + "] " + line)
        while (logs.size > 240) logs.removeFirst()
    }

    override fun onLog(line: String, level: Int) {
        handler.post {
            if (destroyed) return@post
            note(line, level)
            updatePanel?.run()
        }
    }

    override fun onStage(progress: Int, title: String, detail: String, failed: Boolean) {
        handler.post {
            if (destroyed || !runActive) return@post
            runProgress = Math.max(0, Math.min(100, progress))
            runTitle = title
            runDetail = detail
            updateHome()
            updatePanel?.run()
        }
    }

    override fun onRuntime(key: String, value: String) {
        handler.post {
            if (destroyed) return@post
            runtime[key] = value
            updatePanel?.run()
        }
    }

    override fun onFinished(ok: Boolean, summary: String) {
        handler.post {
            if (destroyed || !runActive) return@post
            finishWork(ok, summary)
        }
    }

    private fun resetRunView() {
        runFinished = false
        runOk = false
        runProgress = 0
        runTitle = ""
        runDetail = ""
        runSummary = ""
        logs.clear()
        runtime.clear()
    }

    private fun beginActivation() {
        if (busy()) return
        resetRunView()
        runActive = true
        runProgress = 0
        runTitle = "提交激活任务"
        runDetail = "等待通道回调"
        home()
        showPanel("advanced")
        note("开始执行：Bootstrap Carrier → BKYsu Kernel Module → native su / KernelSU 管理器", ActivationPipeline.LOG_STEP)
        updatePanel?.run()
        try {
            BkysuBackend.activateSelectedAsync(this, this, null)
        } catch (t: Throwable) {
            finishWork(false, "入口异常：" + message(t))
        }
    }

    private fun beginNativeProvision() {
        val s = status
        if (busy() || s == null || !s.rootActive) {
            toast("需要先获得原生 root 才能写入公钥")
            return
        }
        resetRunView()
        runActive = true
        runProgress = 5
        runTitle = "写入公钥并开启 5555"
        runDetail = "通过原生 su 登记本机 ADB 密钥"
        home()
        showPanel("advanced")
        note("开始通过原生 su 写入公钥并开启 5555", ActivationPipeline.LOG_STEP)
        updatePanel?.run()
        BkysuBackend.provisionNativeAsync(this, LocalAdb.mode(this), this) { ok ->
            handler.post {
                if (destroyed || !runActive) return@post
                finishWork(ok, if (ok) "本机 ADB 公钥已写入并开启 5555" else "原生 su 写入公钥未完成")
            }
        }
    }

    private fun finishWork(ok: Boolean, summary: String?) {
        if (ok) runProgress = 100
        runActive = false
        runFinished = true
        runOk = ok
        runSummary = if (summary == null || summary.trim().isEmpty())
            (if (ok) "执行流程完成" else "执行流程未完成") else summary
        home()
        updatePanel?.run()
        refreshStatus()
    }

    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        if (sheet != null) dismissPanel()
        else super.onBackPressed()
    }

    private fun dismissPanel() {
        if (active()) return
        val sheetView = sheet
        if (sheetView != null) {
            host?.removeView(sheetView)
            val root = host?.getChildAt(0)
            root?.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_AUTO
        }
        updatePanel = null
        panel = ""
        sheet = null
        keyState = null
        keyFingerprint = null
        keyPublic = null
        keyActionStatus = null
        keyLogPreview = null
        provisionButton = null
    }

    private fun showKeyPanel() {
        if (sheet != null) return
        val info = AdbKeyStore.info(this)
        if (info.exists) {
            showPanel("key")
        } else {
            ensureKey()
            showPanel("key")
        }
    }

    private fun runtimeLabel(key: String): String {
        if ("transport" == key) return "执行通道"
        if ("kernel" == key) return "内核版本"
        if ("model" == key) return "设备型号"
        if ("module_loaded" == key) return "内核模块"
        if ("root" == key) return "原生 su"
        if ("adb_persisted" == key) return "ADB 自洽"
        if ("modules" == key) return "模块列表"
        if ("guard_bound" == key) return "开机熔断"
        return key
    }

    private fun runtimeLines(): List<String> {
        val out = ArrayList<String>()
        out.add("系统    Android " + Build.VERSION.RELEASE + " · API " + Build.VERSION.SDK_INT)
        out.add("执行通道    " + if (status?.localSelected == true) "本机 ADB 回环" else "Shizuku")
        if (runtime.isEmpty()) {
            out.add("运行时参数    本次执行尚未上报")
        } else {
            for ((k, v) in runtime) {
                out.add(runtimeLabel(k) + "    " + v)
            }
        }
        return out
    }

    private fun roundedTop(fill: Int): GradientDrawable {
        val g = ui.shape(fill, 26)
        val r = ui.dp(26).toFloat()
        g.cornerRadii = floatArrayOf(r, r, r, r, 0f, 0f, 0f, 0f)
        return g
    }

    private fun buttonView(text: String, primary: Boolean, click: Runnable): TextView {
        val b = ui.label(text, 16, if (primary) Color.WHITE else ui.blue, true)
        b.gravity = Gravity.CENTER
        ui.pad(b, 14, 11)
        ui.action(b, if (primary) ui.blue else ui.color("#E8F1FF", "#172F50"), 14, click)
        return b
    }

    private fun showPanel(kindIn: String) {
        if (sheet != null) return
        var kind = kindIn
        if ("key" != kind && "advanced" != kind) kind = "advanced"
        panel = kind
        val overlay = FrameLayout(this)
        overlay.setBackgroundColor(0x73000000)
        overlay.setOnClickListener { dismissPanel() }
        sheet = overlay
        val rootView = host?.getChildAt(0)
        rootView?.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS

        val content = ui.column()
        content.background = roundedTop(ui.surface)
        ui.pad(content, 16, 18)
        content.isClickable = true

        val heading = if ("key" == kind) "本机 ADB 密钥与配对" else "运行日志与高级选项"
        val close = ui.label("关闭", 16, ui.blue, false)
        ui.pad(close, 12, 14)
        ui.action(close, Runnable { dismissPanel() })
        val top = ui.row()
        ui.put(top, ui.label(heading, 21, ui.ink, true), 0, 0, 1f)
        if ("advanced" == kind) {
            val copyLog = ui.label("复制日志", 16, ui.blue, false)
            ui.pad(copyLog, 12, 14)
            ui.action(copyLog, Runnable {
                val data = if (logs.isEmpty()) "尚无日志" else joinLines(logs)
                copyToClipboard("BKYsu 日志", data)
                toast("日志已复制")
            })
            top.addView(copyLog)
        }
        top.addView(close)
        ui.put(content, top, 0)

        if ("key" == kind) {
            buildKeyPanel(content, close)
        } else {
            buildLogPanel(content, close)
        }

        val sc = ScrollView(this)
        sc.isClickable = true
        sc.isVerticalScrollBarEnabled = false
        sc.addView(content, FrameLayout.LayoutParams(UiKit.MATCH, UiKit.WRAP))
        val dm = resources.displayMetrics
        val screenW = dm.widthPixels
        val screenH = dm.heightPixels
        val width = Math.min(screenW, ui.dp(920))
        val height = Math.max(ui.dp(360), (screenH * 0.90f).toInt())
        val sp = FrameLayout.LayoutParams(width, height,
                Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL)
        overlay.addView(sc, sp)
        host?.addView(overlay, FrameLayout.LayoutParams(UiKit.MATCH, UiKit.MATCH))
        close.requestFocus()
        updatePanel?.run()
    }

    private fun buildLogPanel(content: LinearLayout, close: TextView) {
        val progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal)
        content.addView(progress, LinearLayout.LayoutParams(UiKit.MATCH, ui.dp(18)))
        val logView = ui.label("", 14, ui.ink, false)
        logView.minLines = 8
        logView.maxLines = 14
        logView.typeface = Typeface.MONOSPACE
        logView.setLineSpacing(ui.dp(6).toFloat(), 1f)
        logView.setTextIsSelectable(true)
        logView.background = ui.shape(ui.color("#F4F5F7", "#29292B"), 14)
        ui.pad(logView, 14, 14)
        ui.put(content, logView, 12)

        ui.put(content, ui.label("执行进度", 18, ui.ink, true), 20)
        val stageLine = ui.label("", 15, ui.subtle, false)
        ui.put(content, stageLine, 8)

        ui.put(content, ui.label("运行时参数", 18, ui.ink, true), 24)
        val runtimeBox = ui.column()
        ui.put(content, runtimeBox, 8)

        updatePanel = Runnable {
            val working = active()
            close.isEnabled = !working
            close.alpha = if (working) 0.35f else 1f
            progress.progress = Math.max(0, Math.min(100, runProgress))
            val s = status
            val logText = if (logs.isEmpty()) {
                if (s != null && s.running) "后台正在执行引导流程；本页未接收该次回调。" else "尚无日志"
            } else joinLines(logs)
            logView.text = logText
            if (working) {
                stageLine.text = runProgress.toString() + "% · " + joinNonBlank(runTitle, runDetail)
            } else if (runFinished) {
                stageLine.text = (if (runOk) "已完成 · " else "未完成 · ") + runSummary
            } else if (s != null && s.running) {
                stageLine.text = "后台执行中"
            } else {
                stageLine.text = "尚未运行；点击页面主按钮开始"
            }
            runtimeBox.removeAllViews()
            val lines = runtimeLines()
            for (i in lines.indices) {
                val v = ui.label(lines[i], 15, ui.subtle, false)
                v.setTextIsSelectable(true)
                ui.put(runtimeBox, v, if (i == 0) 0 else 8)
            }
        }
        updatePanel?.run()
    }

    private fun buildKeyPanel(content: LinearLayout, close: TextView) {
        val stateView = ui.label("", 17, ui.ink, true)
        val fingerprintView = ui.label("", 15, ui.subtle, false)
        fingerprintView.setTextIsSelectable(true)
        val publicView = ui.label("", 13, ui.ink, false)
        publicView.typeface = Typeface.MONOSPACE
        publicView.setTextIsSelectable(true)
        publicView.background = ui.shape(ui.color("#F4F5F7", "#29292B"), 14)
        ui.pad(publicView, 14, 12)
        val actionStatusView = ui.label("", 15, ui.ink, true)
        val logPreviewView = ui.label("", 13, ui.subtle, false)
        logPreviewView.typeface = Typeface.MONOSPACE
        logPreviewView.maxLines = 6

        keyState = stateView
        keyFingerprint = fingerprintView
        keyPublic = publicView
        keyActionStatus = actionStatusView
        keyLogPreview = logPreviewView

        ui.put(content, stateView, 12)
        ui.put(content, fingerprintView, 6)
        ui.put(content, ui.label("RSA 2048 公钥（adbkey.pub，Android 公钥格式）", 14, ui.subtle, false), 18)
        ui.put(content, publicView, 6)

        val reset = Runnable { resetKeyFromPanel() }
        val copy = Runnable { copyKeyFromPanel() }
        val buttons = ui.row()
        val resetButton = buttonView("生成 / 重置本机密钥", true, reset)
        val rp = LinearLayout.LayoutParams(0, UiKit.WRAP, 1f)
        rp.setMargins(0, 0, ui.dp(8), 0)
        buttons.addView(resetButton, rp)
        val copyButton = buttonView("复制公钥", false, copy)
        buttons.addView(copyButton, LinearLayout.LayoutParams(0, UiKit.WRAP, 1f))
        ui.put(content, buttons, 14)
        ui.put(content, ui.label("重置会生成新的 RSA 2048 密钥，立即撤销本机 ADB 登记；旧公钥将不再被接受。私钥仅保存在应用私有目录（权限 600），不会打包进 APK。",
                14, ui.subtle, false), 10)

        ui.put(content, actionStatusView, 18)
        ui.put(content, logPreviewView, 6)

        ui.put(content, ui.label("首次连接方式", 20, ui.ink, true), 24)

        // (a) Wireless pairing-code path: this Huawei ROM exposes no wireless
        // debugging pairing UI, so the panel explains the limitation only.
        val wa = ui.column()
        wa.background = ui.shape(ui.color("#F4F5F7", "#29292B"), 14)
        ui.pad(wa, 14, 14)
        ui.put(wa, ui.label("无线调试配对码（此机型不可用）", 17, ui.ink, true), 0)
        ui.put(wa, ui.label("此机型的华为系统设置未提供“无线调试”配对入口，无法在本机完成配对码流程。请使用下面的电脑 5555 授权，或 Shizuku 引导。",
                14, ui.subtle, false), 6)
        ui.put(content, wa, 12)

        // (b) Local 5555 handshake with the app's generated key.
        val wb = ui.column()
        wb.background = ui.shape(ui.color("#F4F5F7", "#29292B"), 14)
        ui.pad(wb, 14, 14)
        ui.put(wb, ui.label("本机 5555 握手（首次需电脑授权）", 17, ui.ink, true), 0)
        ui.put(wb, ui.label("在电脑执行 adb tcpip 5555 后点击下方按钮。系统会弹出 RSA 授权对话框，请勾选“始终允许”并点击“允许”。握手通过后将自动执行激活链路。",
                14, ui.subtle, false), 6)
        val handshake = buttonView("发起本机握手并激活", true, Runnable {
            if (busy()) return@Runnable
            dismissPanel()
            if (LocalAdb.isLocalMode(this)) beginActivation()
            else {
                LocalAdb.setMode(this, LocalAdb.MODE_LOCAL)
                status = null
                statusError = ""
                resetRunView()
                home()
                refreshStatus()
                beginActivation()
            }
        })
        ui.put(wb, handshake, 12)
        ui.put(content, wb, 12)

        // (c) Shizuku-guided one-key activation and native su provision action.
        val wc = ui.column()
        wc.background = ui.shape(ui.color("#F4F5F7", "#29292B"), 14)
        ui.pad(wc, 14, 14)
        ui.put(wc, ui.label("Shizuku 引导一键激活（无需电脑回环）", 17, ui.ink, true), 0)
        ui.put(wc, ui.label("Shizuku 在线并授权后，通过 Shizuku shell 执行完整链路；首次原生 root 成功后自动写入当前公钥、开启 5555 并回环复验。",
                14, ui.subtle, false), 6)
        val shizuku = buttonView("一键激活（Shizuku 引导）", false, Runnable {
            if (busy()) return@Runnable
            dismissPanel()
            LocalAdb.setMode(this, LocalAdb.MODE_SHIZUKU)
            status = null
            statusError = ""
            resetRunView()
            home()
            requestShizukuPermission(true)
            refreshStatus()
        })
        ui.put(wc, shizuku, 12)
        val prov = buttonView("通过原生 su 写入公钥并开启 5555", false, Runnable {
            if (busy()) return@Runnable
            val s = status
            if (s == null || !s.rootActive) {
                toast("需要先获得原生 root 才能写入公钥")
                return@Runnable
            }
            dismissPanel()
            beginNativeProvision()
        })
        provisionButton = prov
        ui.put(wc, prov, 8)
        ui.put(wc, ui.label("需要当前已具备原生 root（uid=0）。写入后会自动检查 /data/misc/adb/adb_keys、persist.adb.tcp.port、service.adb.tcp.port 并用本机公钥回环验证 root。",
                14, ui.subtle, false), 6)
        ui.put(content, wc, 12)

        ui.put(content, ui.label("首次 root 成功并写入公钥、完成回环验证后，才会记录本机 ADB 已配置。之后重启时，系统 adbd 从 /data/misc/adb/adb_keys 读取该公钥，并沿用 5555 端口。",
                14, ui.subtle, false), 14)

        updatePanel = Runnable {
            val working = busy()
            close.isEnabled = !active()
            close.alpha = if (active()) 0.35f else 1f
            val info = AdbKeyStore.info(applicationContext)
            stateView.text = if (info.exists)
                "密钥状态：已生成 · RSA " + info.bits + " 位 · 私钥权限 600"
            else "密钥状态：尚未生成"
            fingerprintView.text = if (info.exists)
                "SHA-256 指纹  " + info.fingerprint
            else "SHA-256 指纹  等待生成"
            publicView.text = if (info.exists) info.publicLine else "尚未生成公钥"
            val s = status
            if (active()) {
                actionStatusView.text = "正在执行 · " + runProgress + "% · " + joinNonBlank(runTitle, runDetail)
            } else if (runFinished) {
                actionStatusView.text = (if (runOk) "上次执行完成：" else "上次执行未完成：") + runSummary
            } else if (s == null) {
                actionStatusView.text = "状态：正在读取"
            } else if (s.rootActive) {
                actionStatusView.text = "状态：原生 root 已就绪 · " + (if (s.provisioned) "本机 ADB 已登记" else "本机 ADB 尚未登记")
            } else if (s.running) {
                actionStatusView.text = "状态：后台正在执行引导"
            } else {
                actionStatusView.text = "状态：尚未获得原生 root"
            }
            val preview = if (logs.isEmpty()) "尚无日志" else tailLines(4)
            logPreviewView.text = "最近日志\n" + preview
            val canProvision = !working && s != null && s.rootActive
            prov.isEnabled = canProvision
            prov.alpha = if (canProvision) 1f else 0.45f
        }
        updatePanel?.run()
    }

    private fun resetKeyFromPanel() {
        if (active()) {
            toast("任务正在执行，暂不能重置密钥")
            return
        }
        BkysuBackend.resetKeyAsync(this) { _ ->
            handler.post {
                if (destroyed) return@post
                note("本机 ADB 密钥已重新生成，旧登记已撤销", ActivationPipeline.LOG_OK)
                status = null
                statusError = ""
                Toast.makeText(this, "已生成新的 RSA 2048 密钥，旧登记已撤销", Toast.LENGTH_SHORT).show()
                updatePanel?.run()
                home()
                refreshStatus()
            }
        }
    }

    private fun copyKeyFromPanel() {
        val info = AdbKeyStore.info(applicationContext)
        if (!info.exists || info.publicLine.isEmpty()) {
            toast("尚未生成公钥，请先点击“生成 / 重置本机密钥”")
            return
        }
        copyToClipboard("BKYsu ADB 公钥", info.publicLine)
        toast("公钥已复制")
    }

    private fun copyToClipboard(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager?
        cm?.setPrimaryClip(ClipData.newPlainText(label, text))
    }

    private fun tailLines(count: Int): String {
        val all = ArrayList(logs)
        val from = Math.max(0, all.size - count)
        return joinLines(all.subList(from, all.size))
    }

    private fun toast(text: String) {
        Toast.makeText(this, text, Toast.LENGTH_SHORT).show()
    }

    companion object {
        private const val REQ_SHIZUKU = 4101

        private fun joinNonBlank(a: String?, b: String?): String {
            val ha = a != null && !a.trim().isEmpty()
            val hb = b != null && !b.trim().isEmpty()
            if (ha && hb) return a + " · " + b
            return if (ha) a!! else (if (hb) b!! else "")
        }

        private fun joinLines(lines: Iterable<String>): String {
            val sb = StringBuilder()
            for (line in lines) {
                if (sb.isNotEmpty()) sb.append('\n')
                sb.append(line)
            }
            return sb.toString()
        }
    }
}
