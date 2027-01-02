package org.bky.bkysu

import android.content.Context
import android.content.pm.PackageManager

import java.util.concurrent.atomic.AtomicBoolean

import rikka.shizuku.Shizuku

/** Asynchronous application service facade used by the Activity and the watchdog. */
internal object BkysuBackend {
    interface Listener : ActivationPipeline.Listener

    fun interface Callback<T> {
        fun onResult(value: T)
    }

    private val HANDSHAKE = AtomicBoolean(false)
    private val PROVISION_ONLY = AtomicBoolean(false)

    fun isBusy(): Boolean = ActivationPipeline.isRunning() || HANDSHAKE.get() || PROVISION_ONLY.get()

    class Status {
        var transport = ""
        var localSelected = false
        var provisioned = false
        var shizukuBinder = false
        var shizukuGranted = false
        var localProbeOk = false
        var localProbeDetail = ""
        var rootActive = false
        var moduleLoaded = false
        var guardRunning = false
        var guardEnabled = false
        var running = false
        var automaticBlockReason = ""
        var keyExists = false
        var fingerprint = ""
        var publicLine = ""
    }

    fun status(context: Context): Status {
        val app = context.applicationContext
        val s = Status()
        s.localSelected = LocalAdb.isLocalMode(app)
        s.transport = if (s.localSelected) "本机 ADB" else "Shizuku"
        s.provisioned = LocalAdb.isProvisioned(app)
        s.running = isBusy()
        val blocked = RecoveryGuard.automaticBlockReason(app)
        s.automaticBlockReason = blocked ?: ""
        s.guardEnabled = KeepAliveService.isEnabled(app)
        s.guardRunning = KeepAliveService.isRunning()
        val key = AdbKeyStore.info(app)
        s.keyExists = key.exists
        s.fingerprint = key.fingerprint
        s.publicLine = key.publicLine
        try {
            s.shizukuBinder = Shizuku.pingBinder()
            if (s.shizukuBinder) {
                s.shizukuGranted = Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
            }
        } catch (ignored: Throwable) {
        }
        if (s.localSelected) {
            if (s.provisioned) {
                val probe = LocalAdb.probe(app, 2500)
                s.localProbeOk = probe.ok
                s.localProbeDetail = probe.detail
                if (probe.ok) {
                    s.rootActive = checkRoot(LocalAdbTransport(app))
                }
            } else {
                s.localProbeDetail = "尚未完成本机 ADB 自洽配置"
            }
        } else if (s.shizukuBinder && s.shizukuGranted) {
            s.rootActive = checkRoot(ShizukuTransport())
        }
        s.moduleLoaded = s.rootActive
        return s
    }

    private fun checkRoot(transport: ShellTransport): Boolean {
        try {
            val r = transport.exec("su -c 'id'", 12000)
            return r.ok() && r.out.contains("uid=0(root)")
        } catch (t: Throwable) {
            return false
        }
    }

    fun statusAsync(context: Context, callback: Callback<Status>?) {
        val app = context.applicationContext
        Thread({
            val status = status(app)
            callback?.onResult(status)
        }, "bkysu-status").start()
    }

    /**
     * Shizuku-guided one-key path or already-authorized local path. For a local
     * selection this performs the 5555 handshake first so the system RSA dialog
     * can be accepted before the pipeline starts.
     */
    fun activateSelectedAsync(context: Context, listener: Listener?, callback: Callback<Boolean>?) {
        val mode = LocalAdb.mode(context)
        if (LocalAdb.MODE_LOCAL == mode) {
            handshakeAndActivateAsync(context, listener, callback)
        } else {
            runPipelineAsync(context, LocalAdb.MODE_SHIZUKU, listener, callback)
        }
    }

    fun runPipelineAsync(context: Context, mode: String, listener: Listener?, callback: Callback<Boolean>?) {
        val app = context.applicationContext
        Thread({
            val transport = Transports.create(app, mode)
            val ok = ActivationPipeline.run(app, transport, listener)
            callback?.onResult(ok)
        }, "bkysu-activation").start()
    }

    fun handshakeAndActivateAsync(context: Context, listener: Listener?, callback: Callback<Boolean>?) {
        val app = context.applicationContext
        if (!HANDSHAKE.compareAndSet(false, true)) {
            listener?.onLog("本机握手已在进行中，请稍候", ActivationPipeline.LOG_WARN)
            listener?.onFinished(false, "本机握手已在进行中")
            callback?.onResult(false)
            return
        }
        if (ActivationPipeline.isRunning() || PROVISION_ONLY.get()) {
            HANDSHAKE.set(false)
            listener?.onLog("已有任务正在执行，请等待结束后再发起本机握手", ActivationPipeline.LOG_WARN)
            listener?.onFinished(false, "已有任务正在执行")
            callback?.onResult(false)
            return
        }
        Thread({
            var ok = false
            try {
                AdbKeyStore.identity(app)
                listener?.onLog("正在连接 127.0.0.1:5555；如系统弹出 RSA 授权对话框，请勾选始终允许并点击“允许”…", ActivationPipeline.LOG_INFO)
                val probe = LocalAdb.probe(app, 90000)
                if (!probe.ok) {
                    val message = "本机 ADB 握手未通过：" + probe.detail
                    listener?.onLog(message + "。请确认已在电脑执行 adb tcpip 5555，或改用 Shizuku 引导。", ActivationPipeline.LOG_ERROR)
                    listener?.onFinished(false, message)
                    return@Thread
                }
                listener?.onLog("本机 ADB 已连接：" + probe.detail + "，开始执行引导链路", ActivationPipeline.LOG_OK)
                ok = ActivationPipeline.run(app, LocalAdbTransport(app), listener)
            } catch (t: Throwable) {
                val message = "本机握手异常：" + LocalAdb.shortMessage(t)
                listener?.onLog(message, ActivationPipeline.LOG_ERROR)
                listener?.onFinished(false, message)
            } finally {
                HANDSHAKE.set(false)
                callback?.onResult(ok)
            }
        }, "bkysu-handshake").start()
    }

    fun provisionNativeAsync(context: Context, mode: String, listener: Listener?, callback: Callback<Boolean>?) {
        val app = context.applicationContext
        if (!PROVISION_ONLY.compareAndSet(false, true)) {
            listener?.onLog("已有配置任务正在执行", ActivationPipeline.LOG_WARN)
            callback?.onResult(false)
            return
        }
        if (ActivationPipeline.isRunning() || HANDSHAKE.get()) {
            PROVISION_ONLY.set(false)
            listener?.onLog("引导链路正在执行，请等待结束后再单独写入公钥", ActivationPipeline.LOG_WARN)
            callback?.onResult(false)
            return
        }
        Thread({
            var ok = false
            try {
                val transport = Transports.create(app, mode)
                ok = AdbProvisioner.provision(app, transport, listener, false)
                if (ok) listener?.onLog("通过原生 su 写入公钥并开启 5555：成功", ActivationPipeline.LOG_OK)
                else listener?.onLog("通过原生 su 写入公钥并开启 5555：未完成（需要原生 root 与回环 5555 可用）", ActivationPipeline.LOG_WARN)
            } catch (t: Throwable) {
                listener?.onLog("写入公钥异常：" + LocalAdb.shortMessage(t), ActivationPipeline.LOG_ERROR)
            } finally {
                PROVISION_ONLY.set(false)
                callback?.onResult(ok)
            }
        }, "bkysu-provision").start()
    }

    fun resetKeyAsync(context: Context, callback: Callback<AdbKeyStore.KeyInfo>?) {
        val app = context.applicationContext
        Thread({
            val info = AdbKeyStore.reset(app)
            callback?.onResult(info)
        }, "bkysu-key-reset").start()
    }

    fun setGuardEnabled(context: Context, enabled: Boolean) {
        KeepAliveService.setEnabled(context, enabled)
    }

    /** Synchronous, listener-free entry used only by the foreground watchdog thread. */
    fun runAutomatic(context: Context): Boolean {
        val app = context.applicationContext
        val transport = LocalAdbTransport(app)
        val quiet = object : ActivationPipeline.Listener {
            override fun onLog(message: String, level: Int) {}
            override fun onStage(progress: Int, status: String, detail: String, failed: Boolean) {}
        }
        return ActivationPipeline.run(app, transport, quiet)
    }
}
