package org.bky.bkysu

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper

/**
 * Foreground watchdog. It never relaunches the carrier inside one boot while a
 * previous attempt is unconfirmed; RecoveryGuard supplies the boot fuse.
 */
class KeepAliveService : Service() {
    private val handler = Handler(Looper.getMainLooper())
    private var failures = 0
    private var nextRetryAt = 0L
    private var attemptRunning = false

    private val tick = Runnable { heartbeat() }

    override fun onCreate() {
        super.onCreate()
        active = true
        createChannel()
        try {
            startForeground(NOTIFICATION_ID, notification("守护正在启动…"))
        } catch (ignored: Throwable) {
        }
        handler.postDelayed(tick, 10000)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!isEnabled(this)) {
            stopSelf()
            return START_NOT_STICKY
        }
        handler.removeCallbacks(tick)
        handler.postDelayed(tick, 6000)
        return START_STICKY
    }

    override fun onDestroy() {
        active = false
        handler.removeCallbacks(tick)
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun heartbeat() {
        if (!isEnabled(this)) {
            stopSelf()
            return
        }
        try {
            if (ActivationPipeline.isRunning() || attemptRunning) {
                notify("主链路正在执行，守护等待结果…")
                schedule(6000)
                return
            }
            val localMode = LocalAdb.isLocalMode(this)
            if (localMode && !LocalAdb.isProvisioned(this)) {
                notify("本机 ADB 尚未授权，请打开 BKYsu 完成首次本机握手或 Shizuku 引导")
                schedule(30000)
                return
            }
            val transport: ShellTransport
            if (localMode) {
                val probe = LocalAdb.probe(this, 3500)
                if (!probe.ok) {
                    notify("等待本机 ADB 回环就绪：" + probe.detail)
                    schedule(5000)
                    return
                }
                transport = LocalAdbTransport(this)
            } else {
                transport = ShizukuTransport()
            }
            if (isRootActive(transport)) {
                RecoveryGuard.markConfirmed(this)
                failures = 0
                notify("BKYsu 原生 root 在线 · KernelSU 管理器受保护")
                schedule(20000)
                return
            }
            if (!localMode) {
                notify("当前通道为 Shizuku；开机自动恢复仅在本机 ADB 授权后启用")
                schedule(30000)
                return
            }
            val blocked = RecoveryGuard.automaticBlockReason(this)
            if (blocked != null) {
                notify("自动守护已暂停：" + blocked)
                schedule(30000)
                return
            }
            val now = System.currentTimeMillis()
            if (now < nextRetryAt) {
                notify("等待下次自动恢复窗口…")
                schedule(Math.max(1000L, nextRetryAt - now))
                return
            }
            notify("未检测到原生 root，正在执行一次自动恢复…")
            attemptRunning = true
            Thread({
                var ok: Boolean
                try {
                    ok = BkysuBackend.runAutomatic(applicationContext)
                } catch (t: Throwable) {
                    ok = false
                }
                val result = ok
                handler.post {
                    attemptRunning = false
                    if (result) {
                        failures = 0
                        notify("自动恢复完成：BKYsu 原生 root 在线")
                        schedule(20000)
                    } else {
                        failures++
                        val backoff = Math.min(120000L, 10000L * failures)
                        nextRetryAt = System.currentTimeMillis() + backoff
                        notify("自动恢复未完成，等待下一次受控重试…")
                        schedule(backoff)
                    }
                }
            }, "bkysu-watchdog").start()
        } catch (t: Throwable) {
            failures++
            notify("守护检查异常，稍后重试：" + LocalAdb.shortMessage(t))
            schedule(Math.min(60000L, 8000L * Math.max(1, failures)))
        }
    }

    private fun schedule(delayMs: Long) {
        handler.removeCallbacks(tick)
        handler.postDelayed(tick, delayMs)
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT < 26) return
        val manager = getSystemService(NOTIFICATION_SERVICE) as NotificationManager?
        if (manager == null) return
        val channel = NotificationChannel(CHANNEL_ID, "BKYsu 守护",
                NotificationManager.IMPORTANCE_LOW)
        channel.description = "BKYsu 原生 root 状态与开机自动守护"
        channel.setShowBadge(false)
        manager.createNotificationChannel(channel)
    }

    private fun notification(text: String): Notification {
        val intent = Intent(this, MainActivity::class.java)
        intent.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        var flags = PendingIntent.FLAG_UPDATE_CURRENT
        if (Build.VERSION.SDK_INT >= 23) flags = flags or PendingIntent.FLAG_IMMUTABLE
        val pending = PendingIntent.getActivity(this, 0, intent, flags)
        val builder = if (Build.VERSION.SDK_INT >= 26)
            Notification.Builder(this, CHANNEL_ID) else Notification.Builder(this)
        return builder.setSmallIcon(R.drawable.ic_stat_bkysu)
                .setContentTitle("BKYsu 守护")
                .setContentText(text)
                .setContentIntent(pending)
                .setOngoing(true)
                .setCategory(Notification.CATEGORY_SERVICE)
                .build()
    }

    private fun notify(text: String) {
        val manager = getSystemService(NOTIFICATION_SERVICE) as NotificationManager?
        if (manager == null) return
        try {
            manager.notify(NOTIFICATION_ID, notification(text))
        } catch (ignored: Throwable) {
        }
    }

    companion object {
        private const val CHANNEL_ID = "bkysu_guard"
        private const val NOTIFICATION_ID = 10201
        private const val PREFS = "bkysu_guard_ui"
        private const val KEY_ENABLED = "enabled"

        @Volatile
        private var active = false

        @JvmStatic
        fun isRunning(): Boolean = active

        @JvmStatic
        fun isEnabled(context: Context): Boolean =
                context.applicationContext
                        .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                        .getBoolean(KEY_ENABLED, false)

        @JvmStatic
        fun setEnabled(context: Context, enabled: Boolean) {
            val app = context.applicationContext
            val prefs: SharedPreferences = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            prefs.edit().putBoolean(KEY_ENABLED, enabled).apply()
            val intent = Intent(app, KeepAliveService::class.java)
            try {
                if (enabled) {
                    if (Build.VERSION.SDK_INT >= 26) app.startForegroundService(intent)
                    else app.startService(intent)
                } else {
                    app.stopService(intent)
                }
            } catch (ignored: Throwable) {
            }
        }

        private fun isRootActive(transport: ShellTransport): Boolean {
            try {
                val r = transport.exec("su -c 'id'", 9000)
                return r.ok() && r.out.contains("uid=0(root)")
            } catch (t: Throwable) {
                return false
            }
        }
    }
}
