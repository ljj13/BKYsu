package org.bky.bkysu

import android.content.Context

/** Persists the app-generated public key and 5555 settings, then proves loopback self-consistency. */
internal object AdbProvisioner {
    fun provision(context: Context, transport: ShellTransport,
                  listener: ActivationPipeline.Listener?, rootAlreadyVerified: Boolean): Boolean {
        val app = context.applicationContext
        val l: ActivationPipeline.Listener = listener ?: object : ActivationPipeline.Listener {
            override fun onLog(message: String, level: Int) {}
            override fun onStage(progress: Int, status: String, detail: String, failed: Boolean) {}
        }
        try {
            val identity = AdbKeyStore.identity(app)
            if (!rootAlreadyVerified) {
                val check = transport.exec("su -c 'id'", 15000)
                if (!(check.ok() && check.out.contains("uid=0(root)"))) {
                    l.onLog("本机 ADB 自洽配置跳过：当前通道没有原生 root（su 未返回 uid=0(root)）", ActivationPipeline.LOG_WARN)
                    return false
                }
            }
            val script = LocalAdb.rootProvisionScript(identity)
            val written = transport.exec("su -c " + ShellTransport.quote(script), 30000)
            val keyReported = written.out.contains("BKYSU_KEY=installed") || written.out.contains("BKYSU_KEY=already")
            val done = written.contains("BKYSU_PROVISION_DONE=1")
            if (done && keyReported) {
                val mode = if (written.out.contains("BKYSU_KEY=installed")) "已追加" else "已存在（去重）"
                l.onLog("本机 ADB 公钥" + mode + "；已设置 persist/service 5555，开始回环复验…", ActivationPipeline.LOG_INFO)
            } else {
                l.onLog("写入公钥或开启 5555 的命令未完整返回（rc=" + written.code +
                        (if (written.timedOut) "，超时" else "") + "），继续回环复验…", ActivationPipeline.LOG_WARN)
            }

            var last = "尚未连接"
            for (attempt in 0 until 12) {
                try {
                    Thread.sleep(1000)
                } catch (interrupted: InterruptedException) {
                    Thread.currentThread().interrupt()
                    last = "复验被中断"
                    break
                }
                val probe = LocalAdb.probe(app, 4500)
                if (!probe.ok) {
                    last = probe.detail
                    continue
                }
                val props = LocalAdb.exec(app,
                        "getprop persist.adb.tcp.port; getprop service.adb.tcp.port", 5000)
                var persist = ""
                var service = ""
                if (props.ok()) {
                    val lines = props.out.replace("\r", "").split("\n")
                    persist = if (lines.isNotEmpty()) lines[0].trim() else ""
                    service = if (lines.size > 1) lines[1].trim() else ""
                }
                val root = LocalAdb.exec(app, "su -c 'id'", 9000)
                val rooted = root.ok() && root.out.contains("uid=0(root)")
                if ("5555" == persist && "5555" == service && rooted) {
                    LocalAdb.markProvisioned(app)
                    l.onLog("本机 ADB 自洽配置通过：公钥已信任 · persist.adb.tcp.port=5555 · service.adb.tcp.port=5555 · 回环 su=uid 0(root)",
                            ActivationPipeline.LOG_OK)
                    return true
                }
                last = "persist=" + (if (persist.isEmpty()) "-" else persist) +
                        " service=" + (if (service.isEmpty()) "-" else service) +
                        (if (rooted) " · 回环 su 已 root" else " · 回环 su 未 root")
            }
            l.onLog("本机 ADB 持久化复验未通过（" + last + "）；未记录本机授权状态，下次开机自动守护不可用",
                    ActivationPipeline.LOG_WARN)
            return false
        } catch (t: Throwable) {
            l.onLog("本机 ADB 持久化异常：" + LocalAdb.shortMessage(t), ActivationPipeline.LOG_WARN)
            return false
        }
    }
}
