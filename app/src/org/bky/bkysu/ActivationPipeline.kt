package org.bky.bkysu

import android.content.Context
import android.os.SystemClock

import java.io.File
import java.math.BigInteger
import java.nio.file.Files
import java.util.Base64
import java.util.LinkedHashSet
import java.util.concurrent.atomic.AtomicBoolean
import java.util.regex.Pattern

/**
 * Bootstrap Carrier -> BKYsu Kernel Module -> native su / KernelSU manager.
 * The chain is executed only through ShellTransport; every command is bounded.
 */
internal object ActivationPipeline {
    const val LOG_INFO = 0
    const val LOG_OK = 1
    const val LOG_WARN = 2
    const val LOG_ERROR = 3
    const val LOG_STEP = 4

    private val RUNNING = AtomicBoolean(false)
    private val MODULE_PATH = AppConstants.REMOTE_DIR + "/" + AppConstants.MODULE.name
    private const val CARRIER_READY = "[BKYPROXY] ready domain="

    interface Listener {
        fun onLog(message: String, level: Int)
        fun onStage(progress: Int, status: String, detail: String, failed: Boolean)
        fun onRuntime(key: String, value: String) {}
        fun onFinished(ok: Boolean, summary: String) {}
    }

    fun isRunning(): Boolean = RUNNING.get()

    /** Shared advisory lock for non-pipeline root tasks (provision-only). */
    fun beginTask(): Boolean = RUNNING.compareAndSet(false, true)

    fun endTask() {
        RUNNING.set(false)
    }

    private class Failure(message: String) : Exception(message)

    private class Progress(listener: Listener?) {
        val listener: Listener = listener ?: noop()

        fun stage(progress: Int, status: String, detail: String) {
            listener.onStage(progress, status, detail, false)
        }

        fun info(message: String) {
            listener.onLog(message, LOG_INFO)
        }

        fun ok(message: String) {
            listener.onLog(message, LOG_OK)
        }

        fun warn(message: String) {
            listener.onLog(message, LOG_WARN)
        }

        fun error(message: String) {
            listener.onLog(message, LOG_ERROR)
        }

        fun runtime(key: String, value: String) {
            listener.onRuntime(key, value)
        }

        companion object {
            fun noop(): Listener = object : Listener {
                override fun onLog(message: String, level: Int) {}
                override fun onStage(progress: Int, status: String, detail: String, failed: Boolean) {}
            }
        }
    }

    fun run(context: Context, transport: ShellTransport, listener: Listener?): Boolean {
        val p = Progress(listener)
        if (!RUNNING.compareAndSet(false, true)) {
            p.error("已有激活任务正在执行，请等待当前任务结束")
            return false
        }
        val app = context.applicationContext
        var lastProgress = 0
        var lastStatus = "准备中"
        var lastDetail = ""
        try {
            p.stage(2, "校验运行环境", "通道：" + transport.label())
            lastProgress = 2; lastStatus = "校验设备与运行环境"; lastDetail = "通道：" + transport.label()
            var device = validateDevice(app, transport, p)
            p.runtime("transport", transport.label())
            p.runtime("kernel", device.kernel)
            p.runtime("model", device.model)

            p.stage(10, "校验负载并暂存", "检查 APK 内置负载的固定摘要")
            lastProgress = 10; lastStatus = "暂存引导负载"; lastDetail = "校验固定摘要"
            stagePayloads(app, transport, p)

            p.stage(22, "启动 Bootstrap Carrier", "每个开机周期仅启动一次")
            lastProgress = 22; lastStatus = "启动 Bootstrap Carrier"; lastDetail = "等待就绪标记"
            ensureCarrier(app, transport, p)

            p.stage(32, "探测内核滑窗地址", "ctl -c ks")
            lastProgress = 32; lastStatus = "探测内核地址"; lastDetail = "等待 slide=0x…"
            probeKernel(transport, p)

            p.stage(42, "打开内核模块句柄", "kfd")
            lastProgress = 42; lastStatus = "打开模块句柄"; lastDetail = "校验 kfd-open-rc"
            runKfd(transport, p)

            p.stage(54, "装载 BKYsu 内核模块", "kmodload")
            lastProgress = 54; lastStatus = "装载内核模块"; lastDetail = "等待 finit 阶段就绪"
            runKmodload(transport, p)

            p.stage(66, "注册指令通道", "ksys")
            lastProgress = 66; lastStatus = "注册指令通道"; lastDetail = "校验 ksys-raw-rc 与 ksid"
            runKsys(transport, p)

            if (readManagerPid(transport).isEmpty()) {
                p.info("KernelSU 管理器进程已退出，正在重新拉起…")
                startManager(transport)
            }
            p.stage(74, "提交 finit_module", "kgo")
            lastProgress = 74; lastStatus = "提交 finit_module"; lastDetail = "等待 finit rc=0x0"
            runKgo(transport, p)
            p.runtime("module_loaded", "1")

            p.stage(80, "重启 KernelSU 管理器", "刷新 root shell 缓存；不重启引导载体")
            lastProgress = 80; lastStatus = "重启 KernelSU 管理器"; lastDetail = "force-stop 后拉起"
            restartManagerOnce(transport, p)
            pollDriverLog(transport, p)

            p.stage(88, "验证原生 su", "su -c id 必须返回 uid=0(root)")
            lastProgress = 88; lastStatus = "验证原生 su"; lastDetail = "等待 uid=0(root)"
            waitForNativeRoot(transport, p)
            p.runtime("root", "1")

            p.stage(92, "本机 ADB 自洽配置", "写入公钥、开启 5555 并回环复验")
            lastProgress = 92; lastStatus = "本机 ADB 自洽配置"; lastDetail = "仅在校验通过后记录授权"
            val persisted = AdbProvisioner.provision(app, transport, p.listener, true)
            p.runtime("adb_persisted", if (persisted) "1" else "0")

            val stages = AppConstants.BOOT_STAGES
            for (i in stages.indices) {
                val stage = stages[i]
                val progress = 95 + i * 2
                p.stage(progress, "执行开机阶段 " + stage, "通过原生 su 运行 /data/adb/ksud " + stage)
                lastProgress = progress; lastStatus = "执行开机阶段 " + stage; lastDetail = "等待阶段返回"
                runBootStage(transport, stage, p)
            }

            p.stage(99, "读取模块列表", "/data/adb/ksud module list")
            lastProgress = 99; lastStatus = "读取模块列表"; lastDetail = "解析模块 id"
            val modules = readModuleList(transport, p)
            p.runtime("modules", modules)

            val finalRoot = transport.exec("su -c 'id'", 15000)
            if (!(finalRoot.ok() && finalRoot.out.contains("uid=0(root)"))) {
                throw Failure("最终原生 su 复验未返回 uid=0(root)")
            }
            RecoveryGuard.markConfirmed(app)
            p.runtime("guard_bound", "1")
            val summary = "root 已激活 · su uid=0(root)" +
                    (if (persisted) " · 本机 ADB 已自洽配置（5555）" else " · 本机 ADB 未完成持久化")
            p.stage(100, "激活完成", summary)
            p.ok(summary)
            p.listener.onFinished(true, summary)
            return true
        } catch (failure: Failure) {
            val message = sanitize(failure.message)
            p.stage(lastProgress, lastStatus + " 未完成", if (message.isEmpty()) lastDetail else message)
            p.error("激活未完成：" + message)
            p.listener.onFinished(false, message)
            return false
        } catch (t: Throwable) {
            val message = sanitize(LocalAdb.shortMessage(t))
            p.stage(lastProgress, lastStatus + " 未完成", message)
            p.error("激活异常：" + message)
            p.listener.onFinished(false, message)
            return false
        } finally {
            RUNNING.set(false)
        }
    }

    private class DeviceInfo {
        var kernel = ""
        var boot = ""
        var model = ""
        var product = ""
        var device = ""
        var id = ""
        var managerPath = ""
        var managerPid = ""
    }

    @Throws(Exception::class)
    private fun readDevice(transport: ShellTransport): DeviceInfo {
        val script = "printf '__BK_KERNEL__'; uname -r; " +
                "printf '__BK_BOOT__'; getprop sys.boot_completed; " +
                "printf '__BK_MODEL__'; getprop ro.product.model; " +
                "printf '__BK_PRODUCT__'; getprop ro.product.name; " +
                "printf '__BK_DEVICE__'; getprop ro.product.device; " +
                "printf '__BK_ID__'; id; " +
                "printf '__BK_PKG__'; pm path " + AppConstants.MANAGER_PACKAGE + " 2>&1; " +
                "printf '__BK_PID__'; pidof " + AppConstants.MANAGER_PACKAGE
        val r = transport.exec(script, 15000)
        if (!r.ok()) throw Failure("无法读取设备属性（rc=" + r.code + (if (r.timedOut) "，超时" else "") + "）")
        val d = DeviceInfo()
        val out = r.out.replace("\r", "")
        for (segment in out.split("__BK_")) {
            val idx = segment.indexOf("__")
            if (idx < 0) continue
            val key = segment.substring(0, idx)
            val value = segment.substring(idx + 2).trim()
            when (key) {
                "KERNEL" -> d.kernel = value
                "BOOT" -> d.boot = value
                "MODEL" -> d.model = value
                "PRODUCT" -> d.product = value
                "DEVICE" -> d.device = value
                "ID" -> d.id = value
                "PKG" -> d.managerPath = value
                "PID" -> d.managerPid = value
            }
        }
        return d
    }

    private fun readManagerPid(transport: ShellTransport): String {
        try {
            val r = transport.exec("pidof " + AppConstants.MANAGER_PACKAGE, 5000)
            return if (r.ok()) r.out.trim() else ""
        } catch (t: Throwable) {
            return ""
        }
    }

    @Throws(Exception::class)
    private fun validateDevice(app: Context, transport: ShellTransport, p: Progress): DeviceInfo {
        var d = readDevice(transport)
        if ("1" != d.boot) throw Failure("设备尚未完成开机（sys.boot_completed 不为 1）")
        if (!d.kernel.startsWith(AppConstants.KERNEL_PREFIX)) {
            throw Failure("内核版本不受支持：" + sanitize(d.kernel) + "（需要 " + AppConstants.KERNEL_PREFIX + "）")
        }
        val modelOk = AppConstants.DEVICE_MODELS.contains(d.model) ||
                "BKY-W20N" == d.product || "BKY-W20N" == d.device
        if (!modelOk) {
            throw Failure("机型不受支持：model=" + sanitize(d.model) +
                    " product=" + sanitize(d.product) + " device=" + sanitize(d.device))
        }
        if (!d.id.contains("uid=2000(shell)")) {
            if (d.id.contains("uid=0")) throw Failure("当前通道为 uid 0，不是标准 shell 通道；请使用本机 ADB 或 Shizuku 授权")
            throw Failure("当前通道不是 uid 2000 shell")
        }
        if (!d.managerPath.contains("package:")) {
            throw Failure("未找到 KernelSU 管理器（" + AppConstants.MANAGER_PACKAGE + "）")
        }
        if (d.managerPid.isEmpty()) {
            p.info("KernelSU 管理器未运行，正在启动…")
            startManager(transport)
            d = readDevice(transport)
            if (d.managerPid.isEmpty()) throw Failure("KernelSU 管理器启动失败")
        }
        p.ok("设备校验通过：" + sanitize(d.model) + " · 内核 " + sanitize(d.kernel) +
                " · shell uid 2000 · KernelSU 管理器在线")
        return d
    }

    @Throws(Exception::class)
    private fun startManager(transport: ShellTransport) {
        val r = transport.exec("am start -W -n " + AppConstants.MANAGER_ACTIVITY, 15000)
        if (!r.out.contains("Status: ok") && !r.out.contains("Complete")) {
            transport.exec("monkey -p " + AppConstants.MANAGER_PACKAGE +
                    " -c android.intent.category.LAUNCHER 1", 12000)
        }
        for (i in 0 until 8) {
            if (readManagerPid(transport).isNotEmpty()) return
            sleep(700)
        }
    }

    @Throws(Exception::class)
    private fun restartManagerOnce(transport: ShellTransport, p: Progress) {
        transport.exec("am force-stop " + AppConstants.MANAGER_PACKAGE, 12000)
        sleep(1000)
        val r = transport.exec("am start -W -n " + AppConstants.MANAGER_ACTIVITY, 15000)
        if (!r.out.contains("Status: ok") && !r.out.contains("Complete")) {
            transport.exec("monkey -p " + AppConstants.MANAGER_PACKAGE +
                    " -c android.intent.category.LAUNCHER 1", 12000)
        }
        sleep(1200)
        p.ok("KernelSU 管理器已重启一次，root shell 缓存已刷新")
    }

    @Throws(Exception::class)
    private fun stagePayloads(app: Context, transport: ShellTransport, p: Progress) {
        PayloadStore.ensure(app)
        val dir = AppConstants.REMOTE_DIR
        val mk = transport.exec(
                "mkdir -p " + ShellTransport.quote(dir) + " && chmod 755 " + ShellTransport.quote(dir), 8000)
        if (!mk.ok()) throw Failure("无法创建暂存目录（rc=" + mk.code + "）")
        val localDir = PayloadStore.dir(app)
        for (payload in AppConstants.PAYLOADS) {
            val source = File(localDir, payload.name)
            if (!source.isFile) throw Failure("本地负载缺失：" + payload.name)
            upload(transport, source, dir + "/" + payload.name, payload, p)
        }
        val links = "cd " + ShellTransport.quote(dir) +
                " && ln -sf " + AppConstants.GETPROP.name + " getprop" +
                " && ln -sf " + AppConstants.SAMPLE.name + " sample"
        val lr = transport.exec(links, 8000)
        if (!lr.ok()) throw Failure("无法创建辅助命令链接（rc=" + lr.code + "）")
        p.ok("5 个负载已校验并暂存到 " + dir)
    }

    @Throws(Exception::class)
    private fun upload(transport: ShellTransport, source: File, remote: String,
                       payload: AppConstants.Payload, p: Progress) {
        val data = Files.readAllBytes(source.toPath())
        if (data.size.toLong() != payload.size) throw Failure("负载大小不符：" + payload.name)
        val part = remote + ".part"
        val rm = transport.exec("rm -f " + ShellTransport.quote(part), 5000)
        if (!rm.ok()) throw Failure("无法清理暂存片段：" + payload.name)
        val chunk = 90000
        var offset = 0
        while (offset < data.size) {
            val length = Math.min(chunk, data.size - offset)
            val b64 = Base64.getEncoder().encodeToString(data.copyOfRange(offset, offset + length))
            val cmd = "printf '%s' " + ShellTransport.quote(b64) + " | base64 -d >> " + ShellTransport.quote(part)
            val r = transport.exec(cmd, 15000)
            if (!r.ok()) throw Failure("写入暂存片段失败：" + payload.name + "（rc=" + r.code + "）")
            if (Thread.currentThread().isInterrupted) throw Failure("暂存被中断")
            offset += chunk
        }
        val finish = "mv -f " + ShellTransport.quote(part) + " " + ShellTransport.quote(remote) +
                " && chmod 755 " + ShellTransport.quote(remote) +
                " && sha256sum " + ShellTransport.quote(remote)
        val r = transport.exec(finish, 15000)
        if (!r.ok()) throw Failure("暂存文件落盘失败：" + payload.name + "（rc=" + r.code + "）")
        val m = Pattern.compile("([0-9a-fA-F]{64})\\s").matcher(r.out)
        val actual = if (m.find()) m.group(1).lowercase() else ""
        if (payload.sha256 != actual) throw Failure("暂存摘要校验失败：" + payload.name)
    }

    @Throws(Exception::class)
    private fun ensureCarrier(app: Context, transport: ShellTransport, p: Progress) {
        val dir = AppConstants.REMOTE_DIR
        val attempted = RecoveryGuard.carrierAttemptedThisBoot(app)
        if (!attempted) {
            RecoveryGuard.markCarrierAttempt(app)
            val cmd = "cd " + ShellTransport.quote(dir) +
                    " && rm -f carrier.log carrier.pid" +
                    " && export PATH=" + ShellTransport.quote(dir) + ":/system/bin" +
                    " && nohup ./" + AppConstants.CARRIER.name + " > carrier.log 2>&1 < /dev/null &" +
                    " echo __BKYSU_LAUNCHED__=\$!"
            transport.exec(cmd, 12000)
            p.info("引导载体已派发，等待就绪标记…")
        } else {
            RecoveryGuard.markPending(app)
            p.info("本次开机已有引导记录，复用现有载体状态（不重复启动）…")
        }
        val deadline = SystemClock.elapsedRealtime() + (if (attempted) 3500 else 25000)
        var ready = false
        while (SystemClock.elapsedRealtime() < deadline) {
            val r = transport.exec(
                    "cat " + ShellTransport.quote(dir + "/carrier.log") + " 2>/dev/null | tail -n 30", 5000)
            if (r.ok() && r.out.contains(CARRIER_READY)) {
                ready = true
                break
            }
            sleep(500)
        }
        if (!ready) {
            if (attempted) throw Failure("本次开机已启动过引导载体，但当前未检测到就绪状态；为避免重复加载，请重启设备后重试")
            throw Failure("引导载体未在 25 秒内输出就绪标记")
        }
        p.ok("Bootstrap Carrier 已就绪")
    }

    @Throws(Exception::class)
    private fun runCtl(transport: ShellTransport, request: String, timeoutMs: Long, label: String): String {
        val cmd = "cd " + ShellTransport.quote(AppConstants.REMOTE_DIR) +
                " && ./" + AppConstants.CONTROL.name + " -c " + ShellTransport.quote(request)
        val r = transport.exec(cmd, timeoutMs)
        if (!r.ok()) {
            throw Failure("ctl " + label + " 未成功（rc=" + r.code + (if (r.timedOut) "，超时" else "") + "）")
        }
        return r.out
    }

    @Throws(Exception::class)
    private fun probeKernel(transport: ShellTransport, p: Progress) {
        var slide: String? = null
        for (i in 0 until 6) {
            val cmd = "cd " + ShellTransport.quote(AppConstants.REMOTE_DIR) +
                    " && ./" + AppConstants.CONTROL.name + " -c ks"
            val r = transport.exec(cmd, 8000)
            if (r.ok()) {
                val m = Pattern.compile("slide=0x[0-9a-fA-F]+").matcher(r.out)
                if (m.find()) {
                    slide = m.group()
                    break
                }
            }
            sleep(500)
        }
        if (slide == null) throw Failure("内核探针未返回 slide=0x… 地址")
        p.ok("内核探针通过：" + slide)
    }

    @Throws(Exception::class)
    private fun runKfd(transport: ShellTransport, p: Progress) {
        val out = runCtl(transport, "kfd " + MODULE_PATH, 25000, "kfd")
        val m = Pattern.compile("kfd-open-rc=0x([0-9a-fA-F]+)").matcher(out)
        if (!m.find()) throw Failure("kfd 未返回 kfd-open-rc")
        val rc = BigInteger(m.group(1), 16)
        if (rc.signum() <= 0 || rc.bitLength() > 63) throw Failure("kfd 句柄无效：" + m.group())
        p.ok("模块句柄已打开：kfd-open-rc=0x" + m.group(1))
    }

    @Throws(Exception::class)
    private fun runKmodload(transport: ShellTransport, p: Progress) {
        val out = runCtl(transport, "kmodload " + MODULE_PATH, 35000, "kmodload")
        val bad = arrayOf(
                "stage open/task failed", "no vendor_file SID", "post-switch open rc=", "SID allocation failed")
        for (marker in bad) {
            if (out.contains(marker)) throw Failure("内核模块装载被拒绝（" + marker + "）")
        }
        val switched = out.contains("switched-retained-fd=")
        val finit = out.contains("calling finit fd=")
        val rawZero = out.contains("raw-switch-rc=0x0000000000000000")
        if (!(switched && finit && rawZero)) {
            val m = Pattern.compile("raw-switch-rc=0x[0-9a-fA-F]+").matcher(out)
            throw Failure("内核模块装载未完成 finit 前置阶段" +
                    (if (m.find()) "（" + m.group() + "）" else ""))
        }
        p.ok("kmodload 前置阶段通过：switched-retained-fd / calling finit / raw-switch-rc=0x0000000000000000")
    }

    @Throws(Exception::class)
    private fun runKsys(transport: ShellTransport, p: Progress) {
        val out = runCtl(transport, "ksys", 25000, "ksys")
        val m = Pattern.compile("ksys-raw-rc=0x([0-9a-fA-F]+)\\s+ksid=0x([0-9a-fA-F]+)").matcher(out)
        if (!m.find()) throw Failure("ksys 未返回 ksys-raw-rc 与 ksid")
        val rc = BigInteger(m.group(1), 16)
        val ksid = BigInteger(m.group(2), 16)
        if (rc.signum() == 0 || ksid.signum() == 0) {
            throw Failure("ksys 未注册指令通道：ksys-raw-rc=0x" + m.group(1) + " ksid=0x" + m.group(2))
        }
        p.ok("指令通道已注册：ksys-raw-rc=0x" + m.group(1) + " ksid=0x" + m.group(2))
    }

    @Throws(Exception::class)
    private fun runKgo(transport: ShellTransport, p: Progress) {
        val out = runCtl(transport, "kgo", 40000, "kgo")
        val m = Pattern.compile("finit fd=0x([0-9a-fA-F]+)\\s+rc=0x([0-9a-fA-F]+)").matcher(out)
        if (!m.find()) throw Failure("kgo 未返回 finit fd/rc")
        val rc = BigInteger(m.group(2), 16)
        if (rc.signum() != 0) throw Failure("finit_module 返回失败：rc=0x" + m.group(2))
        p.ok("finit_module 返回 0（fd=0x" + m.group(1) + "）")
    }

    private fun pollDriverLog(transport: ShellTransport, p: Progress) {
        var callback = false
        var info = false
        for (i in 0 until 4) {
            try {
                val r = transport.exec(
                        "cd " + ShellTransport.quote(AppConstants.REMOTE_DIR) +
                                " && ./" + AppConstants.CONTROL.name + " -c klog 2>&1 | tail -n 300", 12000)
                if (r.ok()) {
                    if (r.out.contains("bkyksu_remote: callback") || r.out.contains("bkyksu: GRANT_ROOT")) {
                        callback = true
                    }
                    if (r.out.contains("bkyksu: GET_INFO")) info = true
                    if (callback || info) break
                }
            } catch (ignored: Throwable) {
            }
            sleep(1200)
        }
        if (callback) p.ok("驱动日志已出现 callback 回调")
        else if (info) p.ok("驱动日志已出现 GET_INFO 应答")
        else p.info("驱动日志暂未出现 callback/GET_INFO，继续以原生 su 为准")
    }

    @Throws(Exception::class)
    private fun waitForNativeRoot(transport: ShellTransport, p: Progress) {
        var last = ""
        for (attempt in 0 until 8) {
            try {
                val r = transport.exec("su -c 'id'", 15000)
                if (r.ok() && r.out.contains("uid=0(root)")) {
                    p.ok("原生 su 验证通过：uid=0(root)")
                    return
                }
                last = if (r.timedOut) "su 超时" else if (r.code == 0) "未返回 uid=0(root)" else "su rc=" + r.code
            } catch (t: Throwable) {
                last = sanitize(LocalAdb.shortMessage(t))
            }
            sleep(1200)
        }
        throw Failure("原生 su 未返回 uid=0(root)" + (if (last.isEmpty()) "" else "（" + last + "）"))
    }

    private fun runBootStage(transport: ShellTransport, stage: String, p: Progress) {
        val inner = "timeout 60 /data/adb/ksud " + stage + " 2>&1; echo __BKYSU_RC__=\$?"
        try {
            val r = transport.exec("su -c " + ShellTransport.quote(inner), 75000)
            val m = Pattern.compile("__BKYSU_RC__=(\\d+)").matcher(r.out)
            if (m.find()) {
                val rc = m.group(1).toInt()
                val message = StringBuilder()
                for (line in r.out.replace("\r", "").split("\n")) {
                    val trimmed = line.trim()
                    if (trimmed.isEmpty() || trimmed.startsWith("__BKYSU_RC__=")) continue
                    if (message.isNotEmpty()) message.append(" · ")
                    message.append(trimmed)
                }
                var hint = sanitize(message.toString())
                if (hint.length > 180) hint = hint.substring(0, 180) + "…"
                if (rc == 0) {
                    p.ok("阶段 " + stage + " 完成（rc=0）" + (if (hint.isEmpty()) "" else "：" + hint))
                } else {
                    p.warn("阶段 " + stage + " 返回 rc=" + rc + (if (hint.isEmpty()) "" else "：" + hint))
                }
            } else if (r.timedOut) {
                p.warn("阶段 " + stage + " 未在 75 秒内返回")
            } else {
                p.warn("阶段 " + stage + " 未返回 rc（shell rc=" + r.code + "）")
            }
        } catch (t: Throwable) {
            p.warn("阶段 " + stage + " 执行异常：" + sanitize(LocalAdb.shortMessage(t)))
        }
    }

    private fun readModuleList(transport: ShellTransport, p: Progress): String {
        try {
            val r = transport.exec("su -c '/data/adb/ksud module list'", 20000)
            if (!r.ok()) {
                p.warn("模块列表不可用（rc=" + r.code + "）")
                return "不可用"
            }
            val ids = LinkedHashSet<String>()
            val m = Pattern.compile("\"id\"\\s*:\\s*\"([^\"]+)\"").matcher(r.out)
            while (m.find()) ids.add(m.group(1))
            val list: String
            if (ids.isEmpty()) {
                val trimmed = r.out.trim()
                list = if (trimmed.isEmpty()) "空" else "未返回模块 id"
            } else {
                list = ids.joinToString(", ")
            }
            p.ok("模块列表：" + sanitize(list))
            return list
        } catch (t: Throwable) {
            p.warn("模块列表读取异常：" + sanitize(LocalAdb.shortMessage(t)))
            return "不可用"
        }
    }

    private fun sleep(ms: Long) {
        try {
            Thread.sleep(ms)
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    /** Display-only guard: strip control characters and trial-history style tokens from shell output. */
    fun sanitize(value: String?): String {
        if (value == null) return ""
        var out = value.replace('\r', ' ').replace('\n', ' ').replace('\u0000', ' ')
        out = out.replace(Regex("(?i)\\b(?:p|v)\\d{2,4}\\b"), "·")
        out = out.replace(Regex("(?i)\\bround[-_ ]?\\d+\\b"), "·")
        out = out.replace(Regex("\\s+"), " ").trim()
        return if (out.length <= 180) out else out.substring(0, 180) + "…"
    }
}
