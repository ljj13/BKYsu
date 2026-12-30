package org.bky.bkysu;

import android.content.Context;
import android.os.SystemClock;

import java.io.File;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Bootstrap Carrier -> BKYsu Kernel Module -> native su / KernelSU manager.
 * The chain is executed only through ShellTransport; every command is bounded.
 */
final class ActivationPipeline {
    static final int LOG_INFO = 0;
    static final int LOG_OK = 1;
    static final int LOG_WARN = 2;
    static final int LOG_ERROR = 3;
    static final int LOG_STEP = 4;

    private static final AtomicBoolean RUNNING = new AtomicBoolean(false);
    private static final String MODULE_PATH = AppConstants.REMOTE_DIR + "/" + AppConstants.MODULE.name;
    private static final String CARRIER_READY = "[BKYPROXY] ready domain=";

    private ActivationPipeline() {}

    interface Listener {
        void onLog(String message, int level);

        void onStage(int progress, String status, String detail, boolean failed);

        default void onRuntime(String key, String value) {}

        default void onFinished(boolean ok, String summary) {}
    }

    static boolean isRunning() {
        return RUNNING.get();
    }

    /** Shared advisory lock for non-pipeline root tasks (provision-only). */
    static boolean beginTask() {
        return RUNNING.compareAndSet(false, true);
    }

    static void endTask() {
        RUNNING.set(false);
    }

    private static final class Failure extends Exception {
        Failure(String message) {
            super(message);
        }
    }

    private static final class Progress {
        final Listener listener;

        Progress(Listener listener) {
            this.listener = listener == null ? noop() : listener;
        }

        static Listener noop() {
            return new Listener() {
                @Override public void onLog(String message, int level) {}
                @Override public void onStage(int progress, String status, String detail, boolean failed) {}
            };
        }

        void stage(int progress, String status, String detail) {
            listener.onStage(progress, status, detail, false);
        }

        void info(String message) {
            listener.onLog(message, LOG_INFO);
        }

        void ok(String message) {
            listener.onLog(message, LOG_OK);
        }

        void warn(String message) {
            listener.onLog(message, LOG_WARN);
        }

        void error(String message) {
            listener.onLog(message, LOG_ERROR);
        }

        void runtime(String key, String value) {
            listener.onRuntime(key, value);
        }
    }

    static boolean run(Context context, ShellTransport transport, Listener listener) {
        Progress p = new Progress(listener);
        if (!RUNNING.compareAndSet(false, true)) {
            p.error("已有激活任务正在执行，请等待当前任务结束");
            return false;
        }
        Context app = context.getApplicationContext();
        int lastProgress = 0;
        String lastStatus = "准备中";
        String lastDetail = "";
        try {
            p.stage(2, "校验运行环境", "通道：" + transport.label());
            lastProgress = 2; lastStatus = "校验设备与运行环境"; lastDetail = "通道：" + transport.label();
            DeviceInfo device = validateDevice(app, transport, p);
            p.runtime("transport", transport.label());
            p.runtime("kernel", device.kernel);
            p.runtime("model", device.model);

            p.stage(10, "校验负载并暂存", "检查 APK 内置负载的固定摘要");
            lastProgress = 10; lastStatus = "暂存引导负载"; lastDetail = "校验固定摘要";
            stagePayloads(app, transport, p);

            p.stage(22, "启动 Bootstrap Carrier", "每个开机周期仅启动一次");
            lastProgress = 22; lastStatus = "启动 Bootstrap Carrier"; lastDetail = "等待就绪标记";
            ensureCarrier(app, transport, p);

            p.stage(32, "探测内核滑窗地址", "ctl -c ks");
            lastProgress = 32; lastStatus = "探测内核地址"; lastDetail = "等待 slide=0x…";
            probeKernel(transport, p);

            p.stage(42, "打开内核模块句柄", "kfd");
            lastProgress = 42; lastStatus = "打开模块句柄"; lastDetail = "校验 kfd-open-rc";
            runKfd(transport, p);

            p.stage(54, "装载 BKYsu 内核模块", "kmodload");
            lastProgress = 54; lastStatus = "装载内核模块"; lastDetail = "等待 finit 阶段就绪";
            runKmodload(transport, p);

            p.stage(66, "注册指令通道", "ksys");
            lastProgress = 66; lastStatus = "注册指令通道"; lastDetail = "校验 ksys-raw-rc 与 ksid";
            runKsys(transport, p);

            if (readManagerPid(transport).isEmpty()) {
                p.info("KernelSU 管理器进程已退出，正在重新拉起…");
                startManager(transport);
            }
            p.stage(74, "提交 finit_module", "kgo");
            lastProgress = 74; lastStatus = "提交 finit_module"; lastDetail = "等待 finit rc=0x0";
            runKgo(transport, p);
            p.runtime("module_loaded", "1");

            p.stage(80, "重启 KernelSU 管理器", "刷新 root shell 缓存；不重启引导载体");
            lastProgress = 80; lastStatus = "重启 KernelSU 管理器"; lastDetail = "force-stop 后拉起";
            restartManagerOnce(transport, p);
            pollDriverLog(transport, p);

            p.stage(88, "验证原生 su", "su -c id 必须返回 uid=0(root)");
            lastProgress = 88; lastStatus = "验证原生 su"; lastDetail = "等待 uid=0(root)";
            waitForNativeRoot(transport, p);
            p.runtime("root", "1");

            p.stage(92, "本机 ADB 自洽配置", "写入公钥、开启 5555 并回环复验");
            lastProgress = 92; lastStatus = "本机 ADB 自洽配置"; lastDetail = "仅在校验通过后记录授权";
            boolean persisted = AdbProvisioner.provision(app, transport, p.listener, true);
            p.runtime("adb_persisted", persisted ? "1" : "0");

            String[] stages = AppConstants.BOOT_STAGES;
            for (int i = 0; i < stages.length; i++) {
                String stage = stages[i];
                int progress = 95 + i * 2;
                p.stage(progress, "执行开机阶段 " + stage, "通过原生 su 运行 /data/adb/ksud " + stage);
                lastProgress = progress; lastStatus = "执行开机阶段 " + stage; lastDetail = "等待阶段返回";
                runBootStage(transport, stage, p);
            }

            p.stage(99, "读取模块列表", "/data/adb/ksud module list");
            lastProgress = 99; lastStatus = "读取模块列表"; lastDetail = "解析模块 id";
            String modules = readModuleList(transport, p);
            p.runtime("modules", modules);

            ShellTransport.ExecResult finalRoot = transport.exec("su -c 'id'", 15000);
            if (!(finalRoot.ok() && finalRoot.out.contains("uid=0(root)"))) {
                throw new Failure("最终原生 su 复验未返回 uid=0(root)");
            }
            RecoveryGuard.markConfirmed(app);
            p.runtime("guard_bound", "1");
            String summary = "root 已激活 · su uid=0(root)"
                    + (persisted ? " · 本机 ADB 已自洽配置（5555）" : " · 本机 ADB 未完成持久化");
            p.stage(100, "激活完成", summary);
            p.ok(summary);
            p.listener.onFinished(true, summary);
            return true;
        } catch (Failure failure) {
            String message = sanitize(failure.getMessage());
            p.stage(lastProgress, lastStatus + " 未完成", message.isEmpty() ? lastDetail : message);
            p.error("激活未完成：" + message);
            p.listener.onFinished(false, message);
            return false;
        } catch (Throwable t) {
            String message = sanitize(LocalAdb.shortMessage(t));
            p.stage(lastProgress, lastStatus + " 未完成", message);
            p.error("激活异常：" + message);
            p.listener.onFinished(false, message);
            return false;
        } finally {
            RUNNING.set(false);
        }
    }

    private static final class DeviceInfo {
        String kernel = "";
        String boot = "";
        String model = "";
        String product = "";
        String device = "";
        String id = "";
        String managerPath = "";
        String managerPid = "";
    }

    private static DeviceInfo readDevice(ShellTransport transport) throws Exception {
        String script = "printf '__BK_KERNEL__'; uname -r; "
                + "printf '__BK_BOOT__'; getprop sys.boot_completed; "
                + "printf '__BK_MODEL__'; getprop ro.product.model; "
                + "printf '__BK_PRODUCT__'; getprop ro.product.name; "
                + "printf '__BK_DEVICE__'; getprop ro.product.device; "
                + "printf '__BK_ID__'; id; "
                + "printf '__BK_PKG__'; pm path " + AppConstants.MANAGER_PACKAGE + " 2>&1; "
                + "printf '__BK_PID__'; pidof " + AppConstants.MANAGER_PACKAGE;
        ShellTransport.ExecResult r = transport.exec(script, 15000);
        if (!r.ok()) throw new Failure("无法读取设备属性（rc=" + r.code + (r.timedOut ? "，超时" : "") + "）");
        DeviceInfo d = new DeviceInfo();
        String out = r.out.replace("\r", "");
        for (String segment : out.split("__BK_")) {
            int idx = segment.indexOf("__");
            if (idx < 0) continue;
            String key = segment.substring(0, idx);
            String value = segment.substring(idx + 2).trim();
            switch (key) {
                case "KERNEL": d.kernel = value; break;
                case "BOOT": d.boot = value; break;
                case "MODEL": d.model = value; break;
                case "PRODUCT": d.product = value; break;
                case "DEVICE": d.device = value; break;
                case "ID": d.id = value; break;
                case "PKG": d.managerPath = value; break;
                case "PID": d.managerPid = value; break;
                default: break;
            }
        }
        return d;
    }

    private static String readManagerPid(ShellTransport transport) {
        try {
            ShellTransport.ExecResult r = transport.exec("pidof " + AppConstants.MANAGER_PACKAGE, 5000);
            return r.ok() ? r.out.trim() : "";
        } catch (Throwable t) {
            return "";
        }
    }

    private static DeviceInfo validateDevice(Context app, ShellTransport transport, Progress p) throws Exception {
        DeviceInfo d = readDevice(transport);
        if (!"1".equals(d.boot)) throw new Failure("设备尚未完成开机（sys.boot_completed 不为 1）");
        if (!d.kernel.startsWith(AppConstants.KERNEL_PREFIX)) {
            throw new Failure("内核版本不受支持：" + sanitize(d.kernel) + "（需要 " + AppConstants.KERNEL_PREFIX + "）");
        }
        boolean modelOk = AppConstants.DEVICE_MODELS.contains(d.model)
                || "BKY-W20N".equals(d.product) || "BKY-W20N".equals(d.device);
        if (!modelOk) {
            throw new Failure("机型不受支持：model=" + sanitize(d.model)
                    + " product=" + sanitize(d.product) + " device=" + sanitize(d.device));
        }
        if (!d.id.contains("uid=2000(shell)")) {
            if (d.id.contains("uid=0")) throw new Failure("当前通道为 uid 0，不是标准 shell 通道；请使用本机 ADB 或 Shizuku 授权");
            throw new Failure("当前通道不是 uid 2000 shell");
        }
        if (!d.managerPath.contains("package:")) {
            throw new Failure("未找到 KernelSU 管理器（" + AppConstants.MANAGER_PACKAGE + "）");
        }
        if (d.managerPid.isEmpty()) {
            p.info("KernelSU 管理器未运行，正在启动…");
            startManager(transport);
            d = readDevice(transport);
            if (d.managerPid.isEmpty()) throw new Failure("KernelSU 管理器启动失败");
        }
        p.ok("设备校验通过：" + sanitize(d.model) + " · 内核 " + sanitize(d.kernel)
                + " · shell uid 2000 · KernelSU 管理器在线");
        return d;
    }

    private static void startManager(ShellTransport transport) throws Exception {
        ShellTransport.ExecResult r = transport.exec(
                "am start -W -n " + AppConstants.MANAGER_ACTIVITY, 15000);
        if (!r.out.contains("Status: ok") && !r.out.contains("Complete")) {
            transport.exec("monkey -p " + AppConstants.MANAGER_PACKAGE
                    + " -c android.intent.category.LAUNCHER 1", 12000);
        }
        for (int i = 0; i < 8; i++) {
            if (!readManagerPid(transport).isEmpty()) return;
            sleep(700);
        }
    }

    private static void restartManagerOnce(ShellTransport transport, Progress p) throws Exception {
        transport.exec("am force-stop " + AppConstants.MANAGER_PACKAGE, 12000);
        sleep(1000);
        ShellTransport.ExecResult r = transport.exec(
                "am start -W -n " + AppConstants.MANAGER_ACTIVITY, 15000);
        if (!r.out.contains("Status: ok") && !r.out.contains("Complete")) {
            transport.exec("monkey -p " + AppConstants.MANAGER_PACKAGE
                    + " -c android.intent.category.LAUNCHER 1", 12000);
        }
        sleep(1200);
        p.ok("KernelSU 管理器已重启一次，root shell 缓存已刷新");
    }

    private static void stagePayloads(Context app, ShellTransport transport, Progress p) throws Exception {
        PayloadStore.ensure(app);
        String dir = AppConstants.REMOTE_DIR;
        ShellTransport.ExecResult mk = transport.exec(
                "mkdir -p " + ShellTransport.quote(dir) + " && chmod 755 " + ShellTransport.quote(dir), 8000);
        if (!mk.ok()) throw new Failure("无法创建暂存目录（rc=" + mk.code + "）");
        File localDir = PayloadStore.dir(app);
        for (AppConstants.Payload payload : AppConstants.PAYLOADS) {
            File source = new File(localDir, payload.name);
            if (!source.isFile()) throw new Failure("本地负载缺失：" + payload.name);
            upload(transport, source, dir + "/" + payload.name, payload, p);
        }
        String links = "cd " + ShellTransport.quote(dir)
                + " && ln -sf " + AppConstants.GETPROP.name + " getprop"
                + " && ln -sf " + AppConstants.SAMPLE.name + " sample";
        ShellTransport.ExecResult lr = transport.exec(links, 8000);
        if (!lr.ok()) throw new Failure("无法创建辅助命令链接（rc=" + lr.code + "）");
        p.ok("5 个负载已校验并暂存到 " + dir);
    }

    private static void upload(ShellTransport transport, File source, String remote,
                               AppConstants.Payload payload, Progress p) throws Exception {
        byte[] data = Files.readAllBytes(source.toPath());
        if (data.length != payload.size) throw new Failure("负载大小不符：" + payload.name);
        String part = remote + ".part";
        ShellTransport.ExecResult rm = transport.exec("rm -f " + ShellTransport.quote(part), 5000);
        if (!rm.ok()) throw new Failure("无法清理暂存片段：" + payload.name);
        final int chunk = 90000;
        for (int offset = 0; offset < data.length; offset += chunk) {
            int length = Math.min(chunk, data.length - offset);
            String b64 = Base64.getEncoder().encodeToString(java.util.Arrays.copyOfRange(data, offset, offset + length));
            String cmd = "printf '%s' " + ShellTransport.quote(b64) + " | base64 -d >> " + ShellTransport.quote(part);
            ShellTransport.ExecResult r = transport.exec(cmd, 15000);
            if (!r.ok()) throw new Failure("写入暂存片段失败：" + payload.name + "（rc=" + r.code + "）");
            if (Thread.currentThread().isInterrupted()) throw new Failure("暂存被中断");
        }
        String finish = "mv -f " + ShellTransport.quote(part) + " " + ShellTransport.quote(remote)
                + " && chmod 755 " + ShellTransport.quote(remote)
                + " && sha256sum " + ShellTransport.quote(remote);
        ShellTransport.ExecResult r = transport.exec(finish, 15000);
        if (!r.ok()) throw new Failure("暂存文件落盘失败：" + payload.name + "（rc=" + r.code + "）");
        Matcher m = Pattern.compile("([0-9a-fA-F]{64})\\s").matcher(r.out);
        String actual = m.find() ? m.group(1).toLowerCase() : "";
        if (!payload.sha256.equals(actual)) throw new Failure("暂存摘要校验失败：" + payload.name);
    }

    private static void ensureCarrier(Context app, ShellTransport transport, Progress p) throws Exception {
        String dir = AppConstants.REMOTE_DIR;
        boolean attempted = RecoveryGuard.carrierAttemptedThisBoot(app);
        if (!attempted) {
            RecoveryGuard.markCarrierAttempt(app);
            String cmd = "cd " + ShellTransport.quote(dir)
                    + " && rm -f carrier.log carrier.pid"
                    + " && export PATH=" + ShellTransport.quote(dir) + ":/system/bin"
                    + " && nohup ./" + AppConstants.CARRIER.name + " > carrier.log 2>&1 < /dev/null &"
                    + " echo __BKYSU_LAUNCHED__=$!";
            transport.exec(cmd, 12000);
            p.info("引导载体已派发，等待就绪标记…");
        } else {
            RecoveryGuard.markPending(app);
            p.info("本次开机已有引导记录，复用现有载体状态（不重复启动）…");
        }
        long deadline = SystemClock.elapsedRealtime() + (attempted ? 3500 : 25000);
        boolean ready = false;
        while (SystemClock.elapsedRealtime() < deadline) {
            ShellTransport.ExecResult r = transport.exec(
                    "cat " + ShellTransport.quote(dir + "/carrier.log") + " 2>/dev/null | tail -n 30", 5000);
            if (r.ok() && r.out.contains(CARRIER_READY)) {
                ready = true;
                break;
            }
            sleep(500);
        }
        if (!ready) {
            if (attempted) throw new Failure("本次开机已启动过引导载体，但当前未检测到就绪状态；为避免重复加载，请重启设备后重试");
            throw new Failure("引导载体未在 25 秒内输出就绪标记");
        }
        p.ok("Bootstrap Carrier 已就绪");
    }

    private static String runCtl(ShellTransport transport, String request, long timeoutMs, String label) throws Exception {
        String cmd = "cd " + ShellTransport.quote(AppConstants.REMOTE_DIR)
                + " && ./" + AppConstants.CONTROL.name + " -c " + ShellTransport.quote(request);
        ShellTransport.ExecResult r = transport.exec(cmd, timeoutMs);
        if (!r.ok()) {
            throw new Failure("ctl " + label + " 未成功（rc=" + r.code + (r.timedOut ? "，超时" : "") + "）");
        }
        return r.out;
    }

    private static void probeKernel(ShellTransport transport, Progress p) throws Exception {
        String slide = null;
        for (int i = 0; i < 6; i++) {
            String cmd = "cd " + ShellTransport.quote(AppConstants.REMOTE_DIR)
                    + " && ./" + AppConstants.CONTROL.name + " -c ks";
            ShellTransport.ExecResult r = transport.exec(cmd, 8000);
            if (r.ok()) {
                Matcher m = Pattern.compile("slide=0x[0-9a-fA-F]+").matcher(r.out);
                if (m.find()) {
                    slide = m.group();
                    break;
                }
            }
            sleep(500);
        }
        if (slide == null) throw new Failure("内核探针未返回 slide=0x… 地址");
        p.ok("内核探针通过：" + slide);
    }

    private static void runKfd(ShellTransport transport, Progress p) throws Exception {
        String out = runCtl(transport, "kfd " + MODULE_PATH, 25000, "kfd");
        Matcher m = Pattern.compile("kfd-open-rc=0x([0-9a-fA-F]+)").matcher(out);
        if (!m.find()) throw new Failure("kfd 未返回 kfd-open-rc");
        BigInteger rc = new BigInteger(m.group(1), 16);
        if (rc.signum() <= 0 || rc.bitLength() > 63) throw new Failure("kfd 句柄无效：" + m.group());
        p.ok("模块句柄已打开：kfd-open-rc=0x" + m.group(1));
    }

    private static void runKmodload(ShellTransport transport, Progress p) throws Exception {
        String out = runCtl(transport, "kmodload " + MODULE_PATH, 35000, "kmodload");
        String[] bad = new String[]{
                "stage open/task failed", "no vendor_file SID", "post-switch open rc=", "SID allocation failed"
        };
        for (String marker : bad) {
            if (out.contains(marker)) throw new Failure("内核模块装载被拒绝（" + marker + "）");
        }
        boolean switched = out.contains("switched-retained-fd=");
        boolean finit = out.contains("calling finit fd=");
        boolean rawZero = out.contains("raw-switch-rc=0x0000000000000000");
        if (!(switched && finit && rawZero)) {
            Matcher m = Pattern.compile("raw-switch-rc=0x[0-9a-fA-F]+").matcher(out);
            throw new Failure("内核模块装载未完成 finit 前置阶段"
                    + (m.find() ? "（" + m.group() + "）" : ""));
        }
        p.ok("kmodload 前置阶段通过：switched-retained-fd / calling finit / raw-switch-rc=0x0000000000000000");
    }

    private static void runKsys(ShellTransport transport, Progress p) throws Exception {
        String out = runCtl(transport, "ksys", 25000, "ksys");
        Matcher m = Pattern.compile("ksys-raw-rc=0x([0-9a-fA-F]+)\\s+ksid=0x([0-9a-fA-F]+)").matcher(out);
        if (!m.find()) throw new Failure("ksys 未返回 ksys-raw-rc 与 ksid");
        BigInteger rc = new BigInteger(m.group(1), 16);
        BigInteger ksid = new BigInteger(m.group(2), 16);
        if (rc.signum() == 0 || ksid.signum() == 0) {
            throw new Failure("ksys 未注册指令通道：ksys-raw-rc=0x" + m.group(1) + " ksid=0x" + m.group(2));
        }
        p.ok("指令通道已注册：ksys-raw-rc=0x" + m.group(1) + " ksid=0x" + m.group(2));
    }

    private static void runKgo(ShellTransport transport, Progress p) throws Exception {
        String out = runCtl(transport, "kgo", 40000, "kgo");
        Matcher m = Pattern.compile("finit fd=0x([0-9a-fA-F]+)\\s+rc=0x([0-9a-fA-F]+)").matcher(out);
        if (!m.find()) throw new Failure("kgo 未返回 finit fd/rc");
        BigInteger rc = new BigInteger(m.group(2), 16);
        if (rc.signum() != 0) throw new Failure("finit_module 返回失败：rc=0x" + m.group(2));
        p.ok("finit_module 返回 0（fd=0x" + m.group(1) + "）");
    }

    private static void pollDriverLog(ShellTransport transport, Progress p) {
        boolean callback = false;
        boolean info = false;
        for (int i = 0; i < 4; i++) {
            try {
                ShellTransport.ExecResult r = transport.exec(
                        "cd " + ShellTransport.quote(AppConstants.REMOTE_DIR)
                                + " && ./" + AppConstants.CONTROL.name + " -c klog 2>&1 | tail -n 300", 12000);
                if (r.ok()) {
                    if (r.out.contains("bkyksu_remote: callback") || r.out.contains("bkyksu: GRANT_ROOT")) {
                        callback = true;
                    }
                    if (r.out.contains("bkyksu: GET_INFO")) info = true;
                    if (callback || info) break;
                }
            } catch (Throwable ignored) {
            }
            sleep(1200);
        }
        if (callback) p.ok("驱动日志已出现 callback 回调");
        else if (info) p.ok("驱动日志已出现 GET_INFO 应答");
        else p.info("驱动日志暂未出现 callback/GET_INFO，继续以原生 su 为准");
    }

    private static void waitForNativeRoot(ShellTransport transport, Progress p) throws Exception {
        String last = "";
        for (int attempt = 0; attempt < 8; attempt++) {
            try {
                ShellTransport.ExecResult r = transport.exec("su -c 'id'", 15000);
                if (r.ok() && r.out.contains("uid=0(root)")) {
                    p.ok("原生 su 验证通过：uid=0(root)");
                    return;
                }
                last = r.timedOut ? "su 超时" : (r.code == 0 ? "未返回 uid=0(root)" : "su rc=" + r.code);
            } catch (Throwable t) {
                last = sanitize(LocalAdb.shortMessage(t));
            }
            sleep(1200);
        }
        throw new Failure("原生 su 未返回 uid=0(root)" + (last.isEmpty() ? "" : "（" + last + "）"));
    }

    private static void runBootStage(ShellTransport transport, String stage, Progress p) {
        String inner = "timeout 60 /data/adb/ksud " + stage + " 2>&1; echo __BKYSU_RC__=$?";
        try {
            ShellTransport.ExecResult r = transport.exec("su -c " + ShellTransport.quote(inner), 75000);
            Matcher m = Pattern.compile("__BKYSU_RC__=(\\d+)").matcher(r.out);
            if (m.find()) {
                int rc = Integer.parseInt(m.group(1));
                StringBuilder message = new StringBuilder();
                for (String line : r.out.replace("\r", "").split("\\n")) {
                    String trimmed = line.trim();
                    if (trimmed.isEmpty() || trimmed.startsWith("__BKYSU_RC__=")) continue;
                    if (message.length() > 0) message.append(" · ");
                    message.append(trimmed);
                }
                String hint = sanitize(message.toString());
                if (hint.length() > 180) hint = hint.substring(0, 180) + "…";
                if (rc == 0) {
                    p.ok("阶段 " + stage + " 完成（rc=0）" + (hint.isEmpty() ? "" : "：" + hint));
                } else {
                    p.warn("阶段 " + stage + " 返回 rc=" + rc + (hint.isEmpty() ? "" : "：" + hint));
                }
            } else if (r.timedOut) {
                p.warn("阶段 " + stage + " 未在 75 秒内返回");
            } else {
                p.warn("阶段 " + stage + " 未返回 rc（shell rc=" + r.code + "）");
            }
        } catch (Throwable t) {
            p.warn("阶段 " + stage + " 执行异常：" + sanitize(LocalAdb.shortMessage(t)));
        }
    }

    private static String readModuleList(ShellTransport transport, Progress p) {
        try {
            ShellTransport.ExecResult r = transport.exec("su -c '/data/adb/ksud module list'", 20000);
            if (!r.ok()) {
                p.warn("模块列表不可用（rc=" + r.code + "）");
                return "不可用";
            }
            Set<String> ids = new LinkedHashSet<>();
            Matcher m = Pattern.compile("\"id\"\\s*:\\s*\"([^\"]+)\"").matcher(r.out);
            while (m.find()) ids.add(m.group(1));
            String list;
            if (ids.isEmpty()) {
                String trimmed = r.out.trim();
                list = trimmed.isEmpty() ? "空" : "未返回模块 id";
            } else {
                list = String.join(", ", new ArrayList<>(ids));
            }
            p.ok("模块列表：" + sanitize(list));
            return list;
        } catch (Throwable t) {
            p.warn("模块列表读取异常：" + sanitize(LocalAdb.shortMessage(t)));
            return "不可用";
        }
    }

    private static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    /** Display-only guard: strip control characters and trial-history style tokens from shell output. */
    static String sanitize(String value) {
        if (value == null) return "";
        String out = value.replace('\r', ' ').replace('\n', ' ').replace('\0', ' ');
        out = out.replaceAll("(?i)\\b(?:p|v)\\d{2,4}\\b", "·");
        out = out.replaceAll("(?i)\\bround[-_ ]?\\d+\\b", "·");
        out = out.replaceAll("\\s+", " ").trim();
        return out.length() <= 180 ? out : out.substring(0, 180) + "…";
    }
}
