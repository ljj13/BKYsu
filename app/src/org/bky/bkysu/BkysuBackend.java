package org.bky.bkysu;

import android.content.Context;
import android.content.pm.PackageManager;

import java.util.concurrent.atomic.AtomicBoolean;

import rikka.shizuku.Shizuku;

/** Asynchronous application service facade used by the Activity and the watchdog. */
final class BkysuBackend {
    private BkysuBackend() {}

    interface Listener extends ActivationPipeline.Listener {}

    interface Callback<T> {
        void onResult(T value);
    }

    private static final AtomicBoolean HANDSHAKE = new AtomicBoolean(false);
    private static final AtomicBoolean PROVISION_ONLY = new AtomicBoolean(false);

    static boolean isBusy() {
        return ActivationPipeline.isRunning() || HANDSHAKE.get() || PROVISION_ONLY.get();
    }

    static final class Status {
        String transport = "";
        boolean localSelected;
        boolean provisioned;
        boolean shizukuBinder;
        boolean shizukuGranted;
        boolean localProbeOk;
        String localProbeDetail = "";
        boolean rootActive;
        boolean moduleLoaded;
        boolean guardRunning;
        boolean guardEnabled;
        boolean running;
        String automaticBlockReason = "";
        boolean keyExists;
        String fingerprint = "";
        String publicLine = "";
    }

    static Status status(Context context) {
        Context app = context.getApplicationContext();
        Status s = new Status();
        s.localSelected = LocalAdb.isLocalMode(app);
        s.transport = s.localSelected ? "本机 ADB" : "Shizuku";
        s.provisioned = LocalAdb.isProvisioned(app);
        s.running = isBusy();
        String blocked = RecoveryGuard.automaticBlockReason(app);
        s.automaticBlockReason = blocked == null ? "" : blocked;
        s.guardEnabled = KeepAliveService.isEnabled(app);
        s.guardRunning = KeepAliveService.isRunning();
        AdbKeyStore.KeyInfo key = AdbKeyStore.info(app);
        s.keyExists = key.exists;
        s.fingerprint = key.fingerprint;
        s.publicLine = key.publicLine;
        try {
            s.shizukuBinder = Shizuku.pingBinder();
            if (s.shizukuBinder) {
                s.shizukuGranted = Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
            }
        } catch (Throwable ignored) {
        }
        if (s.localSelected) {
            if (s.provisioned) {
                LocalAdb.Probe probe = LocalAdb.probe(app, 2500);
                s.localProbeOk = probe.ok;
                s.localProbeDetail = probe.detail;
                if (probe.ok) {
                    s.rootActive = checkRoot(new LocalAdbTransport(app));
                }
            } else {
                s.localProbeDetail = "尚未完成本机 ADB 自洽配置";
            }
        } else if (s.shizukuBinder && s.shizukuGranted) {
            s.rootActive = checkRoot(new ShizukuTransport());
        }
        s.moduleLoaded = s.rootActive;
        return s;
    }

    private static boolean checkRoot(ShellTransport transport) {
        try {
            ShellTransport.ExecResult r = transport.exec("su -c 'id'", 12000);
            return r.ok() && r.out.contains("uid=0(root)");
        } catch (Throwable t) {
            return false;
        }
    }

    static void statusAsync(Context context, Callback<Status> callback) {
        final Context app = context.getApplicationContext();
        new Thread(() -> {
            Status status = status(app);
            if (callback != null) callback.onResult(status);
        }, "bkysu-status").start();
    }

    /**
     * Shizuku-guided one-key path or already-authorized local path. For a local
     * selection this performs the 5555 handshake first so the system RSA dialog
     * can be accepted before the pipeline starts.
     */
    static void activateSelectedAsync(Context context, Listener listener, Callback<Boolean> callback) {
        String mode = LocalAdb.mode(context);
        if (LocalAdb.MODE_LOCAL.equals(mode)) {
            handshakeAndActivateAsync(context, listener, callback);
        } else {
            runPipelineAsync(context, LocalAdb.MODE_SHIZUKU, listener, callback);
        }
    }

    static void runPipelineAsync(Context context, String mode, Listener listener, Callback<Boolean> callback) {
        final Context app = context.getApplicationContext();
        new Thread(() -> {
            ShellTransport transport = Transports.create(app, mode);
            boolean ok = ActivationPipeline.run(app, transport, listener);
            if (callback != null) callback.onResult(ok);
        }, "bkysu-activation").start();
    }

    static void handshakeAndActivateAsync(Context context, Listener listener, Callback<Boolean> callback) {
        final Context app = context.getApplicationContext();
        if (!HANDSHAKE.compareAndSet(false, true)) {
            if (listener != null) {
                listener.onLog("本机握手已在进行中，请稍候", ActivationPipeline.LOG_WARN);
                listener.onFinished(false, "本机握手已在进行中");
            }
            if (callback != null) callback.onResult(false);
            return;
        }
        if (ActivationPipeline.isRunning() || PROVISION_ONLY.get()) {
            HANDSHAKE.set(false);
            if (listener != null) {
                listener.onLog("已有任务正在执行，请等待结束后再发起本机握手", ActivationPipeline.LOG_WARN);
                listener.onFinished(false, "已有任务正在执行");
            }
            if (callback != null) callback.onResult(false);
            return;
        }
        new Thread(() -> {
            boolean ok = false;
            try {
                AdbKeyStore.identity(app);
                if (listener != null) {
                    listener.onLog("正在连接 127.0.0.1:5555；如系统弹出 RSA 授权对话框，请勾选始终允许并点击“允许”…", ActivationPipeline.LOG_INFO);
                }
                LocalAdb.Probe probe = LocalAdb.probe(app, 90000);
                if (!probe.ok) {
                    String message = "本机 ADB 握手未通过：" + probe.detail;
                    if (listener != null) {
                        listener.onLog(message + "。请确认已在电脑执行 adb tcpip 5555，或改用 Shizuku 引导。", ActivationPipeline.LOG_ERROR);
                        listener.onFinished(false, message);
                    }
                    return;
                }
                if (listener != null) listener.onLog("本机 ADB 已连接：" + probe.detail + "，开始执行引导链路", ActivationPipeline.LOG_OK);
                ok = ActivationPipeline.run(app, new LocalAdbTransport(app), listener);
            } catch (Throwable t) {
                String message = "本机握手异常：" + LocalAdb.shortMessage(t);
                if (listener != null) {
                    listener.onLog(message, ActivationPipeline.LOG_ERROR);
                    listener.onFinished(false, message);
                }
            } finally {
                HANDSHAKE.set(false);
                if (callback != null) callback.onResult(ok);
            }
        }, "bkysu-handshake").start();
    }

    static void provisionNativeAsync(Context context, String mode, Listener listener, Callback<Boolean> callback) {
        final Context app = context.getApplicationContext();
        if (!PROVISION_ONLY.compareAndSet(false, true)) {
            if (listener != null) listener.onLog("已有配置任务正在执行", ActivationPipeline.LOG_WARN);
            if (callback != null) callback.onResult(false);
            return;
        }
        if (ActivationPipeline.isRunning() || HANDSHAKE.get()) {
            PROVISION_ONLY.set(false);
            if (listener != null) listener.onLog("引导链路正在执行，请等待结束后再单独写入公钥", ActivationPipeline.LOG_WARN);
            if (callback != null) callback.onResult(false);
            return;
        }
        new Thread(() -> {
            boolean ok = false;
            try {
                ShellTransport transport = Transports.create(app, mode);
                ok = AdbProvisioner.provision(app, transport, listener, false);
                if (listener != null) {
                    if (ok) listener.onLog("通过原生 su 写入公钥并开启 5555：成功", ActivationPipeline.LOG_OK);
                    else listener.onLog("通过原生 su 写入公钥并开启 5555：未完成（需要原生 root 与回环 5555 可用）", ActivationPipeline.LOG_WARN);
                }
            } catch (Throwable t) {
                if (listener != null) listener.onLog("写入公钥异常：" + LocalAdb.shortMessage(t), ActivationPipeline.LOG_ERROR);
            } finally {
                PROVISION_ONLY.set(false);
                if (callback != null) callback.onResult(ok);
            }
        }, "bkysu-provision").start();
    }

    static void resetKeyAsync(Context context, Callback<AdbKeyStore.KeyInfo> callback) {
        final Context app = context.getApplicationContext();
        new Thread(() -> {
            AdbKeyStore.KeyInfo info = AdbKeyStore.reset(app);
            if (callback != null) callback.onResult(info);
        }, "bkysu-key-reset").start();
    }

    static void setGuardEnabled(Context context, boolean enabled) {
        KeepAliveService.setEnabled(context, enabled);
    }

    /** Synchronous, listener-free entry used only by the foreground watchdog thread. */
    static boolean runAutomatic(Context context) {
        Context app = context.getApplicationContext();
        ShellTransport transport = new LocalAdbTransport(app);
        ActivationPipeline.Listener quiet = new ActivationPipeline.Listener() {
            @Override public void onLog(String message, int level) {}
            @Override public void onStage(int progress, String status, String detail, boolean failed) {}
        };
        return ActivationPipeline.run(app, transport, quiet);
    }
}
