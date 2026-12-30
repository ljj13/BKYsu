package org.bky.bkysu;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;

/**
 * Foreground watchdog. It never relaunches the carrier inside one boot while a
 * previous attempt is unconfirmed; RecoveryGuard supplies the boot fuse.
 */
public final class KeepAliveService extends Service {
    private static final String CHANNEL_ID = "bkysu_guard";
    private static final int NOTIFICATION_ID = 10201;
    private static final String PREFS = "bkysu_guard_ui";
    private static final String KEY_ENABLED = "enabled";

    private static volatile boolean active = false;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private int failures = 0;
    private long nextRetryAt = 0L;
    private boolean attemptRunning = false;

    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            heartbeat();
        }
    };

    static boolean isRunning() {
        return active;
    }

    static boolean isEnabled(Context context) {
        return context.getApplicationContext()
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getBoolean(KEY_ENABLED, false);
    }

    static void setEnabled(Context context, boolean enabled) {
        Context app = context.getApplicationContext();
        SharedPreferences prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        prefs.edit().putBoolean(KEY_ENABLED, enabled).apply();
        Intent intent = new Intent(app, KeepAliveService.class);
        try {
            if (enabled) {
                if (Build.VERSION.SDK_INT >= 26) app.startForegroundService(intent);
                else app.startService(intent);
            } else {
                app.stopService(intent);
            }
        } catch (Throwable ignored) {
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        active = true;
        createChannel();
        try {
            startForeground(NOTIFICATION_ID, notification("守护正在启动…"));
        } catch (Throwable ignored) {
        }
        handler.postDelayed(tick, 10000);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (!isEnabled(this)) {
            stopSelf();
            return START_NOT_STICKY;
        }
        handler.removeCallbacks(tick);
        handler.postDelayed(tick, 6000);
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        active = false;
        handler.removeCallbacks(tick);
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void heartbeat() {
        if (!isEnabled(this)) {
            stopSelf();
            return;
        }
        try {
            if (ActivationPipeline.isRunning() || attemptRunning) {
                notify("主链路正在执行，守护等待结果…");
                schedule(6000);
                return;
            }
            boolean localMode = LocalAdb.isLocalMode(this);
            if (localMode && !LocalAdb.isProvisioned(this)) {
                notify("本机 ADB 尚未授权，请打开 BKYsu 完成首次本机握手或 Shizuku 引导");
                schedule(30000);
                return;
            }
            ShellTransport transport;
            if (localMode) {
                LocalAdb.Probe probe = LocalAdb.probe(this, 3500);
                if (!probe.ok) {
                    notify("等待本机 ADB 回环就绪：" + probe.detail);
                    schedule(5000);
                    return;
                }
                transport = new LocalAdbTransport(this);
            } else {
                transport = new ShizukuTransport();
            }
            if (isRootActive(transport)) {
                RecoveryGuard.markConfirmed(this);
                failures = 0;
                notify("BKYsu 原生 root 在线 · KernelSU 管理器受保护");
                schedule(20000);
                return;
            }
            if (!localMode) {
                notify("当前通道为 Shizuku；开机自动恢复仅在本机 ADB 授权后启用");
                schedule(30000);
                return;
            }
            String blocked = RecoveryGuard.automaticBlockReason(this);
            if (blocked != null) {
                notify("自动守护已暂停：" + blocked);
                schedule(30000);
                return;
            }
            long now = System.currentTimeMillis();
            if (now < nextRetryAt) {
                notify("等待下次自动恢复窗口…");
                schedule(Math.max(1000L, nextRetryAt - now));
                return;
            }
            notify("未检测到原生 root，正在执行一次自动恢复…");
            attemptRunning = true;
            new Thread(() -> {
                boolean ok;
                try {
                    ok = BkysuBackend.runAutomatic(getApplicationContext());
                } catch (Throwable t) {
                    ok = false;
                }
                final boolean result = ok;
                handler.post(() -> {
                    attemptRunning = false;
                    if (result) {
                        failures = 0;
                        notify("自动恢复完成：BKYsu 原生 root 在线");
                        schedule(20000);
                    } else {
                        failures++;
                        long backoff = Math.min(120000L, 10000L * failures);
                        nextRetryAt = System.currentTimeMillis() + backoff;
                        notify("自动恢复未完成，等待下一次受控重试…");
                        schedule(backoff);
                    }
                });
            }, "bkysu-watchdog").start();
        } catch (Throwable t) {
            failures++;
            notify("守护检查异常，稍后重试：" + LocalAdb.shortMessage(t));
            schedule(Math.min(60000L, 8000L * Math.max(1, failures)));
        }
    }

    private static boolean isRootActive(ShellTransport transport) {
        try {
            ShellTransport.ExecResult r = transport.exec("su -c 'id'", 9000);
            return r.ok() && r.out.contains("uid=0(root)");
        } catch (Throwable t) {
            return false;
        }
    }

    private void schedule(long delayMs) {
        handler.removeCallbacks(tick);
        handler.postDelayed(tick, delayMs);
    }

    private void createChannel() {
        if (Build.VERSION.SDK_INT < 26) return;
        NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (manager == null) return;
        NotificationChannel channel = new NotificationChannel(CHANNEL_ID, "BKYsu 守护",
                NotificationManager.IMPORTANCE_LOW);
        channel.setDescription("BKYsu 原生 root 状态与开机自动守护");
        channel.setShowBadge(false);
        manager.createNotificationChannel(channel);
    }

    private Notification notification(String text) {
        Intent intent = new Intent(this, MainActivity.class);
        intent.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= 23) flags |= PendingIntent.FLAG_IMMUTABLE;
        PendingIntent pending = PendingIntent.getActivity(this, 0, intent, flags);
        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        return builder.setSmallIcon(R.drawable.ic_stat_bkysu)
                .setContentTitle("BKYsu 守护")
                .setContentText(text)
                .setContentIntent(pending)
                .setOngoing(true)
                .setCategory(Notification.CATEGORY_SERVICE)
                .build();
    }

    private void notify(String text) {
        NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (manager == null) return;
        try {
            manager.notify(NOTIFICATION_ID, notification(text));
        } catch (Throwable ignored) {
        }
    }
}
