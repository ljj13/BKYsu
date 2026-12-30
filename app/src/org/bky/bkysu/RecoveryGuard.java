package org.bky.bkysu;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Once-per-boot fuse adapted to the driver-loaded state.
 * pending_boot stays set until native su has proven the module chain is live;
 * an unconfirmed automatic attempt locks further automatic attempts on that boot
 * and on the next one so the carrier is never relaunched in a tight loop.
 */
final class RecoveryGuard {
    private static final String PREFS = "bkysu_guard";
    private static final String KEY_LAUNCHED = "last_launched_boot";
    private static final String KEY_PENDING = "pending_boot";
    private static final String KEY_SUCCESS = "last_success_boot";
    private static final String KEY_CARRIER = "carrier_boot";
    private static final Pattern BOOT_ID = Pattern.compile("[0-9a-fA-F-]{36}");

    private RecoveryGuard() {}

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    static String bootId() {
        try (FileInputStream in = new FileInputStream("/proc/sys/kernel/random/boot_id")) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[128];
            int n;
            while ((n = in.read(buffer)) > 0) out.write(buffer, 0, n);
            Matcher matcher = BOOT_ID.matcher(out.toString("US-ASCII"));
            return matcher.find() ? matcher.group() : "";
        } catch (Throwable t) {
            return "";
        }
    }

    static boolean carrierAttemptedThisBoot(Context context) {
        String boot = bootId();
        return !boot.isEmpty() && boot.equals(prefs(context).getString(KEY_CARRIER, ""));
    }

    static void markCarrierAttempt(Context context) {
        String boot = bootId();
        if (boot.isEmpty()) return;
        long now = System.currentTimeMillis();
        SharedPreferences.Editor edit = prefs(context).edit()
                .putString(KEY_CARRIER, boot)
                .putString(KEY_LAUNCHED, boot)
                .putString(KEY_PENDING, boot)
                .putLong("pending_at", now);
        edit.apply();
    }

    static void markPending(Context context) {
        String boot = bootId();
        if (boot.isEmpty()) return;
        prefs(context).edit()
                .putString(KEY_LAUNCHED, boot)
                .putString(KEY_PENDING, boot)
                .putLong("pending_at", System.currentTimeMillis())
                .apply();
    }

    /** Returns a non-empty human-readable lock reason, or null when an automatic run may start. */
    static String automaticBlockReason(Context context) {
        String boot = bootId();
        if (boot.isEmpty()) return "无法读取本次开机标识，自动守护已暂停";
        SharedPreferences p = prefs(context);
        String pending = p.getString(KEY_PENDING, "");
        if (pending.isEmpty()) return null;
        if (pending.equals(boot)) return "本次开机已发起引导，尚未确认成功，守护不重复执行";
        return "上次开机引导未确认成功，自动守护已锁定，请打开 BKYsu 手动检查";
    }

    static void markConfirmed(Context context) {
        String boot = bootId();
        if (boot.isEmpty()) return;
        prefs(context).edit()
                .remove(KEY_PENDING)
                .putString(KEY_SUCCESS, boot)
                .putLong("success_at", System.currentTimeMillis())
                .apply();
    }

    static String lastSuccessBoot(Context context) {
        return prefs(context).getString(KEY_SUCCESS, "");
    }
}
