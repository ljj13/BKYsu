package org.bky.bkysu;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.File;
import java.io.IOException;
import java.util.Locale;

/** App-owned loopback ADB transport and the one-time root persistence script. */
final class LocalAdb {
    static final String MODE_SHIZUKU = "shizuku";
    static final String MODE_LOCAL = "local";
    private static final String PREFS = "bkysu_transport";
    private static final String KEY_MODE = "mode";
    private static final String KEY_PROVISIONED = "local_provisioned";
    private static final String KEY_PROVISIONED_FP = "local_provisioned_fp";

    private LocalAdb() {}

    static final class Probe {
        final boolean ok;
        final String detail;

        Probe(boolean ok, String detail) {
            this.ok = ok;
            this.detail = detail == null ? "" : detail;
        }
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    static String mode(Context context) {
        String value = prefs(context).getString(KEY_MODE, MODE_SHIZUKU);
        return MODE_LOCAL.equals(value) ? MODE_LOCAL : MODE_SHIZUKU;
    }

    static boolean isLocalMode(Context context) {
        return MODE_LOCAL.equals(mode(context));
    }

    static void setMode(Context context, String mode) {
        prefs(context).edit().putString(KEY_MODE, MODE_LOCAL.equals(mode) ? MODE_LOCAL : MODE_SHIZUKU).apply();
    }

    static boolean isProvisioned(Context context) {
        if (!prefs(context).getBoolean(KEY_PROVISIONED, false)) return false;
        File key = AdbKeyStore.keyFile(context);
        if (!key.isFile() || key.length() == 0) return false;
        try {
            String fp = AdbKeyStore.fingerprint(AdbKeyStore.identity(context).publicLine);
            String pinned = prefs(context).getString(KEY_PROVISIONED_FP, "");
            return pinned.isEmpty() || pinned.equals(fp);
        } catch (Throwable t) {
            return false;
        }
    }

    static void markProvisioned(Context context) {
        try {
            String fp = AdbKeyStore.fingerprint(AdbKeyStore.identity(context).publicLine);
            prefs(context).edit().putBoolean(KEY_PROVISIONED, true).putString(KEY_PROVISIONED_FP, fp).apply();
        } catch (Throwable ignored) {
        }
    }

    /** Called by an explicit key reset: old provisioning state is immediately invalid. */
    static void revokeProvisioning(Context context) {
        prefs(context).edit().putBoolean(KEY_PROVISIONED, false).remove(KEY_PROVISIONED_FP).apply();
    }

    static ShellTransport.ExecResult exec(Context context, String script, long timeoutMs) throws Exception {
        AdbClient.Identity id = AdbKeyStore.identity(context);
        int timeout = (int) Math.max(500L, Math.min(Integer.MAX_VALUE, timeoutMs));
        AdbClient.Result result = AdbClient.exec("127.0.0.1", AdbClient.DEFAULT_PORT, id, script, timeout);
        return new ShellTransport.ExecResult(result.code, result.out, result.timedOut);
    }

    static Probe probe(Context context, long timeoutMs) {
        try {
            ShellTransport.ExecResult r = exec(context,
                    "id; getprop sys.boot_completed; getprop persist.adb.tcp.port; getprop service.adb.tcp.port",
                    timeoutMs);
            if (!r.ok()) return new Probe(false, "本机 ADB 回环返回异常 rc=" + r.code);
            String[] lines = r.out.replace("\r", "").split("\\n");
            if (lines.length == 0 || !lines[0].contains("uid=2000(shell)")) {
                return new Probe(false, "本机 ADB 回环未进入 uid 2000 shell");
            }
            String boot = lines.length > 1 ? lines[1].trim() : "";
            String persist = lines.length > 2 ? lines[2].trim() : "";
            String service = lines.length > 3 ? lines[3].trim() : "";
            if (!"1".equals(boot)) return new Probe(false, "Android 尚未完成开机");
            String detail = "uid 2000 · 127.0.0.1:5555";
            if (!persist.isEmpty() || !service.isEmpty()) {
                detail += " · persist=" + (persist.isEmpty() ? "-" : persist)
                        + " · service=" + (service.isEmpty() ? "-" : service);
            }
            return new Probe(true, detail);
        } catch (Throwable t) {
            return new Probe(false, shortMessage(t));
        }
    }

    /** Shell script executed as UID 0 through native su after the kernel module is live. */
    static String rootProvisionScript(AdbClient.Identity id) throws IOException {
        String line = id.publicLine;
        if (line.indexOf('\'') >= 0 || line.indexOf('\n') >= 0 || line.indexOf('\r') >= 0) {
            throw new IOException("unexpected ADB public key encoding");
        }
        return "id\n"
                + "f=/data/misc/adb/adb_keys\n"
                + "mkdir -p /data/misc/adb 2>/dev/null || true\n"
                + "if [ ! -f \"$f\" ]; then : > \"$f\"; fi\n"
                + "line='" + line + "'\n"
                + "if grep -qxF \"$line\" \"$f\"; then echo BKYSU_KEY=already; "
                + "else printf '%s\\n' \"$line\" >> \"$f\"; echo BKYSU_KEY=installed; fi\n"
                + "chown system:shell \"$f\"\n"
                + "chmod 640 \"$f\"\n"
                + "ls -ln \"$f\" | sed 's/^/BKYSU_KEYFILE=/'\n"
                + "setprop persist.adb.tcp.port 5555\n"
                + "echo BKYSU_PERSIST=$(getprop persist.adb.tcp.port)\n"
                + "setprop service.adb.tcp.port 5555\n"
                + "echo BKYSU_SERVICE=$(getprop service.adb.tcp.port)\n"
                + "echo BKYSU_ROOT_UID=$(id -u)\n"
                + "echo BKYSU_PROVISION_DONE=1\n";
    }

    static String shortMessage(Throwable t) {
        String message = t == null ? "" : t.getMessage();
        if (message == null || message.trim().isEmpty()) message = t == null ? "" : t.getClass().getSimpleName();
        message = message.replace('\r', ' ').replace('\n', ' ').trim();
        return message.length() <= 180 ? message : message.substring(0, 180);
    }

    static String oneLine(String value) {
        if (value == null) return "";
        return value.replace('\r', ' ').replace('\n', ' ').trim();
    }

    static String lower(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.US);
    }
}
