package org.bky.bkysu

import android.content.Context
import android.content.SharedPreferences

import java.io.File
import java.io.IOException
import java.util.Locale

/** App-owned loopback ADB transport and the one-time root persistence script. */
internal object LocalAdb {
    const val MODE_SHIZUKU = "shizuku"
    const val MODE_LOCAL = "local"
    private const val PREFS = "bkysu_transport"
    private const val KEY_MODE = "mode"
    private const val KEY_PROVISIONED = "local_provisioned"
    private const val KEY_PROVISIONED_FP = "local_provisioned_fp"

    class Probe(val ok: Boolean, detail: String?) {
        val detail: String = detail ?: ""
    }

    private fun prefs(context: Context): SharedPreferences =
            context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun mode(context: Context): String {
        val value = prefs(context).getString(KEY_MODE, MODE_SHIZUKU)
        return if (MODE_LOCAL == value) MODE_LOCAL else MODE_SHIZUKU
    }

    fun isLocalMode(context: Context): Boolean = MODE_LOCAL == mode(context)

    fun setMode(context: Context, mode: String) {
        prefs(context).edit().putString(KEY_MODE, if (MODE_LOCAL == mode) MODE_LOCAL else MODE_SHIZUKU).apply()
    }

    fun isProvisioned(context: Context): Boolean {
        if (!prefs(context).getBoolean(KEY_PROVISIONED, false)) return false
        val key = AdbKeyStore.keyFile(context)
        if (!key.isFile || key.length() == 0L) return false
        try {
            val fp = AdbKeyStore.fingerprint(AdbKeyStore.identity(context).publicLine)
            val pinned = prefs(context).getString(KEY_PROVISIONED_FP, "") ?: ""
            return pinned.isEmpty() || pinned == fp
        } catch (t: Throwable) {
            return false
        }
    }

    fun markProvisioned(context: Context) {
        try {
            val fp = AdbKeyStore.fingerprint(AdbKeyStore.identity(context).publicLine)
            prefs(context).edit().putBoolean(KEY_PROVISIONED, true).putString(KEY_PROVISIONED_FP, fp).apply()
        } catch (ignored: Throwable) {
        }
    }

    /** Called by an explicit key reset: old provisioning state is immediately invalid. */
    fun revokeProvisioning(context: Context) {
        prefs(context).edit().putBoolean(KEY_PROVISIONED, false).remove(KEY_PROVISIONED_FP).apply()
    }

    @Throws(Exception::class)
    fun exec(context: Context, script: String, timeoutMs: Long): ShellTransport.ExecResult {
        val id = AdbKeyStore.identity(context)
        val timeout = Math.max(500L, Math.min(Int.MAX_VALUE.toLong(), timeoutMs)).toInt()
        val result = AdbClient.exec("127.0.0.1", AdbClient.DEFAULT_PORT, id, script, timeout.toLong())
        return ShellTransport.ExecResult(result.code, result.out, result.timedOut)
    }

    fun probe(context: Context, timeoutMs: Long): Probe {
        try {
            val r = exec(context,
                    "id; getprop sys.boot_completed; getprop persist.adb.tcp.port; getprop service.adb.tcp.port",
                    timeoutMs)
            if (!r.ok()) return Probe(false, "本机 ADB 回环返回异常 rc=" + r.code)
            val lines = r.out.replace("\r", "").split("\n")
            if (lines.isEmpty() || !lines[0].contains("uid=2000(shell)")) {
                return Probe(false, "本机 ADB 回环未进入 uid 2000 shell")
            }
            val boot = if (lines.size > 1) lines[1].trim() else ""
            val persist = if (lines.size > 2) lines[2].trim() else ""
            val service = if (lines.size > 3) lines[3].trim() else ""
            if ("1" != boot) return Probe(false, "Android 尚未完成开机")
            var detail = "uid 2000 · 127.0.0.1:5555"
            if (persist.isNotEmpty() || service.isNotEmpty()) {
                detail += " · persist=" + (if (persist.isEmpty()) "-" else persist) +
                        " · service=" + (if (service.isEmpty()) "-" else service)
            }
            return Probe(true, detail)
        } catch (t: Throwable) {
            return Probe(false, shortMessage(t))
        }
    }

    /** Shell script executed as UID 0 through native su after the kernel module is live. */
    fun rootProvisionScript(id: AdbClient.Identity): String {
        val line = id.publicLine
        if (line.indexOf('\'') >= 0 || line.indexOf('\n') >= 0 || line.indexOf('\r') >= 0) {
            throw IOException("unexpected ADB public key encoding")
        }
        return "id\n" +
                "f=/data/misc/adb/adb_keys\n" +
                "mkdir -p /data/misc/adb 2>/dev/null || true\n" +
                "if [ ! -f \"\$f\" ]; then : > \"\$f\"; fi\n" +
                "line='" + line + "'\n" +
                "if grep -qxF \"\$line\" \"\$f\"; then echo BKYSU_KEY=already; " +
                "else printf '%s\\n' \"\$line\" >> \"\$f\"; echo BKYSU_KEY=installed; fi\n" +
                "chown system:shell \"\$f\"\n" +
                "chmod 640 \"\$f\"\n" +
                "ls -ln \"\$f\" | sed 's/^/BKYSU_KEYFILE=/'\n" +
                "setprop persist.adb.tcp.port 5555\n" +
                "echo BKYSU_PERSIST=\$(getprop persist.adb.tcp.port)\n" +
                "setprop service.adb.tcp.port 5555\n" +
                "echo BKYSU_SERVICE=\$(getprop service.adb.tcp.port)\n" +
                "echo BKYSU_ROOT_UID=\$(id -u)\n" +
                "echo BKYSU_PROVISION_DONE=1\n"
    }

    fun shortMessage(t: Throwable?): String {
        var message = t?.message ?: ""
        if (message.trim().isEmpty()) message = t?.javaClass?.simpleName ?: ""
        message = message.replace('\r', ' ').replace('\n', ' ').trim()
        return if (message.length <= 180) message else message.substring(0, 180)
    }

    fun oneLine(value: String?): String = value?.replace('\r', ' ')?.replace('\n', ' ')?.trim() ?: ""

    fun lower(value: String?): String = value?.trim()?.lowercase(Locale.US) ?: ""
}
