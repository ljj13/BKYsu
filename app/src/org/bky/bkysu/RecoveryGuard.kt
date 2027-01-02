package org.bky.bkysu

import android.content.Context
import android.content.SharedPreferences

import java.io.ByteArrayOutputStream
import java.io.FileInputStream
import java.util.regex.Pattern

/**
 * Once-per-boot fuse adapted to the driver-loaded state.
 * pending_boot stays set until native su has proven the module chain is live;
 * an unconfirmed automatic attempt locks further automatic attempts on that boot
 * and on the next one so the carrier is never relaunched in a tight loop.
 */
internal object RecoveryGuard {
    private const val PREFS = "bkysu_guard"
    private const val KEY_LAUNCHED = "last_launched_boot"
    private const val KEY_PENDING = "pending_boot"
    private const val KEY_SUCCESS = "last_success_boot"
    private const val KEY_CARRIER = "carrier_boot"
    private val BOOT_ID = Pattern.compile("[0-9a-fA-F-]{36}")

    private fun prefs(context: Context): SharedPreferences =
            context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun bootId(): String {
        try {
            FileInputStream("/proc/sys/kernel/random/boot_id").use { input ->
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(128)
                while (true) {
                    val n = input.read(buffer)
                    if (n <= 0) break
                    out.write(buffer, 0, n)
                }
                val matcher = BOOT_ID.matcher(out.toString("US-ASCII"))
                return if (matcher.find()) matcher.group() else ""
            }
        } catch (t: Throwable) {
            return ""
        }
    }

    fun carrierAttemptedThisBoot(context: Context): Boolean {
        val boot = bootId()
        return boot.isNotEmpty() && boot == prefs(context).getString(KEY_CARRIER, "")
    }

    fun markCarrierAttempt(context: Context) {
        val boot = bootId()
        if (boot.isEmpty()) return
        val now = System.currentTimeMillis()
        prefs(context).edit()
                .putString(KEY_CARRIER, boot)
                .putString(KEY_LAUNCHED, boot)
                .putString(KEY_PENDING, boot)
                .putLong("pending_at", now)
                .apply()
    }

    fun markPending(context: Context) {
        val boot = bootId()
        if (boot.isEmpty()) return
        prefs(context).edit()
                .putString(KEY_LAUNCHED, boot)
                .putString(KEY_PENDING, boot)
                .putLong("pending_at", System.currentTimeMillis())
                .apply()
    }

    /** Returns a non-empty human-readable lock reason, or null when an automatic run may start. */
    fun automaticBlockReason(context: Context): String? {
        val boot = bootId()
        if (boot.isEmpty()) return "无法读取本次开机标识，自动守护已暂停"
        val p = prefs(context)
        val pending = p.getString(KEY_PENDING, "")
        if (pending.isNullOrEmpty()) return null
        if (pending == boot) return "本次开机已发起引导，尚未确认成功，守护不重复执行"
        return "上次开机引导未确认成功，自动守护已锁定，请打开 BKYsu 手动检查"
    }

    fun markConfirmed(context: Context) {
        val boot = bootId()
        if (boot.isEmpty()) return
        prefs(context).edit()
                .remove(KEY_PENDING)
                .putString(KEY_SUCCESS, boot)
                .putLong("success_at", System.currentTimeMillis())
                .apply()
    }

    fun lastSuccessBoot(context: Context): String =
            prefs(context).getString(KEY_SUCCESS, "") ?: ""
}
