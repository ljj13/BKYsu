package org.bky.bkysu

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build

/** Starts the foreground watchdog after boot only when a provisioned local ADB identity exists. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent == null) return
        val action = intent.action
        if (Intent.ACTION_BOOT_COMPLETED != action
                && "android.intent.action.QUICKBOOT_POWERON" != action) return
        if (!KeepAliveService.isEnabled(context)) return
        if (!LocalAdb.isLocalMode(context) || !LocalAdb.isProvisioned(context)) return
        val service = Intent(context, KeepAliveService::class.java)
        try {
            if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(service)
            else context.startService(service)
        } catch (ignored: Throwable) {
        }
    }
}
