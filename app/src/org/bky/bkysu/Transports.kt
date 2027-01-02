package org.bky.bkysu

import android.content.Context

/** Transport selection for the two supported on-device shell channels. */
internal object Transports {
    fun create(context: Context, mode: String): ShellTransport =
            if (LocalAdb.MODE_LOCAL == mode) LocalAdbTransport(context) else ShizukuTransport()

    fun createSelected(context: Context): ShellTransport = create(context, LocalAdb.mode(context))
}
