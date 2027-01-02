package org.bky.bkysu

import android.content.Context

/** Shell transport backed by the app-authenticated loopback adbd on 127.0.0.1:5555. */
internal class LocalAdbTransport(context: Context) : ShellTransport {
    private val app: Context = context.applicationContext

    override fun label(): String = "本机 ADB"

    override fun exec(script: String, timeoutMs: Long): ShellTransport.ExecResult =
            LocalAdb.exec(app, script, timeoutMs)
}
