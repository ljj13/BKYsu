package org.bky.bkysu

/** Shell transport backed by the Shizuku service process. */
internal class ShizukuTransport : ShellTransport {
    override fun label(): String = "Shizuku"

    override fun exec(script: String, timeoutMs: Long): ShellTransport.ExecResult {
        val r = ShizukuExec.exec(script, timeoutMs)
        return ShellTransport.ExecResult(r.code, r.out, r.timedOut)
    }
}
