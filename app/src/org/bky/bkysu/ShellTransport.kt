package org.bky.bkysu

/** Common shell channel used by activation and provisioning. */
internal interface ShellTransport {
    fun label(): String

    @Throws(Exception::class)
    fun exec(script: String, timeoutMs: Long): ExecResult

    class ExecResult(val code: Int, out: String?, val timedOut: Boolean) {
        val out: String = out ?: ""

        fun ok(): Boolean = code == 0 && !timedOut

        fun contains(text: String): Boolean = out.contains(text)
    }

    companion object {
        @JvmStatic fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
    }
}
