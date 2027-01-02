package org.bky.bkysu

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit

import rikka.shizuku.Shizuku
import rikka.shizuku.ShizukuRemoteProcess

/** Shell-domain process bridge for the Shizuku transport. */
internal object ShizukuExec {
    class Result(val code: Int, val out: String, val timedOut: Boolean) {
        fun ok(): Boolean = code == 0 && !timedOut
        fun contains(s: String): Boolean = out.contains(s)
    }

    fun quote(s: String): String = "'" + s.replace("'", "'\\''") + "'"

    @Throws(Exception::class)
    fun exec(script: String, timeoutMs: Long): Result {
        if (!Shizuku.pingBinder()) {
            throw IllegalStateException("Shizuku binder is offline")
        }
        val m = Shizuku::class.java.getDeclaredMethod(
                "newProcess", Array<String>::class.java, Array<String>::class.java, String::class.java)
        m.isAccessible = true
        val p = m.invoke(
                null,
                arrayOf("/system/bin/sh", "-c", script),
                null,
                "/data/local/tmp") as ShizukuRemoteProcess?
                ?: throw IllegalStateException("Shizuku.newProcess returned null")

        val stdout = ByteArrayOutputStream()
        val stderr = ByteArrayOutputStream()
        val outDrain = drain(p.getInputStream(), stdout)
        val errDrain = drain(p.getErrorStream(), stderr)
        val done = p.waitForTimeout(timeoutMs, TimeUnit.MILLISECONDS)
        if (!done) {
            p.destroy()
            outDrain.join(1000)
            errDrain.join(1000)
            return Result(124, decode(stdout) + decode(stderr) +
                    "\n[remote command still running after " + timeoutMs + " ms]\n", true)
        }
        outDrain.join(1500)
        errDrain.join(1500)
        val code = p.exitValue()
        val merged = decode(stdout) + decode(stderr)
        return Result(code, merged, false)
    }

    private fun drain(input: InputStream, sink: ByteArrayOutputStream): Thread {
        val t = Thread({
            try {
                val buf = ByteArray(8192)
                while (true) {
                    val n = input.read(buf)
                    if (n == -1) break
                    sink.write(buf, 0, n)
                }
            } catch (ignored: Throwable) {
            }
        }, "bky-shell-drain")
        t.isDaemon = true
        t.start()
        return t
    }

    private fun decode(b: ByteArrayOutputStream): String =
            String(b.toByteArray(), StandardCharsets.UTF_8).replace("\u0000", "")
}
