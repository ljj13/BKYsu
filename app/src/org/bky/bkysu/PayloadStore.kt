package org.bky.bkysu

import android.content.Context
import android.system.Os

import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.Locale

/** Verifies and mirrors the five pinned native payloads before shell staging. */
internal object PayloadStore {
    private val LOCK = Any()
    private const val MODE_755 = 493 // 0755

    fun dir(context: Context): File =
            File(context.applicationContext.filesDir, "payload")

    fun file(context: Context, payload: AppConstants.Payload): File =
            File(dir(context), payload.name)

    @Throws(Exception::class)
    fun ensure(context: Context) {
        synchronized(LOCK) {
            val app = context.applicationContext
            val info = app.applicationInfo
            val nativeDir = File(info.nativeLibraryDir)
            val targetDir = dir(app)
            if (!targetDir.isDirectory && !targetDir.mkdirs()) throw IOException("无法创建负载目录")
            for (p in AppConstants.PAYLOADS) {
                val target = File(targetDir, p.name)
                val source = File(nativeDir, p.name)
                val targetOk = target.isFile && target.length() == p.size
                        && p.sha256.equals(sha256(target), ignoreCase = true)
                if (!targetOk) {
                    if (!source.isFile) {
                        throw IOException("APK 缺少原生负载 " + p.name)
                    }
                    if (source.length() != p.size) {
                        throw IOException("原生负载大小不符 " + p.name)
                    }
                    val temp = File(targetDir, p.name + ".new")
                    Files.copy(source.toPath(), temp.toPath(), StandardCopyOption.REPLACE_EXISTING)
                    val data = Files.readAllBytes(temp.toPath())
                    val actual = hex(MessageDigest.getInstance("SHA-256").digest(data))
                    if (!p.sha256.equals(actual, ignoreCase = true)) {
                        temp.delete()
                        throw IOException("原生负载校验失败 " + p.name)
                    }
                    try {
                        Files.move(temp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE,
                                StandardCopyOption.REPLACE_EXISTING)
                    } catch (atomicFailed: Exception) {
                        Files.move(temp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
                    }
                }
                try {
                    Os.chmod(target.absolutePath, MODE_755)
                } catch (ignored: Throwable) {
                    target.setExecutable(true, true)
                    target.setReadable(true, true)
                }
            }
        }
    }

    @Throws(Exception::class)
    fun sha256(file: File): String {
        val data = Files.readAllBytes(file.toPath())
        return hex(MessageDigest.getInstance("SHA-256").digest(data))
    }

    fun hex(bytes: ByteArray): String {
        val out = StringBuilder(bytes.size * 2)
        for (b in bytes) out.append(String.format(Locale.US, "%02x", b.toInt() and 0xff))
        return out.toString()
    }
}
