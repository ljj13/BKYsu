package org.bky.bkysu

import android.content.Context
import android.system.Os

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** Generates and owns the app-local RSA-2048 ADB identity. No key is shipped. */
internal object AdbKeyStore {
    private val LOCK = Any()
    private const val MODE_600 = 384 // 0600
    private var cached: AdbClient.Identity? = null

    class KeyInfo(val exists: Boolean, val fingerprint: String, val publicLine: String, val bits: Int)

    fun init(context: Context) {
        // Remove an earlier development key name when present. It is never read.
        val oldKey = File(context.applicationContext.filesDir, "adb_identity.pk8")
        if (oldKey.exists()) oldKey.delete()
    }

    fun keyFile(context: Context): File =
            File(File(context.applicationContext.filesDir, "keys"), "adbkey.pk8")

    fun publicFile(context: Context): File =
            File(File(context.applicationContext.filesDir, "keys"), "adbkey.pub")

    fun info(context: Context): KeyInfo {
        synchronized(LOCK) {
            try {
                val id = identity(context)
                return KeyInfo(true, fingerprint(id.publicLine), id.publicLine, 2048)
            } catch (t: Throwable) {
                return KeyInfo(false, "未生成", "", 0)
            }
        }
    }

    @Throws(Exception::class)
    fun identity(context: Context): AdbClient.Identity {
        synchronized(LOCK) {
            val file = keyFile(context)
            if (cached != null && file.isFile && file.length() > 0) return cached!!
            if (file.isFile && file.length() > 0) {
                val loaded = AdbClient.load(file)
                cached = loaded
                return loaded
            }
            return generateAndWrite(context)
        }
    }

    /** Always creates a fresh RSA-2048 key, revokes local provisioning state, and rewrites every copy. */
    fun reset(context: Context): KeyInfo {
        synchronized(LOCK) {
            try {
                cached = null
                val oldKey = File(context.applicationContext.filesDir, "adb_identity.pk8")
                if (oldKey.exists()) oldKey.delete()
                val id = generateAndWrite(context)
                LocalAdb.revokeProvisioning(context)
                return KeyInfo(true, fingerprint(id.publicLine), id.publicLine, 2048)
            } catch (t: Throwable) {
                return KeyInfo(false, "未生成", "", 0)
            }
        }
    }

    @Throws(Exception::class)
    private fun generateAndWrite(context: Context): AdbClient.Identity {
        val made = AdbClient.Identity.generate()
        writePrivate(context, made)
        cached = made
        return made
    }

    @Throws(Exception::class)
    private fun writePrivate(context: Context, id: AdbClient.Identity) {
        val app = context.applicationContext
        val keys = keyFile(app).parentFile
        if (!keys.isDirectory && !keys.mkdirs()) throw IOException("无法创建密钥目录")
        val pub = (id.publicLine + "\n").toByteArray(StandardCharsets.US_ASCII)
        writeAtomic(keyFile(app), id.pkcs8, MODE_600)
        writeAtomic(publicFile(app), pub, MODE_600)
    }

    @Throws(Exception::class)
    private fun writeAtomic(target: File, bytes: ByteArray, mode: Int) {
        val parent = target.parentFile
        if (parent != null && !parent.isDirectory) parent.mkdirs()
        val temp = File(parent, target.name + ".new")
        FileOutputStream(temp).use { out ->
            out.write(bytes)
            out.fd.sync()
        }
        try {
            Os.chmod(temp.absolutePath, mode)
        } catch (ignored: Throwable) {
            temp.setReadable(false, false)
            temp.setReadable(true, true)
            temp.setWritable(false, false)
            temp.setWritable(true, true)
        }
        try {
            Files.move(temp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING)
        } catch (atomicFailed: Exception) {
            Files.move(temp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
        try {
            Os.chmod(target.absolutePath, mode)
        } catch (ignored: Throwable) {
            target.setReadable(false, false)
            target.setReadable(true, true)
            target.setWritable(false, false)
            target.setWritable(true, true)
        }
    }

    fun fingerprint(publicLine: String): String = AdbClient.fingerprint(publicLine)

    fun fingerprintColon(hex: String): String = AdbClient.fingerprintColon(hex)
}
