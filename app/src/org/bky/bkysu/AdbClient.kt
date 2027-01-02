package org.bky.bkysu

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.RSAPublicKeySpec
import java.util.Base64
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger
import java.util.regex.Pattern

import javax.crypto.Cipher

/**
 * Small, self-contained ADB host implementation for the on-device loopback
 * transport. It implements only what the app needs: RSA authentication and one
 * shell stream multiplexed over a single connection.
 *
 * No Android classes are used here, so the exact same source is exercised by
 * the host-side integration test before it is packaged into the APK.
 */
internal object AdbClient {
    const val DEFAULT_PORT = 5555
    private val A_CNXN = cmd("CNXN")
    private val A_AUTH = cmd("AUTH")
    private val A_OPEN = cmd("OPEN")
    private val A_OKAY = cmd("OKAY")
    private val A_CLSE = cmd("CLSE")
    private val A_WRTE = cmd("WRTE")
    private const val AUTH_TOKEN = 1
    private const val AUTH_SIGNATURE = 2
    private const val AUTH_VERSION = 0x01000000
    private const val MAX_DATA = 262144
    private val SHA1_DIGEST_INFO = byteArrayOf(
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e,
            0x03, 0x02, 0x1a.toByte(), 0x05, 0x00, 0x04, 0x14)
    private val RC = Pattern.compile("__BKYSU_ADB_RC__=(\\d+)__")
    private val NEXT_ID = AtomicInteger(1)

    class Result(val code: Int, val out: String, val timedOut: Boolean)

    class Identity private constructor(
            val privateKey: PrivateKey,
            val pkcs8: ByteArray,
            val publicLine: String) {

        /** PKCS#8 PEM form of this private key. */
        fun toPem(): String {
            val body = Base64.getMimeEncoder(64, byteArrayOf('\n'.code.toByte())).encodeToString(pkcs8)
            return "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----\n"
        }

        companion object {
            @Throws(Exception::class)
            fun generate(): Identity {
                val generator = KeyPairGenerator.getInstance("RSA")
                generator.initialize(2048)
                val pair = generator.generateKeyPair()
                val privateKey = pair.private as RSAPrivateKey
                return create(privateKey, privateKey.modulus,
                        (privateKey as RSAPrivateCrtKey).publicExponent, pair.private.encoded)
            }

            @Throws(Exception::class)
            fun fromPkcs8(pkcs8: ByteArray): Identity {
                val privateKey = KeyFactory.getInstance("RSA")
                        .generatePrivate(PKCS8EncodedKeySpec(pkcs8))
                val parameters = readRsaPublicParameters(pkcs8)
                return create(privateKey, parameters[0], parameters[1], pkcs8)
            }

            private fun create(key: PrivateKey, modulus: BigInteger, publicExponent: BigInteger, pkcs8: ByteArray): Identity {
                if (key !is RSAPrivateKey) {
                    throw IllegalArgumentException("ADB identity is not an RSA private key")
                }
                if (modulus.bitLength() != 2048) {
                    throw IllegalArgumentException("ADB identity must be RSA-2048")
                }
                if (key.modulus != modulus || key.privateExponent.signum() <= 0) {
                    throw IllegalArgumentException("ADB identity key parameters do not match")
                }
                return Identity(key, pkcs8.clone(), encodePublicKey(modulus, publicExponent))
            }

            /**
             * Reads n and e from the PKCS#8 PrivateKeyInfo without depending on
             * provider-specific RSAPrivateCrtKey implementations. Android's
             * Conscrypt key returned by KeyFactory only exposes RSAPrivateKey.
             */
            private fun readRsaPublicParameters(der: ByteArray): Array<BigInteger> {
                val outer = DerReader(der, 0, der.size)
                val info = outer.sequence()
                info.integer() // version
                info.sequence() // rsaEncryption AlgorithmIdentifier
                val rsaPrivateKey = info.octets()
                val key = DerReader(rsaPrivateKey, 0, rsaPrivateKey.size).sequence()
                key.integer() // RSAPrivateKey version
                val modulus = key.integer()
                val publicExponent = key.integer()
                return arrayOf(modulus, publicExponent)
            }

            private class DerReader(private val data: ByteArray, private var position: Int, private val limit: Int) {
                private fun byteAt(): Int {
                    if (position >= limit) throw IllegalArgumentException("truncated DER")
                    return data[position++].toInt() and 0xff
                }

                fun sequence(): DerReader {
                    if (byteAt() != 0x30) throw IllegalArgumentException("expected DER SEQUENCE")
                    val length = length()
                    val end = position + length
                    if (end > limit) throw IllegalArgumentException("DER SEQUENCE exceeds input")
                    val result = DerReader(data, position, end)
                    position = end
                    return result
                }

                fun integer(): BigInteger {
                    if (byteAt() != 0x02) throw IllegalArgumentException("expected DER INTEGER")
                    val length = length()
                    if (length == 0 || position + length > limit) {
                        throw IllegalArgumentException("invalid DER INTEGER")
                    }
                    val value = ByteArray(length)
                    System.arraycopy(data, position, value, 0, length)
                    position += length
                    return BigInteger(value)
                }

                fun octets(): ByteArray {
                    if (byteAt() != 0x04) throw IllegalArgumentException("expected DER OCTET STRING")
                    val length = length()
                    if (position + length > limit) throw IllegalArgumentException("DER OCTET STRING exceeds input")
                    val value = ByteArray(length)
                    System.arraycopy(data, position, value, 0, length)
                    position += length
                    return value
                }

                private fun length(): Int {
                    val first = byteAt()
                    if (first < 0x80) return first
                    var count = first and 0x7f
                    if (count == 0 || count > 4) throw IllegalArgumentException("unsupported DER length")
                    var length = 0
                    while (count > 0) {
                        length = (length shl 8) or byteAt()
                        count--
                    }
                    if (length < 0) throw IllegalArgumentException("invalid DER length")
                    return length
                }
            }
        }
    }

    /**
     * Android's public-key file format is not OpenSSH's format. It is a
     * 524-byte little-endian RSAPublicKey: word count (64), Montgomery n0inv,
     * 64 little-endian modulus words, 64 little-endian R^2 mod n words, then
     * the public exponent.
     */
    fun encodePublicKey(n: BigInteger, r: BigInteger): String {
        val publicOnly = BigInteger(1, n.toByteArray())
        val factory = KeyFactory.getInstance("RSA")
        val pub = factory.generatePublic(RSAPublicKeySpec(n, r)) as RSAPublicKey
        if (pub.modulus != publicOnly) throw IllegalStateException("RSA public key derivation failed")
        val mod32 = BigInteger.ONE.shiftLeft(32)
        val inverse = n.modInverse(mod32)
        val n0inv = mod32.subtract(inverse).mod(mod32)
        val rr = BigInteger.ONE.shiftLeft(4096).mod(n)
        val out = ByteBuffer.allocate(524).order(ByteOrder.LITTLE_ENDIAN)
        out.putInt(64)
        out.putInt(n0inv.toInt())
        for (i in 0 until 64) out.putInt(n.shiftRight(i * 32).toInt())
        for (i in 0 until 64) out.putInt(rr.shiftRight(i * 32).toInt())
        out.putInt(r.toInt())
        return Base64.getEncoder().encodeToString(out.array()) + " bkysu@android"
    }

    /** Short colon-separated fingerprint of the public line, six SHA-256 bytes. */
    @Throws(Exception::class)
    fun fingerprint(publicLine: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(publicLine.toByteArray(StandardCharsets.UTF_8))
        val out = StringBuilder()
        for (i in 0 until 6) {
            if (i > 0) out.append(':')
            out.append(String.format(Locale.US, "%02x", digest[i].toInt() and 0xff))
        }
        return out.toString()
    }

    /** Normalizes a stored fingerprint for display. */
    fun fingerprintColon(hex: String?): String {
        if (hex == null) return ""
        val clean = hex.replace(":", "").lowercase(Locale.US)
        val out = StringBuilder()
        var i = 0
        while (i + 1 < clean.length) {
            if (out.isNotEmpty()) out.append(':')
            out.append(clean, i, i + 2)
            i += 2
        }
        return out.toString()
    }

    /** Signs the already-hashed 20-byte ADB token with PKCS#1 v1.5/SHA-1. */
    @Throws(Exception::class)
    fun signToken(identity: Identity, token: ByteArray): ByteArray {
        if (token.size != 20) throw IOException("unexpected ADB AUTH token length")
        val digestInfo = ByteArray(SHA1_DIGEST_INFO.size + token.size)
        System.arraycopy(SHA1_DIGEST_INFO, 0, digestInfo, 0, SHA1_DIGEST_INFO.size)
        System.arraycopy(token, 0, digestInfo, SHA1_DIGEST_INFO.size, token.size)
        val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        cipher.init(Cipher.ENCRYPT_MODE, identity.privateKey)
        return cipher.doFinal(digestInfo)
    }

    @Throws(Exception::class)
    fun load(file: File): Identity {
        var raw = Files.readAllBytes(file.toPath())
        val text = String(raw, StandardCharsets.US_ASCII).trim()
        if (text.startsWith("-----BEGIN")) {
            val body = StringBuilder()
            for (line in text.split(Regex("\\r?\\n"))) {
                if (!line.startsWith("-----")) body.append(line.trim())
            }
            raw = Base64.getMimeDecoder().decode(body.toString())
        }
        return Identity.fromPkcs8(raw)
    }

    @Throws(Exception::class)
    fun loadOrCreate(file: File): Identity {
        if (file.isFile && file.length() > 0) return load(file)
        val made = Identity.generate()
        val parent = file.parentFile
        if (parent != null) parent.mkdirs()
        val temp = File(parent, file.name + ".new")
        FileOutputStream(temp).use { out ->
            out.write(made.pkcs8)
            out.fd.sync()
        }
        try {
            Files.move(temp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING)
        } catch (atomicFailed: Exception) {
            Files.move(temp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
        try {
            file.setReadable(false, false)
            file.setReadable(true, true)
            file.setWritable(false, false)
            file.setWritable(true, true)
        } catch (ignored: Throwable) {
        }
        return made
    }

    /**
     * Runs one script through the device's uid-2000 shell service. Output is
     * merged stdout/stderr, CRLF-normalised, and carries the real exit code.
     */
    @Throws(Exception::class)
    fun exec(host: String, port: Int, identity: Identity, script: String, timeoutMs: Long): Result {
        val deadline = System.nanoTime() + timeoutMs * 1000000L
        val socket = Socket()
        try {
            val connect = Math.max(200L, Math.min(3500L, timeoutMs)).toInt()
            socket.connect(InetSocketAddress(host, port), connect)
            socket.tcpNoDelay = true
            socket.soTimeout = Math.max(200, Math.min(5000, timeoutMs.toInt()))
            val input = DataInputStream(socket.getInputStream())
            val output: OutputStream = socket.getOutputStream()
            val version = handshake(input, output, identity, deadline)
            var localId = NEXT_ID.getAndIncrement()
            if (localId <= 0 || localId > 0x7ffffffe) {
                NEXT_ID.compareAndSet(localId + 1, 1)
                localId = NEXT_ID.getAndIncrement()
            }
            val wrapped = "(\n" + script + "\n); __bky_adb_rc=\$?; " +
                    "printf '\\n__BKYSU_ADB_RC__=%s__\\n' \"\$__bky_adb_rc\""
            val service = "shell:" + wrapped
            val open = (service + "\u0000").toByteArray(StandardCharsets.UTF_8)
            if (open.size > Math.max(MAX_DATA, version)) throw IOException("shell request exceeds ADB payload limit")
            writeMessage(output, A_OPEN, localId, 0, open)
            val collected = ByteArrayOutputStream()
            var remoteId = 0
            var accepted = false
            while (true) {
                val remaining = (deadline - System.nanoTime()) / 1000000L
                if (remaining <= 0) return timeoutResult(collected, timeoutMs, output, localId, remoteId)
                socket.soTimeout = Math.min(remaining, 1500L).toInt()
                val message: Message
                try {
                    message = readMessage(input)
                } catch (e: SocketTimeoutException) {
                    continue
                }
                if (message.command == A_OKAY && message.arg1 == localId) {
                    remoteId = message.arg0
                    accepted = true
                } else if (message.command == A_WRTE && message.arg1 == localId) {
                    if (remoteId == 0) remoteId = message.arg0
                    accepted = true
                    if (message.data.isNotEmpty()) collected.write(message.data)
                    writeMessage(output, A_OKAY, localId, message.arg0, ByteArray(0))
                    if (collected.size() > 8 * 1024 * 1024) {
                        throw IOException("ADB shell response exceeded 8 MiB")
                    }
                } else if (message.command == A_CLSE && message.arg1 == localId) {
                    var text = normalise(collected.toByteArray())
                    var code = -1
                    val matcher = RC.matcher(text)
                    var markerStart = -1
                    while (matcher.find()) {
                        code = matcher.group(1).toInt()
                        markerStart = matcher.start()
                    }
                    if (markerStart >= 0) {
                        text = text.substring(0, markerStart)
                        while (text.endsWith("\n") || text.endsWith("\r")) {
                            text = text.substring(0, text.length - 1)
                        }
                    } else if (code < 0) {
                        code = if (accepted) 255 else 125
                    }
                    return Result(code, text, false)
                } else if (message.command == A_AUTH) {
                    throw IOException("ADB authentication rejected after connect")
                }
            }
        } catch (e: SocketTimeoutException) {
            throw IOException("ADB 连接或握手超时", e)
        } finally {
            try {
                socket.close()
            } catch (ignored: Throwable) {
            }
        }
    }

    private fun timeoutResult(collected: ByteArrayOutputStream, timeoutMs: Long,
                              out: OutputStream, localId: Int, remoteId: Int): Result {
        try {
            if (remoteId != 0) writeMessage(out, A_CLSE, localId, remoteId, ByteArray(0))
        } catch (ignored: Throwable) {
        }
        val text = normalise(collected.toByteArray())
        return Result(124, text + "\n[local ADB shell still running after " + timeoutMs + " ms]", true)
    }

    @Throws(Exception::class)
    private fun handshake(input: DataInputStream, out: OutputStream, identity: Identity, deadline: Long): Int {
        writeMessage(out, A_CNXN, AUTH_VERSION, MAX_DATA, "host::\u0000".toByteArray(StandardCharsets.UTF_8))
        var rejectedTokens = 0
        val lastVersion = AUTH_VERSION
        while (System.nanoTime() < deadline) {
            val message: Message
            try {
                message = readMessage(input)
            } catch (waiting: SocketTimeoutException) {
                // While the system authorization dialog is open adbd sends
                // nothing. Keep the socket alive and wait for the user.
                continue
            }
            if (message.command == A_CNXN) return if (message.arg0 > 0) message.arg0 else lastVersion
            if (message.command != A_AUTH) continue
            if (message.arg0 != AUTH_TOKEN) continue
            rejectedTokens++
            if (rejectedTokens > 8) break
            val signature = signToken(identity, message.data)
            writeMessage(out, A_AUTH, AUTH_SIGNATURE, 0, signature)
        }
        throw IOException("ADB 公钥未获授权：请在系统弹窗中允许本机调试授权后重试")
    }

    private class Message(val command: Int, val arg0: Int, val arg1: Int, val data: ByteArray)

    @Throws(IOException::class)
    private fun readMessage(input: DataInputStream): Message {
        val header = ByteArray(24)
        input.readFully(header)
        val h = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
        val command = h.int
        val arg0 = h.int
        val arg1 = h.int
        val length = h.int
        val checksum = h.int
        val magic = h.int
        if (magic != (command xor -1)) throw IOException("invalid ADB header magic")
        if (length < 0 || length > 8 * 1024 * 1024) throw IOException("invalid ADB payload length " + length)
        val data = ByteArray(length)
        input.readFully(data)
        if (command != A_CNXN && command != A_AUTH) {
            var sum = 0
            for (b in data) sum += b.toInt() and 0xff
            if (sum != checksum) throw IOException("invalid ADB payload checksum")
        }
        return Message(command, arg0, arg1, data)
    }

    @Throws(IOException::class)
    private fun writeMessage(out: OutputStream, command: Int, arg0: Int, arg1: Int, data: ByteArray) {
        var checksum = 0
        for (b in data) checksum += b.toInt() and 0xff
        val header = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
        header.putInt(command).putInt(arg0).putInt(arg1).putInt(data.size)
                .putInt(checksum).putInt(command xor -1)
        synchronized(out) {
            out.write(header.array())
            out.write(data)
            out.flush()
        }
    }

    private fun normalise(bytes: ByteArray): String {
        val text = String(bytes, StandardCharsets.UTF_8).replace("\r", "")
        return text.replace("\u0000", "")
    }

    private fun cmd(four: String): Int =
            (four[0].code and 0xff) or ((four[1].code and 0xff) shl 8) or
                    ((four[2].code and 0xff) shl 16) or ((four[3].code and 0xff) shl 24)
}
