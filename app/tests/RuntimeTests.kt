package org.bky.bkysu

import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.MessageDigest
import java.security.interfaces.RSAPrivateKey
import java.util.Base64
import java.util.Locale

/** Pure-JDK tests for identity, fingerprint, PEM/DER round-trips and release pins. */
object RuntimeTests {
    private var checks = 0

    private fun check(condition: Boolean, what: String) {
        checks++
        if (!condition) throw AssertionError("FAILED: " + what)
    }

    private fun hex(bytes: ByteArray): String {
        val sb = StringBuilder()
        for (b in bytes) sb.append(String.format(Locale.US, "%02x", b.toInt() and 0xff))
        return sb.toString()
    }

    @JvmStatic
    fun main(args: Array<String>) {
        check("1.0.1" == AppConstants.VERSION_NAME, "versionName 1.0.1")
        check(AppConstants.VERSION_CODE == 2, "versionCode 2")
        check("org.bky.bkysu" == AppConstants.PACKAGE_NAME, "package org.bky.bkysu")
        check(AppConstants.KERNEL_PREFIX.startsWith("5.10.43"), "kernel family pin")
        check(AppConstants.DEVICE_MODELS.contains("BKY-W20") && AppConstants.DEVICE_MODELS.contains("BKY-W20N"), "accepted device models")
        check(AppConstants.PAYLOADS.size == 5, "five pinned payloads")
        check(AppConstants.REMOTE_DIR.startsWith("/data/local/tmp/"), "shell staging directory")
        check(!AppConstants.REMOTE_DIR.contains("..") && !AppConstants.REMOTE_DIR.contains(" "), "clean staging directory")

        val first = AdbClient.Identity.generate()
        val second = AdbClient.Identity.generate()
        check(first.publicLine.endsWith(" bkysu@android"), "public line tag")
        check(first.publicLine != second.publicLine, "two generated keys are distinct")
        check(first.privateKey.algorithm == "RSA", "RSA key algorithm")
        check((first.privateKey as RSAPrivateKey).modulus.bitLength() == 2048, "RSA-2048")

        val b64 = first.publicLine.substring(0, first.publicLine.indexOf(' '))
        val rawPublic = Base64.getDecoder().decode(b64)
        check(rawPublic.size == 524, "Android ADB public key is 524 bytes")
        check((rawPublic[0].toInt() and 0xff) == 64 && rawPublic[1].toInt() == 0
                && rawPublic[2].toInt() == 0 && rawPublic[3].toInt() == 0, "little-endian word count 64")

        val fp = AdbClient.fingerprint(first.publicLine)
        check(fp.matches(Regex("^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")), "colon-separated 6-byte fingerprint format")
        val expectDigest = MessageDigest.getInstance("SHA-256").digest(first.publicLine.toByteArray(StandardCharsets.UTF_8))
        val expectHead = hex(expectDigest).substring(0, 12)
        check(fp.replace(":", "") == expectHead, "fingerprint is first 6 bytes of SHA-256")
        check(fp == AdbClient.fingerprint(first.publicLine), "fingerprint is deterministic")
        check(fp == AdbClient.fingerprintColon(fp.replace(":", "").uppercase(Locale.US)), "stored fingerprint normalizes to display form")
        check(AdbClient.fingerprintColon(null).isEmpty(), "null fingerprint normalizes empty")

        val pem = first.toPem()
        check(pem.startsWith("-----BEGIN PRIVATE KEY-----\n") && pem.endsWith("\n-----END PRIVATE KEY-----\n"), "PKCS#8 PEM envelope")
        val tempDir = Files.createTempDirectory("bkysu-keytest-").toFile()
        try {
            val pemFile = File(tempDir, "key.pem")
            Files.write(pemFile.toPath(), pem.toByteArray(StandardCharsets.US_ASCII))
            val fromPem = AdbClient.load(pemFile)
            check(fromPem.publicLine == first.publicLine, "PEM round-trip keeps public line")
            check(ArraysEquals(fromPem.pkcs8, first.pkcs8), "PEM round-trip keeps PKCS#8 bytes")

            val derFile = File(tempDir, "key.der")
            Files.write(derFile.toPath(), first.pkcs8)
            val fromDer = AdbClient.load(derFile)
            check(fromDer.publicLine == first.publicLine, "DER round-trip keeps public line")

            val token = ByteArray(20)
            for (i in token.indices) token[i] = (i * 7 + 3).toByte()
            val signature = AdbClient.signToken(first, token)
            check(signature.size == 256, "RSA signature length")
            check(!ArraysEquals(signature, AdbClient.signToken(second, token)), "distinct keys sign differently")
        } finally {
            val leftovers = tempDir.listFiles()
            if (leftovers != null) for (f in leftovers) f.delete()
            tempDir.delete()
        }
        println("RuntimeTests: $checks checks passed.")
    }

    private fun ArraysEquals(a: ByteArray, b: ByteArray): Boolean = a.contentEquals(b)
}
