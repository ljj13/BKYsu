package org.bky.bkysu;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Locale;

/** Pure-JDK tests for identity, fingerprint, PEM/DER round-trips and release pins. */
public final class RuntimeTests {
    private static int checks = 0;

    private RuntimeTests() {}

    private static void check(boolean condition, String what) {
        checks++;
        if (!condition) throw new AssertionError("FAILED: " + what);
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format(Locale.US, "%02x", b & 0xff));
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        check("1.0.0".equals(AppConstants.VERSION_NAME), "versionName 1.0.0");
        check(AppConstants.VERSION_CODE == 1, "versionCode 1");
        check("org.bky.bkysu".equals(AppConstants.PACKAGE_NAME), "package org.bky.bkysu");
        check(AppConstants.KERNEL_PREFIX.startsWith("5.10.43"), "kernel family pin");
        check(AppConstants.DEVICE_MODELS.contains("BKY-W20") && AppConstants.DEVICE_MODELS.contains("BKY-W20N"), "accepted device models");
        check(AppConstants.PAYLOADS.length == 5, "five pinned payloads");
        check(AppConstants.REMOTE_DIR.startsWith("/data/local/tmp/"), "shell staging directory");
        check(!AppConstants.REMOTE_DIR.contains("..") && !AppConstants.REMOTE_DIR.contains(" "), "clean staging directory");

        AdbClient.Identity first = AdbClient.Identity.generate();
        AdbClient.Identity second = AdbClient.Identity.generate();
        check(first.publicLine != null && first.publicLine.endsWith(" bkysu@android"), "public line tag");
        check(!first.publicLine.equals(second.publicLine), "two generated keys are distinct");
        check(first.privateKey.getAlgorithm().equals("RSA"), "RSA key algorithm");
        check(((java.security.interfaces.RSAPrivateKey) first.privateKey).getModulus().bitLength() == 2048, "RSA-2048");

        String b64 = first.publicLine.substring(0, first.publicLine.indexOf(' '));
        byte[] rawPublic = Base64.getDecoder().decode(b64);
        check(rawPublic.length == 524, "Android ADB public key is 524 bytes");
        check((rawPublic[0] & 0xff) == 64 && rawPublic[1] == 0 && rawPublic[2] == 0 && rawPublic[3] == 0, "little-endian word count 64");

        String fp = AdbClient.fingerprint(first.publicLine);
        check(fp.matches("^[0-9a-f]{2}(:[0-9a-f]{2}){5}$"), "colon-separated 6-byte fingerprint format");
        byte[] expectDigest = MessageDigest.getInstance("SHA-256").digest(first.publicLine.getBytes(StandardCharsets.UTF_8));
        String expectHead = hex(expectDigest).substring(0, 12);
        check(fp.replace(":", "").equals(expectHead), "fingerprint is first 6 bytes of SHA-256");
        check(fp.equals(AdbClient.fingerprint(first.publicLine)), "fingerprint is deterministic");
        check(fp.equals(AdbClient.fingerprintColon(fp.replace(":", "").toUpperCase(Locale.US))), "stored fingerprint normalizes to display form");
        check(AdbClient.fingerprintColon(null).isEmpty(), "null fingerprint normalizes empty");

        String pem = first.toPem();
        check(pem.startsWith("-----BEGIN PRIVATE KEY-----\n") && pem.endsWith("\n-----END PRIVATE KEY-----\n"), "PKCS#8 PEM envelope");
        File tempDir = Files.createTempDirectory("bkysu-keytest-").toFile();
        try {
            File pemFile = new File(tempDir, "key.pem");
            Files.write(pemFile.toPath(), pem.getBytes(StandardCharsets.US_ASCII));
            AdbClient.Identity fromPem = AdbClient.load(pemFile);
            check(fromPem.publicLine.equals(first.publicLine), "PEM round-trip keeps public line");
            check(ArraysEquals(fromPem.pkcs8, first.pkcs8), "PEM round-trip keeps PKCS#8 bytes");

            File derFile = new File(tempDir, "key.der");
            Files.write(derFile.toPath(), first.pkcs8);
            AdbClient.Identity fromDer = AdbClient.load(derFile);
            check(fromDer.publicLine.equals(first.publicLine), "DER round-trip keeps public line");

            byte[] token = new byte[20];
            for (int i = 0; i < token.length; i++) token[i] = (byte) (i * 7 + 3);
            byte[] signature = AdbClient.signToken(first, token);
            check(signature.length == 256, "RSA signature length");
            check(!ArraysEquals(signature, AdbClient.signToken(second, token)), "distinct keys sign differently");
        } finally {
            File[] leftovers = tempDir.listFiles();
            if (leftovers != null) for (File f : leftovers) f.delete();
            tempDir.delete();
        }
        System.out.println("RuntimeTests: " + checks + " checks passed.");
    }

    private static boolean ArraysEquals(byte[] a, byte[] b) {
        return java.util.Arrays.equals(a, b);
    }
}
