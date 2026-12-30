package org.bky.bkysu;

import android.content.Context;
import android.system.Os;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;

/** Generates and owns the app-local RSA-2048 ADB identity. No key is shipped. */
final class AdbKeyStore {
    private static final Object LOCK = new Object();
    private static AdbClient.Identity cached;

    private AdbKeyStore() {}

    static final class KeyInfo {
        final boolean exists;
        final String fingerprint;
        final String publicLine;
        final int bits;

        KeyInfo(boolean exists, String fingerprint, String publicLine, int bits) {
            this.exists = exists;
            this.fingerprint = fingerprint;
            this.publicLine = publicLine;
            this.bits = bits;
        }
    }

    static void init(Context context) {
        // Remove an earlier development key name when present. It is never read.
        File oldKey = new File(context.getApplicationContext().getFilesDir(), "adb_identity.pk8");
        if (oldKey.exists()) oldKey.delete();
    }

    static File keyFile(Context context) {
        return new File(new File(context.getApplicationContext().getFilesDir(), "keys"), "adbkey.pk8");
    }

    static File publicFile(Context context) {
        return new File(new File(context.getApplicationContext().getFilesDir(), "keys"), "adbkey.pub");
    }

    static KeyInfo info(Context context) {
        synchronized (LOCK) {
            try {
                AdbClient.Identity id = identity(context);
                return new KeyInfo(true, fingerprint(id.publicLine), id.publicLine, 2048);
            } catch (Throwable t) {
                return new KeyInfo(false, "未生成", "", 0);
            }
        }
    }

    static AdbClient.Identity identity(Context context) throws Exception {
        synchronized (LOCK) {
            File file = keyFile(context);
            if (cached != null && file.isFile() && file.length() > 0) return cached;
            if (file.isFile() && file.length() > 0) {
                AdbClient.Identity loaded = AdbClient.load(file);
                cached = loaded;
                return loaded;
            }
            return generateAndWrite(context);
        }
    }

    /** Always creates a fresh RSA-2048 key, revokes local provisioning state, and rewrites every copy. */
    static KeyInfo reset(Context context) {
        synchronized (LOCK) {
            try {
                cached = null;
                File oldKey = new File(context.getApplicationContext().getFilesDir(), "adb_identity.pk8");
                if (oldKey.exists()) oldKey.delete();
                AdbClient.Identity id = generateAndWrite(context);
                LocalAdb.revokeProvisioning(context);
                return new KeyInfo(true, fingerprint(id.publicLine), id.publicLine, 2048);
            } catch (Throwable t) {
                return new KeyInfo(false, "未生成", "", 0);
            }
        }
    }

    private static AdbClient.Identity generateAndWrite(Context context) throws Exception {
        AdbClient.Identity made = AdbClient.Identity.generate();
        writePrivate(context, made);
        cached = made;
        return made;
    }

    private static void writePrivate(Context context, AdbClient.Identity id) throws Exception {
        Context app = context.getApplicationContext();
        File keys = keyFile(app).getParentFile();
        if (!keys.isDirectory() && !keys.mkdirs()) throw new IOException("无法创建密钥目录");
        byte[] pub = (id.publicLine + "\n").getBytes(StandardCharsets.US_ASCII);
        writeAtomic(keyFile(app), id.pkcs8, 0600);
        writeAtomic(publicFile(app), pub, 0600);
    }

    private static void writeAtomic(File target, byte[] bytes, int mode) throws Exception {
        File parent = target.getParentFile();
        if (parent != null && !parent.isDirectory()) parent.mkdirs();
        File temp = new File(parent, target.getName() + ".new");
        try (FileOutputStream out = new FileOutputStream(temp)) {
            out.write(bytes);
            out.getFD().sync();
        }
        try {
            Os.chmod(temp.getAbsolutePath(), mode);
        } catch (Throwable ignored) {
            temp.setReadable(false, false);
            temp.setReadable(true, true);
            temp.setWritable(false, false);
            temp.setWritable(true, true);
        }
        try {
            Files.move(temp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } catch (Exception atomicFailed) {
            Files.move(temp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
        try {
            Os.chmod(target.getAbsolutePath(), mode);
        } catch (Throwable ignored) {
            target.setReadable(false, false);
            target.setReadable(true, true);
            target.setWritable(false, false);
            target.setWritable(true, true);
        }
    }

    static String fingerprint(String publicLine) throws Exception {
        return AdbClient.fingerprint(publicLine);
    }

    static String fingerprintColon(String hex) {
        return AdbClient.fingerprintColon(hex);
    }
}
