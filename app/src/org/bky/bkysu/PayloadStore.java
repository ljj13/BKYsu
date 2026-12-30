package org.bky.bkysu;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.system.Os;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.Locale;

/** Verifies and mirrors the five pinned native payloads before shell staging. */
final class PayloadStore {
    private static final Object LOCK = new Object();

    private PayloadStore() {}

    static File dir(Context context) {
        return new File(context.getApplicationContext().getFilesDir(), "payload");
    }

    static File file(Context context, AppConstants.Payload payload) {
        return new File(dir(context), payload.name);
    }

    static void ensure(Context context) throws Exception {
        synchronized (LOCK) {
            Context app = context.getApplicationContext();
            ApplicationInfo info = app.getApplicationInfo();
            File nativeDir = new File(info.nativeLibraryDir);
            File targetDir = dir(app);
            if (!targetDir.isDirectory() && !targetDir.mkdirs()) throw new IOException("无法创建负载目录");
            for (AppConstants.Payload p : AppConstants.PAYLOADS) {
                File target = new File(targetDir, p.name);
                File source = new File(nativeDir, p.name);
                boolean targetOk = target.isFile() && target.length() == p.size
                        && p.sha256.equalsIgnoreCase(sha256(target));
                if (!targetOk) {
                    if (!source.isFile()) {
                        throw new IOException("APK 缺少原生负载 " + p.name);
                    }
                    if (source.length() != p.size) {
                        throw new IOException("原生负载大小不符 " + p.name);
                    }
                    File temp = new File(targetDir, p.name + ".new");
                    Files.copy(source.toPath(), temp.toPath(), StandardCopyOption.REPLACE_EXISTING);
                    byte[] data = Files.readAllBytes(temp.toPath());
                    String actual = hex(MessageDigest.getInstance("SHA-256").digest(data));
                    if (!p.sha256.equalsIgnoreCase(actual)) {
                        temp.delete();
                        throw new IOException("原生负载校验失败 " + p.name);
                    }
                    try {
                        Files.move(temp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE,
                                StandardCopyOption.REPLACE_EXISTING);
                    } catch (Exception atomicFailed) {
                        Files.move(temp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
                    }
                }
                try {
                    Os.chmod(target.getAbsolutePath(), 0755);
                } catch (Throwable ignored) {
                    target.setExecutable(true, true);
                    target.setReadable(true, true);
                }
            }
        }
    }

    static String sha256(File file) throws Exception {
        byte[] data = Files.readAllBytes(file.toPath());
        return hex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) out.append(String.format(Locale.US, "%02x", b & 0xff));
        return out.toString();
    }
}
