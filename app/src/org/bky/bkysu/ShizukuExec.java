package org.bky.bkysu;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

import rikka.shizuku.Shizuku;
import rikka.shizuku.ShizukuRemoteProcess;

/** Shell-domain process bridge for the Shizuku transport. */
final class ShizukuExec {
    private ShizukuExec() {}

    static final class Result {
        final int code;
        final String out;
        final boolean timedOut;

        Result(int code, String out, boolean timedOut) {
            this.code = code;
            this.out = out;
            this.timedOut = timedOut;
        }

        boolean ok() { return code == 0 && !timedOut; }
        boolean contains(String s) { return out.contains(s); }
    }

    static String quote(String s) {
        return "'" + s.replace("'", "'\\''") + "'";
    }

    static Result exec(String script, long timeoutMs) throws Exception {
        if (!Shizuku.pingBinder()) {
            throw new IllegalStateException("Shizuku binder is offline");
        }
        Method m = Shizuku.class.getDeclaredMethod(
                "newProcess", String[].class, String[].class, String.class);
        m.setAccessible(true);
        ShizukuRemoteProcess p = (ShizukuRemoteProcess) m.invoke(
                null,
                new String[]{"/system/bin/sh", "-c", script},
                null,
                "/data/local/tmp");
        if (p == null) throw new IllegalStateException("Shizuku.newProcess returned null");

        ByteArrayOutputStream stdout = new ByteArrayOutputStream();
        ByteArrayOutputStream stderr = new ByteArrayOutputStream();
        Thread outDrain = drain(p.getInputStream(), stdout);
        Thread errDrain = drain(p.getErrorStream(), stderr);
        boolean done = p.waitForTimeout(timeoutMs, TimeUnit.MILLISECONDS);
        if (!done) {
            p.destroy();
            outDrain.join(1000);
            errDrain.join(1000);
            return new Result(124, decode(stdout) + decode(stderr)
                    + "\n[remote command still running after " + timeoutMs + " ms]\n", true);
        }
        outDrain.join(1500);
        errDrain.join(1500);
        int code = p.exitValue();
        String merged = decode(stdout) + decode(stderr);
        return new Result(code, merged, false);
    }

    private static Thread drain(final InputStream in, final ByteArrayOutputStream sink) {
        Thread t = new Thread(() -> {
            try {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) sink.write(buf, 0, n);
            } catch (Throwable ignored) {
            }
        }, "bky-shell-drain");
        t.setDaemon(true);
        t.start();
        return t;
    }

    private static String decode(ByteArrayOutputStream b) {
        return new String(b.toByteArray(), StandardCharsets.UTF_8).replace("\u0000", "");
    }
}
