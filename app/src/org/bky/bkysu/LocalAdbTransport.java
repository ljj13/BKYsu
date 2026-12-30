package org.bky.bkysu;

import android.content.Context;

/** Shell transport backed by the app-authenticated loopback adbd on 127.0.0.1:5555. */
final class LocalAdbTransport implements ShellTransport {
    private final Context app;

    LocalAdbTransport(Context context) {
        this.app = context.getApplicationContext();
    }

    @Override
    public String label() {
        return "本机 ADB";
    }

    @Override
    public ExecResult exec(String script, long timeoutMs) throws Exception {
        return LocalAdb.exec(app, script, timeoutMs);
    }
}
