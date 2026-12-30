package org.bky.bkysu;

/** Shell transport backed by the Shizuku service process. */
final class ShizukuTransport implements ShellTransport {
    @Override
    public String label() {
        return "Shizuku";
    }

    @Override
    public ExecResult exec(String script, long timeoutMs) throws Exception {
        ShizukuExec.Result r = ShizukuExec.exec(script, timeoutMs);
        return new ExecResult(r.code, r.out, r.timedOut);
    }
}
