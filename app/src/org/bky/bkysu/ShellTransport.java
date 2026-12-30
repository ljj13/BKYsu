package org.bky.bkysu;

/** Common shell channel used by activation and provisioning. */
interface ShellTransport {
    String label();

    ExecResult exec(String script, long timeoutMs) throws Exception;

    final class ExecResult {
        final int code;
        final String out;
        final boolean timedOut;

        ExecResult(int code, String out, boolean timedOut) {
            this.code = code;
            this.out = out == null ? "" : out;
            this.timedOut = timedOut;
        }

        boolean ok() {
            return code == 0 && !timedOut;
        }

        boolean contains(String text) {
            return out.contains(text);
        }
    }

    static String quote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }
}
