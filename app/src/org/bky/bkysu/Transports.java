package org.bky.bkysu;

import android.content.Context;

/** Transport selection for the two supported on-device shell channels. */
final class Transports {
    private Transports() {}

    static ShellTransport create(Context context, String mode) {
        if (LocalAdb.MODE_LOCAL.equals(mode)) return new LocalAdbTransport(context);
        return new ShizukuTransport();
    }

    static ShellTransport createSelected(Context context) {
        return create(context, LocalAdb.mode(context));
    }
}
