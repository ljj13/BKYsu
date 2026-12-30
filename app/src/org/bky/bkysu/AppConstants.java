package org.bky.bkysu;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Release identity, device scope, and the pinned payload set. */
final class AppConstants {
    private AppConstants() {}

    static final String VERSION_NAME = "1.0.0";
    static final int VERSION_CODE = 1;
    static final String PACKAGE_NAME = "org.bky.bkysu";
    static final String MANAGER_PACKAGE = "me.weishu.kernelsu";
    static final String MANAGER_ACTIVITY = "me.weishu.kernelsu/.ui.MainActivity";
    static final String KERNEL_PREFIX = "5.10.43";
    static final List<String> DEVICE_MODELS = Collections.unmodifiableList(Arrays.asList("BKY-W20", "BKY-W20N"));
    static final String REMOTE_DIR = "/data/local/tmp/bky-onekey-v1";

    static final class Payload {
        final String name;
        final String sha256;
        final long size;

        Payload(String name, String sha256, long size) {
            this.name = name;
            this.sha256 = sha256;
            this.size = size;
        }
    }

    static final Payload CARRIER = new Payload("libbkyone_carrier.so",
            "30a6103826d71e8d221511de3f36da7a8c9f1cdc65254e5d5146664e3f94f593", 3319636L);
    static final Payload CONTROL = new Payload("libbkyone_ctl.so",
            "5aeec76dd29497361265fadcfdaf3d7fa74144eb58aa4db34da7e845aec1ed15", 597944L);
    static final Payload MODULE = new Payload("libbkyone_module.so",
            "6832e856193d5a8de5182f5b78b4d9a81d7e4399019942dc7ac1105cd2dab932", 1488448L);
    static final Payload GETPROP = new Payload("libbkyone_getprop.so",
            "c8164ca29d2859e5a7b10e0f27a483a9be4ffbc0320ff42b16710c8631d47511", 944L);
    static final Payload SAMPLE = new Payload("libbkyone_sample.so",
            "8aa45ac5db25c16454e015448ae056fe616b3c291fa4996e4f622c40a0544c75", 3302680L);

    static final Payload[] PAYLOADS = new Payload[]{CARRIER, CONTROL, MODULE, GETPROP, SAMPLE};
    static final String[] BOOT_STAGES = new String[]{"post-fs-data", "services", "boot-completed"};
}

