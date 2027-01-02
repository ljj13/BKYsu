package org.bky.bkysu

import java.util.Collections

/** Release identity, device scope, and the pinned payload set. */
internal object AppConstants {
    const val VERSION_NAME = "1.0.1"
    const val VERSION_CODE = 2
    const val PACKAGE_NAME = "org.bky.bkysu"
    const val MANAGER_PACKAGE = "me.weishu.kernelsu"
    const val MANAGER_ACTIVITY = "me.weishu.kernelsu/.ui.MainActivity"
    const val KERNEL_PREFIX = "5.10.43"
    @JvmField val DEVICE_MODELS: List<String> = Collections.unmodifiableList(listOf("BKY-W20", "BKY-W20N"))
    const val REMOTE_DIR = "/data/local/tmp/bky-onekey-v1"

    class Payload(val name: String, val sha256: String, val size: Long)

    @JvmField val CARRIER = Payload("libbkyone_carrier.so",
            "30a6103826d71e8d221511de3f36da7a8c9f1cdc65254e5d5146664e3f94f593", 3319636L)
    @JvmField val CONTROL = Payload("libbkyone_ctl.so",
            "5aeec76dd29497361265fadcfdaf3d7fa74144eb58aa4db34da7e845aec1ed15", 597944L)
    @JvmField val MODULE = Payload("libbkyone_module.so",
            "6832e856193d5a8de5182f5b78b4d9a81d7e4399019942dc7ac1105cd2dab932", 1488448L)
    @JvmField val GETPROP = Payload("libbkyone_getprop.so",
            "c8164ca29d2859e5a7b10e0f27a483a9be4ffbc0320ff42b16710c8631d47511", 944L)
    @JvmField val SAMPLE = Payload("libbkyone_sample.so",
            "8aa45ac5db25c16454e015448ae056fe616b3c291fa4996e4f622c40a0544c75", 3302680L)

    @JvmField val PAYLOADS = arrayOf(CARRIER, CONTROL, MODULE, GETPROP, SAMPLE)
    @JvmField val BOOT_STAGES = arrayOf("post-fs-data", "services", "boot-completed")
}
