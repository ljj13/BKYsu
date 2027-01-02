# BKYsu 1.0.1 Android client

BKYsu is a self-contained Android client for the BKYsu kernel module on
`BKY-W20` / `BKY-W20N` devices running kernel `5.10.43`. The app is written in
Kotlin and Android views: no Gradle project, network service, account, or
private build input is required; the build only needs the Kotlin compiler and
stdlib jars from a local Gradle distribution (or `-KotlinLib`). The only
privileged chain is:

```
Bootstrap Carrier -> BKYsu Kernel Module -> native su / KernelSU manager
```

## Build

Requirements:

- JDK 17 or newer (tested with OpenJDK 21) with `javac`, `jar`, `keytool`
- Kotlin compiler 2.x (auto-discovered from `KOTLIN_LIB`, `GRADLE_HOME\lib`,
  or the Gradle wrapper cache; or pass `-KotlinLib <dir>` with
  `kotlin-compiler-embeddable-*.jar` and `kotlin-stdlib-*.jar`, tested with
  Kotlin 2.4.0)
- Android SDK with build-tools and a stable platform (`android-35` preferred)
- Python 3

From the repository root:

```powershell
pwsh -File app/build.ps1
```

The script auto-detects the Android SDK from `ANDROID_SDK_ROOT` /
`ANDROID_HOME` and common install paths, and the JDK from `JAVA_HOME` / PATH.
Explicit paths and options:

```powershell
pwsh -File app/build.ps1 `
  -Sdk 'D:\Android\Sdk' `
  -JavaHome 'C:\Program Files\Java\jdk-21' `
  -Output 'dist\BKYsu-v1.0.1.apk'
```

Default output: `app/dist/BKYsu-v1.0.1.apk`. Intermediate files under
`app/build/` are removed unless `-KeepIntermediates` is passed. `-SkipTests`
skips the source-level test pass.

### Signing

Production signing is supplied at build time, never committed:

```powershell
$env:BKYSU_KEYSTORE = 'D:\secure\release.keystore'
$env:BKYSU_KEYSTORE_PASS = '...'
$env:BKYSU_KEY_ALIAS = 'bkysu'
$env:BKYSU_KEY_PASS = '...'
pwsh -File app/build.ps1
```

Equivalent parameters: `-KeystorePath`, `-KeystorePassword`, `-KeyAlias`,
`-KeyPassword` (parameters take precedence over environment variables; key
password falls back to the keystore password). If no keystore path is supplied,
the script creates an ignored local self-signed key at
`app/.signing/local-release.keystore` (RSA 2048, 10000 days) with a random
password in `app/.signing/local-release.password`. That is suitable for local
testing only. Delete `app/.signing/` to rotate it. `.gitignore` excludes
`build/`, `dist/`, `.signing/`, keystores, local keys, and logs.

## Install and use

```powershell
adb install -r app\dist\BKYsu-v1.0.1.apk
```

1. Launch **BKYsu**. It validates the device model/kernel and checks for the
   KernelSU manager (`me.weishu.kernelsu`). No serial number is read or checked.
2. Open **本机 ADB 密钥与配对**. The app generates an RSA-2048 ADB identity
   inside its sandbox on first use. The panel shows the public-key fingerprint
   and text. **生成 / 重置本机密钥** creates a fresh key and revokes local
   provisioning; **复制公钥** copies only the public key.
3. Choose a transport:
   - **本机 ADB**: once from a PC run `adb tcpip 5555`, then tap
     **发起本机握手并激活**. The app connects to `127.0.0.1:5555` with its own
     key; approve the system RSA dialog, and it retries and runs activation.
   - **Shizuku**: grant Shizuku access and tap **一键激活（Shizuku 引导）**.
     No local ADB pairing is needed. With native root already available, use
     **通过原生 su 写入公钥并开启 5555**.
   - The **无线调试配对码** card is explanatory only. This firmware has no
     wireless-debugging pairing entry in Settings; use the PC `adb tcpip 5555`
     step or Shizuku instead. No pairing code form is shown and no ADB helper
     package is bundled.
4. After the first successful native `su` check, the app writes its public key
   into `/data/misc/adb/adb_keys` (deduplicated, `system:shell`, mode 640) and
   sets the ADB TCP port properties to 5555. `local_provisioned` is persisted
   only after write, root check, and property check all pass.

Private key material stays in the app files directory
(`files/keys/adbkey.pk8` and `adbkey.pub`, mode 600); no key is shipped in the
APK. Root state is checked with `su -c id` (`uid=0(root)`). The optional
foreground watchdog is once per boot, backed by a boot-id fuse; it never
replays an unconfirmed carrier attempt.

### Staging and payloads

The client extracts five stored `arm64-v8a` native libraries from the APK:
`carrier`, `ctl`, `module`, `getprop`, and `sample`. It verifies each size and
SHA-256 against `AppConstants.PAYLOADS`, copies it to `files/payload/` with mode
0755, stages it to `/data/local/tmp/bky-onekey-v1/` over the selected shell
channel, and verifies hashes again before use. The carrier needs `getprop` and
`sample` on `PATH`, so the staged directory contains symlinks with those names
alongside the neutral `libbkyone_*.so` files. All are required by the validated
carrier contract.

| File | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `libbkyone_carrier.so` | 3,319,636 | `30a6103826d71e8d221511de3f36da7a8c9f1cdc65254e5d5146664e3f94f593` |
| `libbkyone_ctl.so` | 597,944 | `5aeec76dd29497361265fadcfdaf3d7fa74144eb58aa4db34da7e845aec1ed15` |
| `libbkyone_module.so` | 1,488,448 | `6832e856193d5a8de5182f5b78b4d9a81d7e4399019942dc7ac1105cd2dab932` |
| `libbkyone_getprop.so` | 944 | `c8164ca29d2859e5a7b10e0f27a483a9be4ffbc0320ff42b16710c8631d47511` |
| `libbkyone_sample.so` | 3,302,680 | `8aa45ac5db25c16454e015448ae056fe616b3c291fa4996e4f622c40a0544c75` |

Activation follows the validated sequence: carrier readiness and `slide`
probe, `kfd`, `kmodload`, `ksys`, `kgo`, a single manager restart to refresh
its root cache, native `su` verification, then the three KernelSU boot stages
and module list. All operations are asynchronous; logs stay on the device UI.

## Tests and verification

`app/build.ps1` runs `tests/run_tests.py` before packaging and after signing
(unless `-SkipTests`). The script compiles `AdbClient.kt`,
`AppConstants.kt`, and `tests/RuntimeTests.kt` with the Kotlin compiler from
`-KotlinLib` (or the auto-discovered Gradle lib) and checks: release pins,
RSA-2048 key uniqueness, Android ADB public-key layout,
fingerprint format and derivation, PEM/DER round-trips, and token signing. It
also verifies payload hashes, manifest identity and `extractNativeLibs`, scans
app text files for retired names and serial reads, and (with `--apk`) confirms
the APK contains exactly the five pinned native payloads. The build asserts
`apksigner verify`, `zipalign -c -p 4`, and `aapt2 dump badging` version
`1.0.1` (`versionCode 2`, package `org.bky.bkysu`).

Run only the source checks:

```powershell
python app\tests\run_tests.py --app-root app `
  --kotlin-lib "<Gradle>\lib" --java "$env:JAVA_HOME\bin\java.exe"
```

## Layout

- `src/org/bky/bkysu/` — Kotlin activity, plain-View UI, transports, key store,
  activation pipeline, provisioning, boot fuse, foreground watchdog.
- `res/`, `AndroidManifest.xml` — app resources and manifest.
- `runtime/payloads/` — five pinned arm64 native libraries.
- `runtime/shizuku/` — unmodified Shizuku 13.1.5 runtime jars.
- `tools/` — APK packaging and listing verification scripts.
- `tests/` — Kotlin/JVM runtime tests and source checks.
- `third_party/` — notices and license texts.

The app is arm64-v8a only and targets Android 9 (API 28), matching the device
ROM. It does not build or operate on other architectures or models.
