# BKYsu v1.0.1

BKYsu 是面向 **HUAWEI MatePad Air（产品名 BKY-W20N，内核 Linux 5.10.43）** 的设备端 KernelSU 兼容激活工具。它在设备上加载内置内核模块 `bkyksu_remote.ko`，使 KernelSU 风格的 `su` 与模块管理在**当前开机周期内**可用。

- **不刷机**：不写 boot / vendor_boot / super 等任何物理分区，不改动系统镜像。
- **单周期生效**：激活只存在于本次开机；**重启后模块随内存消失，需要重新激活**。
- **设备端完成**：激活由手机上的 App（含 Kotlin 实现的 ADB 客户端）与内核模块完成，不依赖电脑常驻，也没有外部可执行 helper 依赖。

## 状态与特性

| 特性 | 说明 |
|---|---|
| 内置最终内核模块 | `kernel/prebuilt/bkyksu_remote.ko`（源码在 `kernel/src/`）：sucompat（`su` 兼容入口）、ksud boot-stage helper、policy engine（8192 字节 `clone_policy`；以普通内存写时复制 COW 实现真实 SELinux type 增长；HHEE constraint / AVTAB 引擎）。 |
| Bootstrap Carrier 加载链 | 从 UID 2000 shell 进入 carrier，按 `kfd → kmodload → ksys → finit_module` 分阶段加载（`kgo` 触发），每阶段校验遥测后再进入下一步。 |
| 原生 `su` 验证与 ksud 引导 | 加载后要求 `su -c id` 返回 `uid=0(root)`；随后运行 `ksud post-fs-data`、`ksud services`、`ksud boot-completed`，由原版 KernelSU Manager 接管。 |
| 前台 watchdog 自恢复（可选） | 前台服务定期检查激活状态；以 boot-id 熔断保证每个开机周期最多自动恢复一次，检测到失活且未触发熔断时自动重新执行激活流程；不会重放未确认的 carrier 尝试。 |
| 本机 ADB 密钥与配对 | App 在应用沙箱内生成 2048-bit RSA ADB 密钥对。首次授权走“发起本机握手”（系统 RSA 弹窗）或 Shizuku 引导激活；无线调试配对码入口在 BKY-W20N 固件上不可用，仅显示说明。 |
| 原版 KernelSU Manager 兼容 | 激活后可安装/使用原版 KernelSU Manager（`me.weishu.kernelsu`），其 `Umount` 模块隐藏功能正常工作。 |
| 设备端自包含 | App 打包 arm64-v8a 载荷与 Shizuku 运行时 jar；激活不需要联网下载组件。 |

## 架构

```mermaid
flowchart TD
    subgraph APP["Android App（包名 org.bky.bkysu，应用沙箱，Kotlin）"]
        UI["界面：发起本机握手并激活 / 重新执行激活链路<br/>本机 ADB 密钥与配对 / 运行日志与高级选项"]
        KEY["沙箱内生成 2048-bit RSA ADB 密钥对<br/>files/keys/adbkey.pk8 + adbkey.pub"]
        ADBC["应用内 ADB 客户端（Kotlin）<br/>本机 5555 握手"]
        WD["前台 watchdog 服务<br/>失活时自动恢复"]
    end
    subgraph DEV["设备端 HUAWEI MatePad Air BKY-W20N · Linux 5.10.43"]
        ADBD["adbd<br/>/data/misc/adb/adb_keys"]
        SHIZUKU["Shizuku（可选）<br/>已授权 shell"]
        SHELL["UID 2000 shell<br/>adb shell / Shizuku"]
        CARRIER["Bootstrap Carrier<br/>kfd → kmodload → ksys → finit_module"]
        MOD["bkyksu_remote.ko<br/>sucompat / ksud boot-stage helper / policy engine"]
        SU["原生 su 验证<br/>su -c id = uid=0(root)"]
        KSUD["ksud<br/>post-fs-data → services → boot-completed"]
        MGR["原版 KernelSU Manager<br/>su 授权、Umount 模块隐藏"]
    end
    UI --> KEY
    KEY -->|"仅公钥写入"| ADBD
    UI --> ADBC
    ADBC -->|"连接 127.0.0.1:5555 → 系统 RSA 弹窗"| ADBD
    UI -->|"Shizuku 授权通道"| SHIZUKU --> SHELL
    ADBD --> SHELL
    SHELL --> CARRIER --> MOD
    CARRIER --> SU --> KSUD --> MGR
    WD -.->|"自动重新激活"| CARRIER
```

### 信任边界

- **App 不携带任何私钥**。APK 内没有 ADB 私钥、配对码或预置凭据；ADB 密钥对由 App 在本机沙箱内生成。
- **密钥只存在于 App 沙箱**：私有目录 `files/keys/adbkey.pk8`（PKCS#8 DER，权限 0600）与 `files/keys/adbkey.pub`（Android 公钥行）；另有 `files/adb-home/adbkey`（PEM PKCS#8，0600）、`adbkey.pub` 及点目录下的同内容副本，供 App 内 ADB 客户端与原生 `su` 流程读取。私钥不离开沙箱、不回显、不写入日志。
- **授权发生在手机侧**：在 ADB 路径下，`adbd` 只接受被用户授权的公钥：PC 辅助的首次授权由系统 RSA 弹窗完成（面板正文：`系统会弹出 RSA 授权对话框，请勾选“始终允许”并点击“允许”。`）。Shizuku 路径不需要本机 ADB 配对，激活在已授权的 Shizuku shell 中执行；原生 `su` 就绪后由 App 把公钥写入 `/data/misc/adb/adb_keys` 并开启 5555。
- **持久化只写公钥**：原生 `su` 可用后，App 把公钥行去重写入 `/data/misc/adb/adb_keys`（`system:shell`，0640），并设置 `persist.adb.tcp.port=5555` 与 `service.adb.tcp.port=5555`。已授权时也可直接用面板按钮 **“通过原生 su 写入公钥并开启 5555”**。
- **PC 只在一条路径中出现**：在 PC 上执行 `adb tcpip 5555`，让设备 `adbd` 监听 TCP 5555；随后 App 的“发起本机握手”连接本机 5555 触发系统 RSA 弹窗。PC 不参与 App 的密钥生成或保存。
- APK 的签名密钥（本地 release keystore）与 ADB 密钥相互独立，均被 `.gitignore` 排除。

### 激活阶段

1. **选择执行通道**：Shizuku 已授权 shell，或本机 ADB 回环（`127.0.0.1:5555`，首次授权后由 App 持久化）。首次配对见下一节。
2. **载荷暂存**：App 从 APK 提取 5 个以 stored 方式存放的 arm64-v8a 原生库（`carrier`、`ctl`、`module`、`getprop`、`sample`），逐一校验大小与 SHA-256（对照 `AppConstants.PAYLOADS`）后以 0755 写入 `files/payload/`，再经所选 shell 通道暂存到 `/data/local/tmp/bky-onekey-v1/`，使用前再次核对哈希；设备端需要的通用名字（`getprop`、`sample`）通过符号链接指向中性命名的随包副本（`libbkyone_*.so`）。
3. **进入 Bootstrap Carrier**：以 UID 2000 shell 启动 `carrier`，按 `kfd → kmodload → ksys → finit_module` 依次完成内核侧写原语、模块内容装载与系统调用触发，并以 `kgo` 触发加载；每一步读取遥测校验结果。
4. **内核模块接管**：`bkyksu_remote.ko` 提供 sucompat、ksud boot-stage helper 与 policy engine（`clone_policy` 8192 字节缓冲；普通内存 COW 完成真实 SELinux type 增长；HHEE constraint / AVTAB 引擎）。
5. **原生 su 验证**：执行 `su -c id`，必须输出 `uid=0(root)`。
6. **ksud 引导**：依次执行 `ksud post-fs-data`、`ksud services`、`ksud boot-completed`。
7. **管理器接管**：原版 KernelSU Manager 识别已加载模块，进行 su 授权与模块管理（含 `Umount` 模块隐藏）。
8. **守护**：前台服务周期性复查；失活且本开机周期尚未触发熔断时自动重走激活流程（基于 boot-id 的熔断保证每开机周期最多一次）。重启设备后回到未激活状态，重新激活即可。

## 快速开始

### 1. 构建 APK

要求：PowerShell 7+（Windows PowerShell 7+，或跨平台 pwsh 7+）、JDK 17 或更新版本（以 OpenJDK 21 验证；需要 `javac`、`jar`、`keytool`）、Kotlin 编译器 2.x（`kotlin-compiler-embeddable-*.jar` 与 `kotlin-stdlib-*.jar`，以 Kotlin 2.4.0 验证；脚本从 `-KotlinLib`、`KOTLIN_LIB`、`GRADLE_HOME\lib` 或 Gradle wrapper 缓存自动发现，直接调用 `K2JVMCompiler`，不需要联网下载）、Android SDK（Build-Tools 提供 `aapt2`、`d8`、`zipalign`、`apksigner`，以及 stable Platform；优先 `android-35`，否则取已安装的最高版本）、Python 3（打包、测试与验证脚本）。构建只调用 `aapt2 / javac / K2JVMCompiler / d8 / zipalign / apksigner`。

```powershell
cd app
.\build.ps1
# 输出：app\dist\BKYsu-v1.0.1.apk
```

`app/build.ps1` 参数：

| 参数 | 环境变量回退 | 说明 |
|---|---|---|
| `-Sdk <ANDROID_SDK>` | `ANDROID_SDK_ROOT` / `ANDROID_HOME`、常见安装路径 | Android SDK 根目录（需含 `platforms` 与 `build-tools`） |
| `-JavaHome <JDK>` | `JAVA_HOME`、PATH 上的 `javac` | JDK 根目录（JDK 17+，以 OpenJDK 21 验证） |
| `-KotlinLib <dir>` | `KOTLIN_LIB`、`GRADLE_HOME\lib`、Gradle wrapper 缓存 | 含 `kotlin-compiler-embeddable-*.jar` 与 `kotlin-stdlib-*.jar` 的目录 |
| `-KeystorePath <file>` | `BKYSU_KEYSTORE` | 签名 keystore 路径；缺省用本地自签名密钥 |
| `-KeystorePassword <pwd>` | `BKYSU_KEYSTORE_PASS` | keystore 口令 |
| `-KeyAlias <alias>` | `BKYSU_KEY_ALIAS` | 签名密钥别名 |
| `-KeyPassword <pwd>` | `BKYSU_KEY_PASS` | 密钥口令 |
| `-Output <path>` | — | APK 输出路径，默认 `dist/BKYsu-v1.0.1.apk`（相对 `app/`） |
| `-Python <exe>` | — | Python 3 可执行文件；缺省从 PATH 查找 `python` / `python3` |
| `-SkipTests` | — | 跳过第 2 步源码级测试 |
| `-KeepIntermediates` | — | 保留构建中间目录（默认成功后清理） |

命令行参数优先于环境变量；未提供 `-KeyPassword` / `BKYSU_KEY_PASS` 时，密钥口令回退为 keystore 口令。

构建流程（脚本打印 `1/9` … `9/9` 九步）：校验固定载荷 SHA-256 → 运行源码级测试（可 `-SkipTests` 跳过）→ `aapt2` 编译资源 → `javac` 编译 R.java 后由 `K2JVMCompiler` 编译全部 Kotlin 源码 → `d8` 生成 dex（含 Shizuku runtime 类与 Kotlin stdlib）→ 打包资源、dex 与以 stored 方式存放的原生载荷 → `zipalign` → `apksigner` 签名 → `tools/verify_apk.py` 验证签名、对齐、包身份与载荷范围。成功时末尾打印 `APK: <path>`、`Bytes: <n>`、`SHA-256: <hex>`。

示例：

```powershell
.\build.ps1 -Sdk "<ANDROID_SDK>" -JavaHome "<JDK>"

$env:BKYSU_KEYSTORE      = "<PATH_TO_KEYSTORE>"
$env:BKYSU_KEYSTORE_PASS = "<PASSWORD>"
$env:BKYSU_KEY_ALIAS     = "<ALIAS>"
$env:BKYSU_KEY_PASS      = "<KEY_PASSWORD>"
.\build.ps1
```

- 未提供 keystore 时，首次构建自动生成被忽略的 `app/.signing/local-release.keystore`（RSA 2048，有效期 10000 天，`CN=BKYsu Local Release, O=BKYsu, C=CN`），随机口令写入同目录的 `app/.signing/local-release.password`；该密钥**仅适合本地测试签名**，不是受信任的公开签名身份。删除 `app/.signing/` 可轮换本地密钥。keystore 与口令文件永不进入仓库。
- 构建固定校验载荷 SHA-256：随包模块 `libbkyone_module.so` 必须等于下文的 `6832e856…b932`，其余载荷（carrier / ctl / getprop / sample）与构建脚本内的固定值一致，否则构建失败。

源码级测试（`app/tests/run_tests.py`）在打包前与签名后各运行一次（`-SkipTests` 可跳过），使用 `--kotlin-lib` 指定的 Kotlin 编译器编译 `AdbClient.kt`、`AppConstants.kt` 与 `tests/RuntimeTests.kt`，检查发布固定哈希、RSA-2048 密钥唯一性、Android ADB 公钥行格式、指纹推导、PEM/DER 往返、token 签名、载荷哈希、manifest 身份与 `extractNativeLibs`，并检查 APK 内恰好包含 5 个固定原生载荷。也可单独运行源码检查：

```powershell
python app\tests\run_tests.py --app-root app --kotlin-lib "<Gradle>\lib" --java "<JDK>\bin\java.exe"
```

### 2. 安装

在仓库根目录：

```powershell
adb install -r app\dist\BKYsu-v1.0.1.apk
```

### 3. 首次配对（两种可用路径）

> **固件限制：** BKY-W20N 所用的华为 ROM 不提供“无线调试”开关与配对入口，无法获得配对码与配对端口。首次配对**必须**使用下面 (a) 或 (b) 之一。密钥面板顶部的说明卡片标题为 **“无线调试配对码（此机型不可用）”**，正文为：`此机型的华为系统设置未提供“无线调试”配对入口，无法在本机完成配对码流程。请使用下面的电脑 5555 授权，或 Shizuku 引导。` App 不提供该固件上不可用的配对表单。

打开 App，首次运行主状态显示 **“待完成本机 ADB 握手”**（摘要 `首次运行请点击主按钮；系统 RSA 授权后自动执行激活并登记 5555`），主按钮为 **“发起本机握手并激活”**；点击主界面行 **“本机 ADB 密钥与配对”** 可打开底部面板。面板中的 **“生成 / 重置本机密钥”** 生成新的 2048-bit RSA ADB 密钥对（状态显示 `密钥状态：已生成 · RSA <位数> 位 · 私钥权限 600`），**“复制公钥”** 复制 `adbkey.pub` 行供排障。重置密钥会立即撤销本机 ADB 登记，旧公钥不再被接受，需要重新授权；私钥只保存在应用私有目录（权限 600），不会打包进 APK 或写入日志。

#### (a) 本机 5555 握手（首次需 PC 执行一次 `adb tcpip 5555`）

1. 用 USB 连接 PC，确认 `adb devices` 能看到设备并已授权 USB 调试。
2. 在 PC 执行：

   ```bash
   adb tcpip 5555
   ```

   设备 `adbd` 切换到 TCP 监听 5555。
3. 在 App 面板 **“本机 5555 握手（首次需电脑授权）”** 分区（正文：`在电脑执行 adb tcpip 5555 后点击下方按钮。系统会弹出 RSA 授权对话框，请勾选“始终允许”并点击“允许”。握手通过后将自动执行激活链路。`）点击 **“发起本机握手并激活”**。
4. 在设备系统弹窗中勾选“始终允许”并点击“允许”。握手通过后 App 自动执行激活链路，并在原生 `su` 就绪后写入公钥、开启 5555。
5. 成功标志：日志出现 `本机 ADB 公钥已写入并开启 5555`，主界面本机 ADB 行显示 `已登记 · 回环自检通过`。

#### (b) Shizuku 引导一键激活（无需电脑回环）

1. 在设备上安装并启动 Shizuku（按 Shizuku 官方方式启动服务），并在其授权列表中允许 BKYsu 使用 Shizuku。
2. 在 App 面板 **“Shizuku 引导一键激活（无需电脑回环）”** 分区（正文：`Shizuku 在线并授权后，通过 Shizuku shell 执行完整链路；首次原生 root 成功后自动写入当前公钥、开启 5555 并回环复验。`）点击 **“一键激活（Shizuku 引导）”**，按弹窗授予 Shizuku 权限（拒绝时提示 `Shizuku 授权被拒绝`；Shizuku 未运行时提示 `Shizuku 未运行，请先启动 Shizuku 服务，或切换到本机 ADB`）。
3. 激活流程以 Shizuku 授权的 shell 身份执行，依次完成载荷暂存、Bootstrap Carrier 链、模块加载、原生 `su` 验证与 ksud 引导；原生 `su` 就绪后自动写入当前公钥、开启 5555 并回环复验。
4. 成功后主界面本机 ADB 行显示 `已登记 · 回环自检通过`，之后重启再激活可走本机 ADB 回环，无需 Shizuku。

> **已有原生 root 时：** 面板中的 **“通过原生 su 写入公钥并开启 5555”** 会检查 `/data/misc/adb/adb_keys`、`persist.adb.tcp.port`、`service.adb.tcp.port` 并用本机公钥回环验证 root；未取得原生 root 时点击会提示 `需要先获得原生 root 才能写入公钥`，结果显示 `本机 ADB 公钥已写入并开启 5555` 或 `原生 su 写入公钥未完成`。只有首次 root 成功、公钥写入并完成回环验证后，才会记录本机 ADB 已配置；之后重启时系统 adbd 从 `/data/misc/adb/adb_keys` 读取该公钥，并沿用 5555 端口。

### 预期提示与失败分支

| 现象 | 界面/日志提示 | 处理 |
|---|---|---|
| 无线调试配对码说明卡 | `此机型的华为系统设置未提供“无线调试”配对入口，无法在本机完成配对码流程。请使用下面的电脑 5555 授权，或 Shizuku 引导。` | 这是固件限制说明，不是错误；按 (a) 或 (b) 完成首次配对。 |
| RSA 弹窗未出现或密钥未授权 | 主状态停在 `待完成本机 ADB 握手`；日志记录授权超时/连接失败 | 确认 PC 已执行 `adb tcpip 5555` 并保持 USB 连接，再点 `发起本机握手并激活`，弹窗中点“允许”。若刚执行过“生成 / 重置本机密钥”，旧公钥失效，需要重新授权。 |
| 设备型号或内核不匹配 | 激活在目标校验阶段终止并显示原因 | 仅支持型号 `BKY-W20N` / `BKY-W20`、内核 `5.10.43`，且设备需已安装原版 KernelSU Manager；其它固件不支持。 |
| 模块加载失败 | 激活日志停在 `kmodload` / `finit_module` 或提示 carrier 未就绪 | 记录失败阶段后重试；若 carrier 始终未就绪，手动重启设备后再次激活（每个开机周期只启动一次 carrier）。 |
| 重启后 KernelSU 不可用 | 管理器显示未激活/无模块 | 设计如此：模块只在本次开机有效。重新打开 App，点击 `重新执行激活链路`（已登记时）。 |
| 5555 回环不再可用 | 本机 ADB 行显示 `已登记 · 回环待检查`，或摘要 `本机 ADB 回环认证未通过` | 重新执行 (a) 的 `adb tcpip 5555` + `发起本机握手并激活`，或先用 Shizuku 引导一键激活；已有原生 root 时用 `通过原生 su 写入公钥并开启 5555`。 |

## 日常使用

- **KernelSU Manager**：激活后打开原版 KernelSU Manager（`me.weishu.kernelsu`）即可管理 su 授权与模块；其 **`Umount` 模块隐藏**功能正常工作。
- **不要执行 `rmmod`**：也不要手工卸载模块或强杀激活流程；需要结束本次激活直接重启设备。
- **每次重启都要重新激活**：模块不持久化；若 5555 回环或 Shizuku 可用，无需再次连接 PC。
- **Bootstrap Carrier 每个开机周期只运行一次**：已激活状态下重复运行可能失败，重启设备后再试。
- **保持 App 已安装**：ADB 密钥保存在 App 私有目录；卸载 App 会同时失去密钥本体与已持久化的公钥记录，需要重新走首次配对。
- **不留存秘密**：App 不记录私钥、配对码或口令；激活日志用于排障，可复制；请勿把包含真实序列号、主机用户名或路径的原始日志提交到公开仓库。

## 仓库结构

```text
.
├── app/                        Android 客户端（org.bky.bkysu，Kotlin 源码，无 Gradle 工程）
│   ├── AndroidManifest.xml
│   ├── build.ps1               构建入口（aapt2 / javac / K2JVMCompiler / d8 / zipalign / apksigner）
│   ├── src/org/bky/bkysu/      界面、激活流程、Kotlin ADB 客户端、密钥库、shell 通道
│   ├── runtime/payloads/       libbkyone_module.so / carrier / ctl / getprop / sample
│   ├── runtime/shizuku/        Shizuku 运行时 jar
│   ├── res/                    资源与图标
│   ├── tests/                  run_tests.py + RuntimeTests.kt（JVM 运行时测试与源码检查）
│   ├── tools/                  package_apk.py / verify_apk.py
│   ├── third_party/            THIRD_PARTY_NOTICES.md + licenses/Apache-2.0.txt
│   ├── .gitignore              排除 build/、dist/、.signing/、本地密钥与日志
│   └── README.md               客户端说明（构建、签名、载荷、测试）
├── kernel/
│   ├── src/                    ksu_bky_*.c / *.h 与 Makefile（obj-m := bkyksu_remote.o）
│   ├── tools/make_cfi_compatible.py  按参考模板重排 struct module（CFI 兼容）
│   ├── build.ps1  build.sh     交叉构建脚本（Windows 经 WSL / Linux）
│   ├── prebuilt/bkyksu_remote.ko  + SHA256SUMS   预构建模块
│   └── README.md               模块设计、构建要求与限制
├── scripts/
│   ├── activate.ps1  activate.sh  host 侧激活辅助（可选）
│   ├── bin/                    carrier / ctl / getprop / sample + SHA256SUMS
│   └── README.md               host 脚本用法与退出码
├── tools/
│   ├── gate_check.py           零容忍发布门禁扫描器
│   └── verify_artifacts.py     模块/载荷哈希一致性检查
├── README.md
├── SECURITY.md
├── .gitignore                  根级忽略规则
└── LICENSE                     GNU GPL v3
```

## 从源码构建

### 内核模块 `bkyksu_remote.ko`

要求（详见 `kernel/README.md`）：

- **目标固件的 vendor Linux 5.10.43 aarch64 内核源码树**（含 Huawei/HMS 扩展头如 `<platform_include/see/prmem.h>`；主线 5.10.43 无法编译本模块）与已配置 `.config`（最好含 `Module.symvers`）的内核输出目录；
- **clang/LLVM 工具链**（实测 clang 18.x）加 AArch64 GNU binutils（`aarch64-linux-gnu-objcopy`、`ld.lld`），以及 vendor 内核构建所需的 fake-clang / prebuilts 布局（`-Prebuilts` / `-FakeClang` / `-Clang` 指定）；
- GNU `make`、Python 3 + `pyelftools`（运行 `tools/make_cfi_compatible.py`）；
- **CFI 模板 `.ko`**（目标内核可接受的参考模块）：目标内核启用了 Clang CFI 校验 `struct module` 布局，模板的 `.gnu.linkonce.this_module` 为 `0x380` 字节而普通编译产物为 `0x3c0` 字节；`make_cfi_compatible.py` 据此重排。省略模板时脚本输出原始编译模块，仅供编译验证，**不预期能在 CFI 目标上加载**；
- Windows 上经 WSL 执行，Linux/macOS 直接用 `build.sh`。脚本把模块源码复制到内核输出目录下的临时构建目录，不污染仓库；构建时以 `-fdebug-prefix-map` 重映射调试路径，并**默认剥离 DWARF 调试段**（本地调试可加 `-KeepDebug`）。

```powershell
cd kernel
.\build.ps1 -KernelSrc "<KERNEL_SRC>" -KernelOut "<KERNEL_OUT>" `
            -CfiTemplate "<TEMPLATE_KO>" -Output build\bkyksu_remote.ko
```

```bash
cd kernel
./build.sh --kernel-src "<KERNEL_SRC>" --kernel-out "<KERNEL_OUT>" \
           --cfi-template "<TEMPLATE_KO>" --output build/bkyksu_remote.ko
```

参数与环境变量等价：`BKYSU_KERNEL_SRC`、`BKYSU_KERNEL_OUT`、`BKYSU_CFI_TEMPLATE`、`BKYSU_CLANG_PREBUILTS`、`BKYSU_FAKE_CLANG`、`BKYSU_CLANG`、`BKYSU_JOBS`、`BKYSU_OUTPUT`、`BKYSU_PYTHON`、`BKYSU_MAKE`。成功输出：`BUILD_OK size=<bytes> sha256=<hex> path=<file>`。

随仓库发布的预构建模块固定为：

```text
6832e856193d5a8de5182f5b78b4d9a81d7e4399019942dc7ac1105cd2dab932  bkyksu_remote.ko
```

（同 `kernel/prebuilt/SHA256SUMS`）。该 pin 针对**随仓库发布的预构建模块**（App 内嵌的就是这一份）。从源码重新编译得到的是剥离调试段后的新二进制（实测约 198 KB），与预构建模块不是逐字节相同；如果要用自编译产物替换随包模块，必须同步更新 App 构建脚本中的固定哈希与 `tools/verify_artifacts.py` 的 pin，并重新运行 `tools/verify_artifacts.py`。失败信息：`BUILD_FAILED: <reason>`（PowerShell）或 `[build.sh] ERROR: <reason>`，退出码非零。

### Host 侧激活辅助脚本（可选）

`scripts/activate.ps1`（Windows PowerShell 7+）与 `scripts/activate.sh`（Linux/macOS）功能等价，通过已授权的 `adb` 从主机执行与 App 相同的激活链：

```powershell
# 仅校验目标并暂存载荷、核对远端 SHA-256，不加载任何东西
.\scripts\activate.ps1 -StageOnly
# 指定 adb 或目标设备（也可用环境变量 BKYSU_ADB / BKYSU_SERIAL）
.\scripts\activate.ps1 -Adb "<ADB_PATH>" -Serial "<DEVICE_SERIAL>"
```

脚本流程：等待 `adb` 在线且 `sys.boot_completed=1` 并校验产品/内核/uid/管理器 → 推送 `bkyksu_remote.ko` 与 `carrier`、`ctl`、`getprop`、`sample` 到 `/data/local/tmp/bkysu-v1` 并核对远端 SHA-256 → 启动 carrier 等待就绪标记并用 `ctl` 探测（`ks` → `slide=`）→ 经 `ctl` 依次执行 `kfd → kmodload → ksys → kgo` 并校验各步遥测 → 重启 KernelSU Manager 并要求 `su -c id` 输出 `uid=0(root)` → 运行 `ksud post-fs-data`、`services`、`boot-completed` 并打印模块列表。全程不重启设备、不写主机日志、不触碰物理分区。

退出码：`0` 成功；`1` 运行时失败；`2` 用法错误；`3` 目标校验失败；`4` 暂存/校验失败；`5` carrier 未就绪；`6` 模块加载失败；`7` root 验证失败；`8` ksud 阶段/模块列表失败。

## 安全与发布验证

### 预构建模块哈希

`kernel/prebuilt/bkyksu_remote.ko` 的 SHA-256 为
`6832e856193d5a8de5182f5b78b4d9a81d7e4399019942dc7ac1105cd2dab932`（1,488,448 字节），摘要清单见 `kernel/prebuilt/SHA256SUMS`。App 包内 `lib/arm64-v8a/libbkyone_module.so` 是同一份二进制。

随包载荷的固定哈希（`app/runtime/payloads/libbkyone_*.so` 与 `scripts/bin/` 下的同名副本字节一致；`scripts/bin/SHA256SUMS` 与 App 的 `AppConstants` 使用同一组值）：

| 载荷（App ↔ scripts/bin） | 字节数 | SHA-256 |
|---|---|---|
| `libbkyone_module.so` ↔ `bkyksu_remote.ko` | 1,488,448 | `6832e856193d5a8de5182f5b78b4d9a81d7e4399019942dc7ac1105cd2dab932` |
| `libbkyone_carrier.so` ↔ `carrier` | 3,319,636 | `30a6103826d71e8d221511de3f36da7a8c9f1cdc65254e5d5146664e3f94f593` |
| `libbkyone_ctl.so` ↔ `ctl` | 597,944 | `5aeec76dd29497361265fadcfdaf3d7fa74144eb58aa4db34da7e845aec1ed15` |
| `libbkyone_getprop.so` ↔ `getprop` | 944 | `c8164ca29d2859e5a7b10e0f27a483a9be4ffbc0320ff42b16710c8631d47511` |
| `libbkyone_sample.so` ↔ `sample` | 3,302,680 | `8aa45ac5db25c16454e015448ae056fe616b3c291fa4996e4f622c40a0544c75` |

### `tools/verify_artifacts.py`

纯 Python 3 标准库，离线运行：

```powershell
python tools\verify_artifacts.py
python tools\verify_artifacts.py --json "<REPORT_JSON>"
```

检查项：预构建模块位于 `kernel/prebuilt/bkyksu_remote.ko`；全仓库只有这一个 `.ko`；其 SHA-256 等于固定 pin；`app/runtime/payloads/` 下有且只有一个模块载荷；该载荷与预构建模块字节一致（哈希与大小相同）且等于固定 pin。全部通过才退出 0。

### `tools/gate_check.py`

零容忍发布门禁，纯 Python 3 标准库。默认扫描 `git ls-files --cached --others --exclude-standard` 列出的所有“将被提交”的文件（无提交的仓库同样适用），也可在命令行追加路径；`.git/` 不扫描。文件内容按原始字节（latin-1）及 UTF-16 视图检查，二进制载荷同样全量扫描；文件名与路径一并检查。

```powershell
# <PATTERNS_FILE> 是仓库之外的本地文件；也可通过环境变量 BKYSU_GATE_EXTRA_PATTERNS 指定
python tools\gate_check.py --extra "<PATTERNS_FILE>"
python tools\gate_check.py --extra "<PATTERNS_FILE>" --json "<REPORT_JSON>" --max-hits 60
```

检查类别（任一计数非零即 `FAIL`、退出码 1；全零 `PASS`、退出码 0）：

| 类别 | 内容 |
|---|---|
| `device-serial` | 运行期由 `--extra` 文件提供的真实设备序列号/标识字面量（`serial=` / `device=` 行）。字面量只存在于仓库外，扫描器源码不含这些值，报告只给类别与位置，不回显命中值。 |
| `internal-codename` | 内部研发代号与轮次标签（按词边界匹配；小写 `v` 编号规则区分大小写，以免误伤 C++ 运行时符号；语义版本如 `v1.0.0` 不匹配）。 |
| `private-key` | 内容中**真实的** PEM 私钥块（`BEGIN … PRIVATE KEY` 头、至少两行 base64 密钥体、`END` 尾；仅在源码里拼接 PEM 头字符串不算）与 PuTTY 私钥头；以及实际存在的私钥/密钥库文件名（`adbkey`、`.pk8`、`.keystore`、`.jks`、`.p12`、`.p8`、`.key`、`.pem`、`id_rsa` 等）与 `.signing/` 目录。`.gitignore` 里的忽略规则文本不触发。 |
| `log-artifact` | `.log`、`.png`、`.dmesg`、`.bin`、`.klog`、抓包/转储等文件；`runs/`、`evidence/`、`screenshots/`、`logcat/` 等目录；日志/截图类文件名；以及内容中成规模的 logcat threadtime 行、内核日志行或 logcat 捕获标记。编译产物 `.so` / `.ko` 不因扩展名被误报。 |
| `host-path` | 含真实用户名的绝对路径：Windows 用户目录、macOS 用户目录、Linux 用户主目录、WSL 挂载盘符下的用户目录，以及指向工程位置的固定盘符绝对路径。`user`、`username`、`name`、`<user>`、`<ANDROID_SDK>`、CI runner 等占位写法放行。`user=` / `path=` 行同样归入此类。 |
| `legacy` | 已退役的运行时/组件名称与引导名称（大小写不敏感；报告只列规则标签与位置）。 |
| `legacy-auth-symbol` | 已退役的授权序列号符号名。 |
| `extra-secret` | `--extra` 中以 `token=` 或 `re:` 提供的运行期字面量/正则命中（只报位置，不回显值）；普通无前缀的额外字面量也归入此类。 |

`--extra` 文件每行一个条目，`#` 开头为注释；`serial=<literal>`、`device=<literal>`、`user=<literal>`、`path=<literal>`、`token=<literal>`、`re:<regex>` 为可选前缀，无前缀按字面量处理。扫描器自身（`tools/gate_check.py`）因为要写规则字面量，**仅对内容规则自排除**；其文件名仍被检查，其它任何文件都完整检查。

发布前建议顺序：`python tools\verify_artifacts.py` → `python tools\gate_check.py --extra "<PATTERNS_FILE>" --json "<REPORT_JSON>"`，报告文件放在仓库之外。

### APK 签名

签名 APK 默认使用构建时自动生成的本地自签名 release key（`app/.signing/local-release.keystore`）；只有提供 `BKYSU_KEYSTORE` / `BKYSU_KEYSTORE_PASS` / `BKYSU_KEY_ALIAS` / `BKYSU_KEY_PASS`（或对应 `build.ps1` 参数）时才使用外部 keystore。无论哪种情况，该签名仅代表构建者本地身份，不构成公开信任。

## 许可

见 `LICENSE`（GPL-3.0）。使用范围与密钥处理见 `SECURITY.md`。
