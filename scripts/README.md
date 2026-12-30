# BKYsu Host-Side Activation Scripts (v1.0.0)

Optional, self-contained wrappers that take a freshly booted BKY-W20N from a clean state to a loaded `bkyksu_remote.ko` with verified uid-0 root and the `ksud` boot stages completed. They are deliberately small and readable: every step is a plain `adb` call, every check is explicit, and no evidence is collected.

| File | Purpose |
| --- | --- |
| `activate.sh` | Primary implementation. Bash 3.2+/4+; Linux, macOS, WSL and Git Bash. |
| `activate.ps1` | PowerShell 7+ port with the same checks, exit codes and messages (Windows host; also runs on PowerShell 7 on Unix). |
| `bin/` | Payloads staged to the device and their hashes. |
| `bin/SHA256SUMS` | SHA-256 of `carrier`, `ctl`, `getprop`, `sample`. |

## Requirements

* `adb` available as `--adb <path>`, `$BKYSU_ADB`, or `adb` on `PATH`.
* USB debugging enabled and the host key authorized: `adb devices -l` must show the target in the `device` state.
* A single connected device, or `--serial <id>` / `$BKYSU_SERIAL` when more than one is attached. **No serial is hard-coded.**
* Target: BKY-W20N (product `BKY-W20N`, model `BKY-W20N` or `BKY-W20`), `uname -r` starting with `5.10.43`, adbd shell uid 2000 at start, Android boot completed (`sys.boot_completed=1`), and the original KernelSU manager package `me.weishu.kernelsu` installed.
* For anything beyond `--stage-only`: a fresh boot (the carrier is loaded late in the boot cycle and expects a clean state).
* On Windows: PowerShell 7+ (`pwsh`). On macOS/Linux: `bash`, plus one of `sha256sum`, `shasum`, `openssl` or `python3` for local hashing.

Other firmware, other kernel releases, modified managers, or devices without the manager installed are **not supported**.

## Usage

```sh
# 1. Only validate the target, push the five files and verify remote hashes. Loads nothing.
./scripts/activate.sh --stage-only

# 2. Full activation using the single connected device.
./scripts/activate.sh

# 3. Pick the device explicitly when several are attached, or override adb.
./scripts/activate.sh --adb /path/to/adb --serial <id>
BKYSU_ADB=/path/to/adb ./scripts/activate.sh
```

```powershell
pwsh -File scripts/activate.ps1 -StageOnly
pwsh -File scripts/activate.ps1
pwsh -File scripts/activate.ps1 -Adb C:\path\to\adb.exe -Serial <id>
```

### Options

| `activate.sh` | `activate.ps1` | Environment | Meaning |
| --- | --- | --- | --- |
| `--adb <path>` | `-Adb` | `BKYSU_ADB` | adb executable (default `adb`) |
| `--serial <id>` | `-Serial` | `BKYSU_SERIAL` | target device; if unset, exactly one connected device is auto-selected, several are listed with a request to pass `--serial`, none is an error |
| `--stage-only` | `-StageOnly` | - | validate target, push and hash-verify payloads, then exit 0 without loading |
| `--help`, `-h` | `-Help` | - | usage |
| - | - | `BKYSU_CARRIER_ATTEMPTS` | carrier start attempts per run (default 8) |
| - | - | `BKYSU_CARRIER_ATTEMPT_TIMEOUT` | seconds to wait for one attempt's ready marker (default 95) |
| - | - | `BKYSU_CARRIER_TOTAL_TIMEOUT` | total seconds for the carrier phase (default 540) |

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success (`ACTIVATION OK` or `STAGE ONLY OK` for `--stage-only`) |
| 1 | runtime failure (adb missing, device state, unexpected tool error) |
| 2 | usage error (unknown option, invalid environment value) |
| 3 | target validation failed (offline, wrong kernel/product/model/uid, manager not installed) |
| 4 | staging or hash verification failed (local `SHA256SUMS`, push, stale object, path collision) |
| 5 | carrier did not become ready (manager not running, no ready marker, probe failed) |
| 6 | module load failed (`kfd`, `kmodload`, `ksys` or `kgo` telemetry check) |
| 7 | `su -c id` did not report `uid=0(root)` |
| 8 | `ksud` stage failed or did not report its exit code |

## What the scripts do

1. **Local integrity.** Check that the five payloads exist and match `kernel/prebuilt/SHA256SUMS` and `bin/SHA256SUMS`.
2. **Device selection.** With no `--serial`/`BKYSU_SERIAL`: exactly one online device is auto-selected; several are listed and the script exits 3 asking for `--serial`; none exits 3. An explicit serial is accepted only if `adb get-state` reports `device`.
3. **Target validation.** Wait for adb online, then `sys.boot_completed=1`. Require `id` to report `uid=2000(shell)` and not `uid=0(`; `uname -r` starting `5.10.43`; `ro.product.name` or `ro.product.device` equal to `BKY-W20N`; `ro.product.model` equal to `BKY-W20N` or `BKY-W20`; `pm path me.weishu.kernelsu` containing `package:`.
4. **Staging.** Create `/data/local/tmp/bkysu-v1/bin`, push `bkyksu_remote.ko` plus `carrier`, `ctl`, `getprop`, `sample` (mode 644 for the module, 755 for the tools), then run `sha256sum` on the device for all five remote paths and compare every hash with the local file. A pre-existing path that is not a directory is reported as an error (code 4) - the scripts never delete an unknown object to make room.
5. **Bootstrap.** Confirm the manager is running (start `me.weishu.kernelsu/.ui.MainActivity` if not). Start the carrier in `/data/local/tmp/bkysu-v1` with `PATH=/data/local/tmp/bkysu-v1/bin:/system/bin`, logging to `activate.log` on the device. Poll the log; if it prints `SLOT=<n>` the script relaunches with `SLOT=<n>` exported; if it prints `[BKYPROXY] ready domain=` the script waits 0.4 s and probes `exec-out bin/ctl -c ks`, which must answer with `slide=0x...`.
6. **Module load over `ctl`.** Strict, telemetry-checked sequence:
   * `kfd <module>` - require `kfd-open-rc=0x...` and that value interpreted as an unsigned 64-bit hex integer is `< 2^63` (the KernelSU fd/errno convention);
   * `kmodload <module>` - reject the known failure strings (`stage open/task failed`, `no vendor_file SID`, `post-switch open rc=`, `SID allocation failed`); require `switched-retained-fd=`, `calling finit fd=` and `raw-switch-rc=0x0000000000000000`;
   * `ksys` - require `ksys-raw-rc=0x... ksid=0x...` with both non-zero and the raw return `< 2^63`;
   * if the manager is no longer running, bring it back;
   * `kgo` - require `finit fd=0x... rc=0x...` with a zero return code.
7. **Root and late-stage boot.** Force-stop and restart the manager, then up to eight times run `su -c 'id; cat /proc/self/attr/current'` until `uid=0(root)` is observed. Run, in order, `su -c 'timeout <lim> /data/adb/ksud <stage> > <log> 2>&1; echo rc=$? >> <log>'` for `post-fs-data`, `services` and `boot-completed` (limits 50/35/35 s, device-side logs under `/data/local/tmp/bkysu-v1/ksud_*.log`), read the last `rc=` line and require `rc=0`. Finally run `su -c '/data/adb/ksud module list'` and print the reported module ids (or `(none reported)`).

The script never reboots the device. If the carrier does not become ready, reboot manually (fresh boot) and retry.

## Payloads

| Staged file | Source in repo | Size (bytes) | SHA-256 |
| --- | --- | --- | --- |
| `bkyksu_remote.ko` | `kernel/prebuilt/bkyksu_remote.ko` | 1,488,448 | `6832e856193d5a8de5182f5b78b4d9a81d7e4399019942dc7ac1105cd2dab932` |
| `carrier` | `scripts/bin/carrier` | 3,319,636 | `c72d0e518bc41c435b35725c03edd58cdf02e5833619d038d834fb151aa35131` |
| `ctl` | `scripts/bin/ctl` | 597,944 | `5aeec76dd29497361265fadcfdaf3d7fa74144eb58aa4db34da7e845aec1ed15` |
| `getprop` | `scripts/bin/getprop` | 944 | `c8164ca29d2859e5a7b10e0f27a483a9be4ffbc0320ff42b16710c8631d47511` |
| `sample` | `scripts/bin/sample` | 3,302,680 | `8aa45ac5db25c16454e015448ae056fe616b3c291fa4996e4f622c40a0544c75` |

All four tools are static AArch64 ELF executables. `carrier` is the Bootstrap Carrier: it retains the module fd for the late `finit_module` call and serves the control socket used by `ctl`. `ctl` is the control client for the `kfd` / `kmodload` / `ksys` / `kgo` / `ks` commands. `getprop` is a static getprop shim placed on the carrier's `PATH`; `sample` is an auxiliary AArch64 helper staged with the carrier for its runtime initialisation. The host script does not execute `ctl` interactively or inspect device UI state.

### About the module (`bkyksu_remote.ko`)

`bkyksu_remote.ko` is a late-load kernel module exposing the KernelSU v3.3.2 UAPI-7 supercall interface on BKY-W20N (Linux 5.10.43). What it actually does, in plain terms:

* **sucompat** - the shell `su` compatibility path: allow-listed callers (or the manager, or root) get a root credential transition with a root-profile SELinux context, seccomp disabled for the task, and an audit record in the kernel su log; `shell_adb_only` can restrict it to adb shell callers.
* **ksud late-stage helper** - because the module is loaded after the boot stages have already run, userspace re-runs `/data/adb/ksud post-fs-data`, `services` and `boot-completed` after load and reports those events to the driver; the init code also repairs the `system_file` label/mode on the `ksud` binary and its busybox.
* **8192-byte `clone_policy`** - a private copy of the firmware's `selinux_policy` object (8192 bytes) installed at `selinux_state+0x68` after an `avc_ss_reset`, carrying the permissive map and sidtab lookups for this firmware ABI.
* **COW SELinux type growth** - `SET_SEPOLICY` batches can create genuine primary types and attributes: the engine grows the `p_types` symbol table and per-type attribute/role bitmaps in ordinary `kmalloc`/`kvmalloc` memory in steps of 64 (up to 8192 tracked types), and rewrites constraint name bitmaps that referenced the grown types, without reusing or aliasing an existing type.
* **HHEE constraint/AVTAB engine** - the live AVTAB still sits in the vendor protected pool; the engine widens existing `AVTAB_ALLOWED` nodes in place and inserts new ones into the sorted hash chains through the vendor's HHEE protected-store transaction (`RO_MOD_UNREGISTER` -> store -> `RO_MOD_REGISTER` -> read-back), updating `te_avtab.nel` in both the clone and the original policy object.

Caveats to be clear about:

* The prebuilt module is a binary-only artifact of the validated build; its source is under `kernel/src/` and the rebuild procedure is in `kernel/README.md`. A module rebuilt from that source is **not** bit-identical to the prebuilt and was **not** device-validated for this release.
* It works only on the BKY-W20N firmware with Linux 5.10.43 and only when loaded late through the carrier after a fresh boot. The effects are in-memory for one boot cycle: a reboot returns the device to its original SELinux state. The module does not write to physical partitions.
* It deliberately changes SELinux policy enforcement and credential state at runtime; that weakens the device's security posture while loaded. Use it only on devices you own or are explicitly authorised to test, and never on any other firmware.
* The `finit`-time module load, `su` check and `ksud` stages are device-state dependent; the script reports a concrete exit code for each failure instead of retrying blindly.

## Boundaries

* Scope is limited to the target firmware above; no other firmware, kernel version or manager variant is claimed to work.
* The scripts do not unlock bootloaders, flash images, change physical partitions, install the manager APK, or persist root across reboots.
* No screenshots, no UI automation, no host-side log or evidence files are produced. Device-side logs are only the transient `/data/local/tmp/bkysu-v1/activate.log` and `/data/local/tmp/bkysu-v1/ksud_*.log` used for status polling.
* Do not `rmmod` the module manually. After a failed attempt, reboot to a fresh boot and retry.
