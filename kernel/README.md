# BKYsu Kernel Module (v1.0.0)

Out-of-tree Linux kernel module for the BKY-W20N (Linux 5.10.43, arm64) that implements the KernelSU v3.3.2 UAPI-7 supercall interface and a policy engine for that firmware's SELinux layout. It is built as `bkyksu_remote.ko`, loaded late (after userspace has booted) through the Bootstrap Carrier, and licensed GPL-2.0.

This directory is the complete, self-contained source drop of the module: `src/`, the build scripts, the CFI compatibility tool and the verified prebuilt binary.

```
kernel/
  src/                     module sources (11 .c + 2 private headers + UAPI header + Makefile)
  tools/make_cfi_compatible.py   struct-module CFI compatibility helper
  build.sh                 bash build (Linux / macOS / WSL / Git Bash)
  build.ps1                PowerShell 7+ build (Windows host driving WSL, or native bash on Linux)
  prebuilt/bkyksu_remote.ko      prebuilt, validated module
  prebuilt/SHA256SUMS
  README.md
```

## Source layout

| File | Role |
| --- | --- |
| `ksu_bky_main.c` | Module entry/exit, supercall dispatcher on an anon-inode driver fd, `GET_INFO`, event reporting, `SET_SEPOLICY` entry, allow-list commands, feature and uid-policy commands, seccomp/escape command handlers. |
| `ksu_bky_uapi.h` | KernelSU UAPI-7 wire format: command numbers, structs, feature ids, event ids, ioctl numbers. Shared with userspace (manager/ksud). Numeric values are fixed ABI. |
| `ksu_bky_dispatch.h` | Command table / dispatch helpers shared by the entry point and policy code. |
| `ksu_bky_internal.h` | Disassembly-verified `task_struct`/`mm_struct`/`seccomp_filter` offsets for the target kernel, internal flags, prototypes and the list of target LSM/HKIP symbols the module binds to. |
| `ksu_bky_policy.c` | UID policy store: allowlist and app-profile persistence under `/data/adb/ksu/` (`~1 MiB` cap), root/umount profiles, per-UID snapshots, generation counter and event fd, manager AppID binding/tracking. |
| `ksu_bky_features.c` | Feature flags (`sucompat`, kernel umount, adb root, shell-adb-only), persisted in `/data/adb/ksu/.feature_config`; shell-`su` gating logic. |
| `ksu_bky_cred.c` | Credential transitions and symbol initialisation: root marking, SELinux context escape profiles (`system_server` default domain, `installd` worker domain, adb-root domain), seccomp disable/allow-reboot, per-task flags in reserved high bits of `task_struct.atomic_flags`, arming of existing tasks. |
| `ksu_bky_hooks.c` | Hook installation (setuid/exec/su-related paths) and safe `task_work` queueing plus nofault user-path reads used by the supercall side. |
| `ksu_bky_selinux.c` | SELinux runtime support: dynamic `lbs_cred` verification via `selinux_blob_sizes`, the private 8192-byte `selinux_policy` clone, permissive-map manipulation, SID/context helpers, and boot-stage repair of `system_file` labels and modes on `/data/adb/ksud` and its busybox. |
| `ksu_bky_selinux_hide.c` | Optional SELinux visibility filter controlled through the module parameter / feature surface. |
| `ksu_bky_sepolicy.c` | `SET_SEPOLICY` policy engine: copy-on-write type growth and the HHEE protected-store AVTAB/constraint update path (see below). |
| `ksu_bky_sulog.c` | Structured su/root-grant audit log (in-kernel log fd, grant/deny emission from the `sucompat` path). |
| `ksu_bky_umount.c` | Kernel umount module support (`KSU_FEATURE_KERNEL_UMOUNT`), setuid-time handling and ext4 sysfs nuke helper. |
| `ksu_bky_filewrap.c` | `fd` based file wrapper handed to the manager for Umount-module style operations. |
| `Makefile` | Kbuild: `obj-m := bkyksu_remote.o`, composed from the 11 objects, `ccflags-y += -Wall -Wno-unused-function`. |

## Module architecture

### Entry point and supercalls

The module registers a driver interface on an anonymous inode (`anon_inode_getfd`, `KSU_BKY_DRIVER_ANON_NAME` / `KSU_BKY_SU_DRIVER_ANON`). Userspace performs KernelSU supercalls by issuing fixed ioctls on that fd. `ksu_bky_main.c` decodes the command number and copies the fixed-size UAPI argument structs from user memory. `GET_INFO` reports `KERNEL_SU_VERSION`, UAPI version 7, `KSU_GET_INFO_FLAG_LKM | KSU_GET_INFO_FLAG_LATE_LOAD` and `KSU_GET_INFO_FLAG_MANAGER` for the manager UID. `REPORT_EVENT` orders boot stages: `POST_FS_DATA` resets, the first `SERVICES` call returns 1 (the "services started" edge) and later calls return 0. Older tools that use the compatibility ioctl block are also served (the numeric ioctl values are fixed).

### ABI pinning

The target kernel is not upstream 5.10.43: several struct offsets and vendor symbols are specific to this firmware. `ksu_bky_internal.h` pins the disassembly-verified offsets (for example `task_struct.cred` `0xa30`, `atomic_flags` `0x818`, `real_cred` `0xa28`, `mm_struct.arg_lock/start/end` `0x140/0x190/0x198`, `seccomp_filter.allow_native/prev` `0x10/0x80`) and the reserved high bits 60-63 of `atomic_flags` (KSU root, adb-root tried, no-escape, marked). The module binds directly to target-exported LSM/HKIP symbols (`security_cred_getsecid`, `security_secctx_to_secid`, `security_inode_notifysecctx`, `hkip_update_xid_root`) so that it does not depend on the core kernel's `!CONFIG_SECURITY` stubs. Do **not** change these constants, the UAPI command numbers or the ioctl values when editing the source; they are the validated ABI.

### UID policy, manager binding and features

`ksu_bky_policy.c` holds the allow-list in the in-kernel policy store and persists it to `/data/adb/ksu/.allowlist` (magic `0x7f4b5355`, version 4, 1 MiB hard cap) together with per-app root/umount profiles. The original KernelSU manager (`me.weishu.kernelsu`) is identified by package UID binding; `ksu_is_manager_current()` gates manager-only commands. Snapshots are exported through a generation counter plus an event fd so the manager can stream UID policy changes. `ksu_bky_features.c` stores the feature flags in `/data/adb/ksu/.feature_config`; `sucompat` is the flag that enables the shell-`su` compatibility path, and `shell_adb_only` restricts it to adb-installed shell callers.

### Credentials, `sucompat` and the late-load model

The module is a late-load LKM. It cannot hook early boot, so every boot-stage action that stock KernelSU performs from the kernel is re-run by userspace after the module is live. `ksud` is the late-stage helper: the host activation runs `/data/adb/ksud post-fs-data`, `services` and `boot-completed` in order and reports those events through the driver so the manager observes the same state edges it would have seen from an in-kernel module. On load, `ksu_selinux_policy_init` / `ksu_bky_repair_ksud_labels` refresh the SELinux view and repair `system_file` labels/modes for the `ksud` binary and its busybox before the stages run.

Privilege escalation is carried out in `ksu_bky_cred.c`. When the manager's `su` request or the `sucompat` path accepts a caller (root, manager, allow-listed UID, or shell-adb-only shell UID), the task is marked with `BKY_TASK_FLAG_KSU_ROOT`, seccomp mode is disabled for the task (`ksu_disable_seccomp_current`) and the credentials are rebuilt into the target root profile's SELinux context. The default root domain is `u:r:system_server:s0`; worker work uses `u:r:installd:s0`; adb-root uses its own domain. `ksu_bky_sulog.c` emits a structured grant record when the compatibility path succeeds. Because the module is late-loaded, `sucompat` does not apply to processes that started before load and were already outside the hook's reach; the host script restarts the manager after load to pick up a fresh state, and full availability is expected after a clean boot cycle with the module in place.

### SELinux clone and permissive-map layout

`ksu_bky_selinux.c` does not assume that the kernel's own `selinux_policy` is writable. At init it reads `selinux_blob_sizes.lbs_cred` (24 bytes on this target) and verifies the credential blob layout by round-tripping through the LSM helpers. It allocates a private **8192-byte clone** of the firmware's `selinux_policy` object (offsets verified: AVC state at `selinux_state+0x60`, policy pointer at `+0x68`, mutex at `+0x70`; inside the clone: sidtab at `0x00`, permissive-map node at `0x238`, high bit at `0x240`, protectable mask at `0x244`; sidtab type at `0x10`, length at `0x14`). The clone is installed at `selinux_state+0x68` after `avc_ss_reset(avc, 0)`, so SID lookups resolve types through the clone's sidtab while the policy data structures that matter stay reachable. The permissive-map object is an 11-node `ebitmap` (`11 * 384 bits = 4224 bits`) and is populated only for the nodes and bits the firmware ABI accepts.

### Policy engine: COW type growth and the HHEE constraint/AVTAB path

`ksu_bky_sepolicy.c` implements the `SET_SEPOLICY` backend for the stock KernelSU v3.3.2 wire format (command numbers 1-9: normal perms, xperms, type states, types, type attributes, attributes, transitions, type change, genfscon). The kernel writes the policy through a copy-on-write layer in **ordinary `kmalloc`/`kvmalloc` memory** while the live policy object's AVTAB data still lives in the vendor's HHEE protected pool (`selinux_pool`).

* **COW type growth.** A batch can declare up to 65,536 rules and 65,536 inserts in one 8 MiB message. New primary types and attributes are added for real: the engine grows the `p_types` symbol table in steps of 64 (`BKY_SP_TYPE_GROW`), the name-to-value array and `type_datum` pointer arrays, the per-type attribute `ebitmap`s and each role's type bitmap, tracking up to 8192 grown types. It never aliases an existing type; every new type gets its own value, name and attribute bits. Constraints are patched too: `class_datum.constraints` nodes carry `CEXPR_NAMES` (expr type 5) bitmaps that are static snapshots of the type set; the engine rewrites those name bitmaps so a constraint that referenced a grown type keeps evaluating correctly.
* **HHEE protected-store transaction.** The live `policydb` is the `kmalloc` `selinux_policy` clone, but its embedded `te_avtab.htable` still points at the firmware's protected table. Bucket-head updates and edits to existing nodes therefore go through the vendor HHEE protected-store interface in two halves: `RO_MOD_UNREGISTER` (handler `0xC6001032`) obtains EL1-writable PTEs for the page, the store is performed, `RO_MOD_REGISTER` (`0xC6001033`) restores read-only and the write is read back for verification. The protected pool's per-entry stride and the `selinux_pool` base delta are folded into the address arithmetic (`BKY_SP_CHANGE_PRMEM_DELTA`, `BKY_SP_SELINUX_POOL_DELTA`).
* **AVTAB updates.** Existing `AVTAB_ALLOWED` nodes (`0x0001`, 24-byte node) are widened in place. Missing nodes are allocated from the vendor pool and inserted into the target's sorted hash chains using the same Murmur3-style 48-bit tuple mix as `avtab_hash()`; the engine verifies the chain insertion and updates `te_avtab.nel` both in the clone (plain store) and in the original policy object (protected store) so a fallback lookup path stays consistent.

Because the engine writes only live kernel memory of the running boot, the changes last exactly one boot cycle. Nothing is written to any physical partition by the module.

## Prebuilt module

`prebuilt/bkyksu_remote.ko` is the validated binary shipped for the target, built from exactly this source tree (before the debug strings were removed in place for release; the binary is the cleaned artifact).

| | |
| --- | --- |
| size | 1,488,448 bytes |
| SHA-256 | `6832e856193d5a8de5182f5b78b4d9a81d7e4399019942dc7ac1105cd2dab932` |
| ELF | AArch64 `ET_REL` relocatable, `vermagic` `5.10.43 SMP preempt mod_unload modversions aarch64`, `.gnu.linkonce.this_module` `sh_size` `0x380` |
| modinfo | `license=GPL`, `author=BKY-W20N KernelSU full UAPI-7 port`, `version=3.0`, `name=bkyksu_remote`, parameters `allow_shell:bool`, `permissive_mode:uint` |

Verify with:

```sh
cd kernel/prebuilt && sha256sum -c SHA256SUMS
```

## Building from source

A rebuild is only meaningful against the **matching vendor kernel tree**. The Linux 5.10.43 source is not part of this repository.

Required external inputs:

1. **Kernel source tree** - the BKY-W20N vendor Linux 5.10.43 aarch64 source, with the Huawei/HMS additions the module includes (`<platform_include/see/prmem.h>` etc.). Stock mainline 5.10.43 will not compile this module.
2. **Kernel output directory** - a prepared build directory of that tree containing `.config` (and ideally `Module.symvers`; without it modpost warns and skips unresolved-symbol checks, which is acceptable only for ABI experiments, not for a production image).
3. **Cross toolchain** - clang (tested with 18.x) plus AArch64 GNU binutils (`aarch64-linux-gnu-objcopy`, `ld.lld`) and the fake-clang/prebuilts layout expected by the vendor kernel build (`PATH` with `clang`, `llvm-*` symlinks; optional `CLANG_PREBUILTS_PATH`).
4. **CFI template `.ko`** - a reference module accepted by the target kernel. The target kernel validates `struct module` layout through CFI; a normally compiled module has `.gnu.linkonce.this_module` size `0x3c0` while the kernel-built module uses `0x380`. The helper re-layouts the compiled module against the template. Without a template the script copies the raw compiled module, which is fine for compile checks but is **not** expected to load on a CFI-enabled target.
5. **Python 3 with `pyelftools`** for the CFI helper.

### `build.sh` (bash - Linux, macOS, WSL, Git Bash)

```sh
kernel/build.sh \
  --kernel-src   /path/to/linux-5.10.43-vendor-src \
  --kernel-out   /path/to/kernel-build-out \
  --prebuilts    /path/to/clang-prebuilts \
  --fake-clang   /path/to/fake-clang \
  --clang        /usr/bin/clang \
  --jobs         8 \
  --cfi-template /path/to/reference.ko \
  --output       ./kernel/build/bkyksu_remote.ko
```

### `build.ps1` (PowerShell 7+ - Windows host driving WSL, or Linux host using bash)

```powershell
./kernel/build.ps1 `
  -KernelSrc   /path/to/linux-5.10.43-vendor-src `
  -KernelOut   /path/to/kernel-build-out `
  -Prebuilts   /path/to/clang-prebuilts `
  -FakeClang   /path/to/fake-clang `
  -Clang       /usr/bin/clang `
  -Jobs        8 `
  -CfiTemplate C:\path\to\reference.ko `
  -Output      .\kernel\build\bkyksu_remote.ko
```

On Windows the kernel build itself runs in WSL (`wsl.exe`); `KernelSrc`, `KernelOut`, `Prebuilts` and `FakeClang` may be Linux paths (`/path/to/...`) or Windows paths (converted with `wslpath`). The helper and output hashing run with the host Python (`-Python`, default `python`).

### Parameters

| `build.sh` | `build.ps1` | Environment | Meaning |
| --- | --- | --- | --- |
| `--kernel-src` | `-KernelSrc` | `BKYSU_KERNEL_SRC` | kernel source tree (required) |
| `--kernel-out` | `-KernelOut` | `BKYSU_KERNEL_OUT` | kernel output dir with `.config` (required) |
| `--cfi-template` | `-CfiTemplate` | `BKYSU_CFI_TEMPLATE` | reference `.ko`; omit to keep the raw module |
| `--prebuilts` | `-Prebuilts` | `BKYSU_CLANG_PREBUILTS` | compiler prebuilts dir (`CLANG_PREBUILTS_PATH`) |
| `--fake-clang` | `-FakeClang` | `BKYSU_FAKE_CLANG` | dir whose `bin/` holds tool symlinks, prepended to `PATH` |
| `--clang` | `-Clang` | `BKYSU_CLANG` | compiler for `CC=` (default `clang`) |
| `--jobs` | `-Jobs` | `BKYSU_JOBS` | parallel jobs |
| `--output` | `-Output` | `BKYSU_OUTPUT` | final `.ko` (default `kernel/build/bkyksu_remote.ko`) |
| `--python` | `-Python` | `BKYSU_PYTHON` | Python with `pyelftools` (default `python3` / `python`) |
| `--make` | `-Make` | `BKYSU_MAKE` | `make` executable |
| `--keep-debug` | `-KeepDebug` | - | keep DWARF sections (default: strip with `objcopy --strip-debug`) |
| `--help` / `-h` | `-Help` | - | usage |

### What the scripts do

1. Create a scratch copy of `src/` inside the kernel output directory (`<kernel-out>/bkysu-module-build`, recreated fresh each time) so the repository tree is never polluted.
2. Run:

   ```sh
   make -C "$KERNEL_SRC" O="$KERNEL_OUT" ARCH=arm64 \
        CC="$CLANG" CLANG_TRIPLE=aarch64-linux-gnu- CROSS_COMPILE=aarch64-linux-gnu- \
        M="$KERNEL_OUT/bkysu-module-build" modules
   ```

   with `CLANG_PREBUILTS_PATH` exported and the fake-clang `bin/` first on `PATH`, and with `KCFLAGS` remapping debug paths (`-fdebug-prefix-map`) so build machines' directory names do not leak into DWARF.
3. Strip debug sections from the built module (unless `--keep-debug`).
4. If a CFI template was given, run `tools/make_cfi_compatible.py <built.ko> <template.ko> <out.ko> bkyksu_remote`; otherwise copy the raw module to the output path.
5. Validate the inputs up front (kernel source `Makefile`, output `.config`, tools on `PATH`, template/helper presence) and finish with a machine-readable line:

   ```
   BUILD_OK size=<bytes> sha256=<hex> path=<file>
   ```

Failures print `BUILD_FAILED: <reason>` (PowerShell) or `[build.sh] ERROR: <reason>` and exit non-zero.

### CFI helper

`tools/make_cfi_compatible.py <built.ko> <template.ko> <out.ko> <module_name>`:

* asserts the template's `.gnu.linkonce.this_module` section is `0x380` bytes and the compiled module's is `0x3c0` bytes;
* copies the template section into the built module's `.gnu.linkonce.this_module` slot, zero-filling the remainder, rewrites the section header `sh_size` to `0x380`, patches the relative relocation offsets in `.rela.gnu.linkonce.this_module` and the `__this_module` symbol size, and sets `module.name` to `<module_name>` while keeping it NUL-terminated.

It refuses anything other than the expected size pair, so a wrong template fails loudly instead of producing a malformed module.

### Rebuild verification performed for this release

The build scripts were exercised on the release workstation against a vendor 5.10.43 kernel tree with the runtime paths passed explicitly (no paths are stored in the scripts):

* `build.sh` (raw module): `BUILD_OK size=198616 sha256=08b9a553b26fc6c16462b894a4799412cd0b5d414fc2921054bb4facbbab4b3d`
* `build.ps1` (same tree, with the CFI template): `BUILD_OK size=198616 sha256=249747c8c95eb4f91a46d3e4dd0f311486aed68fc3a81202c2c6f83a57281004`
* ELF check of the converted module: AArch64 `ET_REL`, `.gnu.linkonce.this_module` `sh_size` `0x380`, `name=bkyksu_remote`, modinfo `author=BKYsu v1.0.0`, `description=BKYsu v1.0.0 kernel module for BKY-W20N (Linux 5.10.43, UAPI 7)`, `version=1.0.0`, `vermagic=5.10.43 SMP preempt mod_unload modversions aarch64`.
* The freshly built module is **not** bit-identical to `prebuilt/bkyksu_remote.ko`: the prebuilt carries debug information (1,488,448 bytes vs the stripped 198,616-byte rebuild) and records a different `srcversion`. The prebuilt remains the shipped, device-validated artifact; the rebuild only proves the sanitized tree still compiles and converts cleanly. No rebuilt module was loaded during release engineering.

## Verification and safety notes

* **Target only.** The offsets, symbol bindings, HHEE handler ids and CFI template shape in this module are specific to the BKY-W20N firmware with Linux 5.10.43. Do not load it on any other kernel or firmware.
* **One boot cycle only.** Everything the module and its policy engine change (clone policy, grown SELinux types, AVTAB edits, in-memory labels) lives in RAM and resets at reboot. Nothing is written to physical partitions by the module or its helper; the only persistent artifacts are the ordinary `/data/adb/ksu/` policy files and the staged payloads under `/data/local/tmp/`.
* **Load late, never `rmmod` manually.** The module is loaded after boot by the Bootstrap Carrier and expects to stay resident. It has no safe unload path on this target; do not run `rmmod bkyksu_remote` or force-remove it. If an activation fails before the module is loaded, reboot the device (fresh boot) and retry; if it fails after, reboot to return to a clean state.
* **No logs in the tree.** Host-side and device-side logs, screenshots and evidence dumps belong outside this directory and are not part of the release.
* **ABI is frozen.** Editing comments or names is safe; changing a numeric constant in `ksu_bky_uapi.h`, `ksu_bky_internal.h` or the ioctl block changes the validated ABI.
