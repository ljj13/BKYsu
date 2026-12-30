#!/usr/bin/env bash
# BKYsu v1.0.0 host-side activation helper for the BKY-W20N fixture.
#
# Optional companion to kernel/README.md: stages the prebuilt module and the
# Bootstrap Carrier / ctl binaries, loads the module through the carrier
# protocol, then verifies root and runs the ksud boot stages. Read-only with
# respect to physical partitions; requires an already unlocked, authorized
# adb device in a fresh booted state. See scripts/README.md.
#
# Exit codes: 0 ok, 1 runtime failure, 2 usage, 3 target validation,
#             4 staging/verification, 5 carrier not ready, 6 module load,
#             7 root verification, 8 ksud stage / module list.
set -euo pipefail
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
MODULE_LOCAL="$REPO_DIR/kernel/prebuilt/bkyksu_remote.ko"
BIN_DIR="$SCRIPT_DIR/bin"

REMOTE_ROOT="/data/local/tmp/bkysu-v1"
REMOTE_BIN="$REMOTE_ROOT/bin"
MODULE_REMOTE="$REMOTE_ROOT/bkyksu_remote.ko"
MANAGER_PACKAGE="me.weishu.kernelsu"
MANAGER_ACTIVITY="me.weishu.kernelsu/.ui.MainActivity"
BINARIES="carrier ctl getprop sample"

ADB="${BKYSU_ADB:-adb}"
SERIAL="${BKYSU_SERIAL:-}"
STAGE_ONLY=0
ATTEMPTS="${BKYSU_CARRIER_ATTEMPTS:-8}"
ATTEMPT_TIMEOUT="${BKYSU_CARRIER_ATTEMPT_TIMEOUT:-95}"
TOTAL_TIMEOUT="${BKYSU_CARRIER_TOTAL_TIMEOUT:-540}"

say() { printf '[bkysu] %s\n' "$*"; }
err() { printf '[bkysu] ERROR: %s\n' "$*" >&2; }
die() { err "$*"; exit "${2:-1}"; }

usage() {
    cat <<'EOF'
BKYsu v1.0.0 host-side activation helper (optional)

Usage:
  scripts/activate.sh [options]

Options:
  --adb <path>      adb executable (default: $BKYSU_ADB, then adb on PATH)
  --serial <id>     target device (default: $BKYSU_SERIAL; if unset, the single
                    connected device is auto-selected, multiple devices are listed)
  --stage-only      validate the target, push and hash-verify the payloads under
                    /data/local/tmp/bkysu-v1, then exit without loading anything
  -h, --help        show this help

Environment:
  BKYSU_ADB, BKYSU_SERIAL,
  BKYSU_CARRIER_ATTEMPTS (default 8), BKYSU_CARRIER_ATTEMPT_TIMEOUT (seconds, 95),
  BKYSU_CARRIER_TOTAL_TIMEOUT (seconds, 540)

What it does:
  1. waits for adb online + sys.boot_completed=1, validates product/kernel/uid/manager
  2. pushes bkyksu_remote.ko + carrier ctl getprop sample, verifies remote sha256
  3. starts the carrier, waits for its ready marker and probes ctl ("ks" -> slide=)
  4. kfd -> kmodload -> ksys -> kgo over ctl, validating each step's telemetry
  5. restarts the KernelSU manager, requires `su -c id` to report uid=0(root)
  6. runs ksud post-fs-data, services, boot-completed; prints the module list

Notes:
  - Target firmware: BKY-W20N / BKY-W20, kernel 5.10.43, original KernelSU
    manager package me.weishu.kernelsu installed. Other firmware is not supported.
  - adb must be authorized (USB debugging enabled); no serial is hard-coded.
  - One boot cycle per activation; the script never reboots, never touches
    physical partitions, never writes logs to disk and never captures screens.
  - If the carrier does not become ready, reboot the device manually and retry.

Exit codes: 0 ok, 1 runtime, 2 usage, 3 target validation, 4 staging/hash,
            5 carrier not ready, 6 module load, 7 root/su, 8 ksud stages.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --adb) [ $# -ge 2 ] || die "--adb requires a value" 2; ADB="$2"; shift 2 ;;
        --adb=*) ADB="${1#*=}"; shift ;;
        --serial) [ $# -ge 2 ] || die "--serial requires a value" 2; SERIAL="$2"; shift 2 ;;
        --serial=*) SERIAL="${1#*=}"; shift ;;
        --stage-only) STAGE_ONLY=1; shift ;;
        *) die "unknown option: $1 (try --help)" 2 ;;
    esac
done

case "$ATTEMPTS" in ''|*[!0-9]*) die "BKYSU_CARRIER_ATTEMPTS must be a positive integer" 2 ;; esac
case "$ATTEMPT_TIMEOUT" in ''|*[!0-9]*) die "BKYSU_CARRIER_ATTEMPT_TIMEOUT must be seconds" 2 ;; esac
case "$TOTAL_TIMEOUT" in ''|*[!0-9]*) die "BKYSU_CARRIER_TOTAL_TIMEOUT must be seconds" 2 ;; esac
[ "$ATTEMPTS" -gt 0 ] || die "BKYSU_CARRIER_ATTEMPTS must be a positive integer" 2

# ---------------------------------------------------------------- adb plumbing
if ! command -v "$ADB" >/dev/null 2>&1 && [ ! -x "$ADB" ]; then
    die "adb executable not found: $ADB (use --adb or BKYSU_ADB)" 1
fi

adb_dev() { "$ADB" -s "$SERIAL" "$@"; }

sh_out() { adb_dev shell "$1" 2>/dev/null | tr -d '\r' || true; }

# When this script runs inside WSL but adb is a Windows adb.exe, local push
# sources must be handed over as Windows paths.
host_path_for_adb() {
    case "${ADB##*/}" in
        *.exe|*.EXE)
            if command -v wslpath >/dev/null 2>&1; then
                wslpath -w "$1"
                return
            fi
            ;;
    esac
    printf '%s\n' "$1"
}

exec_out() { adb_dev exec-out "$@" 2>/dev/null | tr -d '\r' || true; }

now() { date +%s; }

select_serial() {
    if [ -n "$SERIAL" ]; then
        st="$(adb_dev get-state 2>/dev/null | tr -d '\r' || true)"
        [ "$st" = "device" ] || die "device selected by --serial/BKYSU_SERIAL is not in 'device' state (state: ${st:-unknown}); authorize USB debugging or reconnect" 3
        return 0
    fi
    online="$(adb devices 2>/dev/null | awk 'NR>1 && $2=="device" {print $1}' || true)"
    count=0
    only=""
    for d in $online; do count=$((count + 1)); only="$d"; done
    if [ "$count" -eq 0 ]; then
        err "no adb device in 'device' state (check USB debugging authorization):"
        "$ADB" devices -l 2>/dev/null >&2 || true
        exit 3
    fi
    if [ "$count" -eq 1 ]; then
        SERIAL="$only"
        say "auto-selected the single connected adb device"
        return 0
    fi
    err "multiple adb devices are connected; re-run with --serial <id> (or set BKYSU_SERIAL):"
    "$ADB" devices -l 2>/dev/null >&2 || true
    exit 3
}

wait_online() {
    local deadline=$(( $(now) + $1 ))
    while [ "$(now)" -lt "$deadline" ]; do
        local st
        st="$("$ADB" -s "$SERIAL" get-state 2>/dev/null | tr -d '\r' || true)"
        if [ "$st" = "device" ]; then
            local ident
            ident="$(sh_out 'id')"
            case "$ident" in *"uid="*) return 0 ;; esac
        fi
        sleep 1
    done
    return 1
}

wait_boot_completed() {
    local deadline=$(( $(now) + $1 ))
    while [ "$(now)" -lt "$deadline" ]; do
        local st bc
        st="$("$ADB" -s "$SERIAL" get-state 2>/dev/null | tr -d '\r' || true)"
        bc="$(sh_out 'getprop sys.boot_completed')"
        if [ "$st" = "device" ] && [ "$bc" = "1" ]; then return 0; fi
        sleep 1
    done
    return 1
}

# ---------------------------------------------------------------- local payload checks
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 "$1" | sed 's/^.*= //'
    elif command -v python3 >/dev/null 2>&1; then python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
    else echo "sha256 tool not found" >&2; return 1; fi
}

verify_local_payloads() {
    [ -f "$MODULE_LOCAL" ] || die "prebuilt module not found: $MODULE_LOCAL" 4
    local f
    for f in $BINARIES; do [ -f "$BIN_DIR/$f" ] || die "payload not found: $BIN_DIR/$f" 4; done
    [ -f "$BIN_DIR/SHA256SUMS" ] || die "missing $BIN_DIR/SHA256SUMS" 4
    [ -f "$(dirname "$MODULE_LOCAL")/SHA256SUMS" ] || die "missing prebuilt SHA256SUMS" 4
    # Verify every local payload against its recorded SHA256SUMS entry.
    local dir name want got
    for spec in "$BIN_DIR|carrier" "$BIN_DIR|ctl" "$BIN_DIR|getprop" "$BIN_DIR|sample" "$(dirname "$MODULE_LOCAL")|bkyksu_remote.ko"; do
        dir="${spec%%|*}"; name="${spec##*|}"
        want="$(awk -v n="$name" '$2==n {print $1}' "$dir/SHA256SUMS" | head -n 1)"
        [ -n "$want" ] || die "no SHA256SUMS entry for $name in $dir" 4
        got="$(sha256_of "$dir/$name")" || die "cannot hash $dir/$name" 4
        [ "$got" = "$want" ] || die "local payload hash mismatch for $name (expected $want, got $got)" 4
    done
    say "local payload hashes match SHA256SUMS"
}

# ---------------------------------------------------------------- target validation
validate_target() {
    wait_online 90 || die "device is not online/authorized" 3
    wait_boot_completed 150 || die "adbd is online but Android has not completed booting (sys.boot_completed != 1)" 3
    local ident kernel model pname pdev pkg
    ident="$(sh_out 'id')"
    kernel="$(sh_out 'uname -r')"
    model="$(sh_out 'getprop ro.product.model')"
    pname="$(sh_out 'getprop ro.product.name')"
    pdev="$(sh_out 'getprop ro.product.device')"
    say "target online: kernel=$kernel model=$model product=$pname device=$pdev"
    case "$ident" in
        *"uid=2000(shell)"*) ;;
        *) die "expected uid 2000 shell, got: $ident" 3 ;;
    esac
    case "$ident" in *"uid=0("*) die "adbd shell already runs as uid 0; expected fresh-boot uid 2000 shell" 3 ;; esac
    case "$kernel" in
        5.10.43*) ;;
        *) die "unsupported kernel release: $kernel (expected 5.10.43)" 3 ;;
    esac
    if [ "$pname" != "BKY-W20N" ] && [ "$pdev" != "BKY-W20N" ]; then
        die "unsupported product: ro.product.name=$pname ro.product.device=$pdev (expected BKY-W20N)" 3
    fi
    case "$model" in
        BKY-W20|BKY-W20N) ;;
        *) die "unsupported model: ro.product.model=$model (expected BKY-W20 or BKY-W20N)" 3 ;;
    esac
    pkg="$(sh_out "pm path $MANAGER_PACKAGE")"
    case "$pkg" in
        *"package:"*) ;;
        *) die "original KernelSU manager package $MANAGER_PACKAGE is not installed ($pkg)" 3 ;;
    esac
    say "kernel, product and original KernelSU manager package match the validated target"
}

# ---------------------------------------------------------------- staging
stage_payloads() {
    say "staging payloads under $REMOTE_ROOT"
    sh_out "mkdir -p $REMOTE_BIN" >/dev/null
    # Never remove a pre-existing path here: refuse a collision instead of clobbering it.
    [ "$(sh_out "test -d $REMOTE_BIN && echo ok")" = "ok" ] || die "remote staging path $REMOTE_ROOT exists but is not a directory (or could not be created); remove the conflicting file or use a clean device" 4
    adb_dev push "$(host_path_for_adb "$MODULE_LOCAL")" "$MODULE_REMOTE" >/dev/null 2>&1 || die "adb push failed for bkyksu_remote.ko" 4
    local f
    for f in $BINARIES; do
        adb_dev push "$(host_path_for_adb "$BIN_DIR/$f")" "$REMOTE_BIN/$f" >/dev/null 2>&1 || die "adb push failed for $f" 4
    done
    # Carrier requires its helpers to resolve ahead of /system/bin on PATH.
    sh_out "chmod 644 $MODULE_REMOTE && chmod 755 $REMOTE_BIN/carrier $REMOTE_BIN/ctl $REMOTE_BIN/getprop $REMOTE_BIN/sample" >/dev/null
    local remote_list="$MODULE_REMOTE $REMOTE_BIN/carrier $REMOTE_BIN/ctl $REMOTE_BIN/getprop $REMOTE_BIN/sample"
    local out
    out="$(sh_out "sha256sum $remote_list")"
    [ -n "$out" ] || die "remote sha256sum produced no output" 4
    local pair path hash name local
    while IFS= read -r pair; do
        [ -n "$pair" ] || continue
        hash="${pair%% *}"; path="${pair#* }"; path="${path#\*}"; name="${path##*/}"
        case "$path" in
            "$MODULE_REMOTE") local="$MODULE_LOCAL" ;;
            "$REMOTE_BIN"/*) local="$BIN_DIR/$name" ;;
            *) continue ;;
        esac
        [ -f "$local" ] || die "unexpected remote file in sha256sum output: $path" 4
        [ "${#hash}" -eq 64 ] || continue   # skip non-hash lines such as errors
        local want
        want="$(sha256_of "$local")"
        [ "$hash" = "$want" ] || die "remote hash mismatch for $path (remote $hash, local $want)" 4
        case "$path" in
            "$MODULE_REMOTE") ;;
            *) : ;;
        esac
    done <<< "$out"
    # Every expected file must have been reported.
    for spec in "$MODULE_REMOTE|bkyksu_remote.ko" "$REMOTE_BIN/carrier|carrier" "$REMOTE_BIN/ctl|ctl" "$REMOTE_BIN/getprop|getprop" "$REMOTE_BIN/sample|sample"; do
        path="${spec%%|*}"
        printf '%s\n' "$out" | awk -v p="$path" '{ $1=""; sub(/^ /,""); gsub(/^\*/,""); if ($0==p) found=1 } END { exit found?0:1 }' \
            || die "remote hash missing for $path" 4
    done
    say "remote payload hashes match local files (5 files)"
}

# ---------------------------------------------------------------- manager / carrier
manager_pid() {
    local pid
    pid="$(sh_out "pidof $MANAGER_PACKAGE" | awk '{print $1}')"
    case "$pid" in ''|*[!0-9]*) return 1 ;; esac
    printf '%s' "$pid"
}

launch_manager() {
    sh_out "am start -W -n $MANAGER_ACTIVITY" >/dev/null
}

ensure_manager() {
    if manager_pid >/dev/null; then return 0; fi
    say "starting the KernelSU manager"
    launch_manager
    local i=0
    while [ $i -lt 35 ]; do
        if manager_pid >/dev/null; then return 0; fi
        sleep 1; i=$((i + 1))
    done
    die "KernelSU manager is not running and could not be started (launch it manually, then re-run)" 5
}

probe_ready() {
    local reply
    reply="$(exec_out "$REMOTE_BIN/ctl" -c ks)"
    case "$reply" in
        *slide=0x*) printf '%s' "$reply" | tr '\n' ' ' | sed 's/ *$//' ;;
        *) return 1 ;;
    esac
}

wait_carrier_ready() {
    local attempts=0 slot="" end rslot
    end=$(( $(now) + TOTAL_TIMEOUT ))
    while [ "$attempts" -lt "$ATTEMPTS" ] && [ "$(now)" -lt "$end" ]; do
        wait_online 75 || return 1
        ensure_manager
        attempts=$((attempts + 1))
        if [ -n "$slot" ]; then say "carrier attempt $attempts (SLOT=$slot)"; else say "carrier attempt $attempts"; fi
        local slot_export=""
        [ -n "$slot" ] && slot_export="export SLOT=$slot; "
        # Launch detached inside the device shell; PATH resolves the helpers in bin/ first.
        sh_out "cd $REMOTE_ROOT && rm -f activate.log activate.pid && export PATH=$REMOTE_BIN:/system/bin && $slot_export nohup ./bin/carrier > activate.log 2>&1 < /dev/null & echo \$! > activate.pid" >/dev/null
        local started
        started=$(now)
        rslot=""
        while [ $(( $(now) - started )) -lt "$ATTEMPT_TIMEOUT" ] && [ "$(now)" -lt "$end" ]; do
            local log
            log="$(exec_out cat "$REMOTE_ROOT/activate.log" | tr -d '\0')"
            rslot="$(printf '%s\n' "$log" | sed -n 's/.*SLOT=\([0-9][0-9]*\).*/\1/p' | head -n 1)"
            if [ -n "$rslot" ]; then
                say "carrier requested a retry on this boot (SLOT=$rslot)"
                sleep 1
                break
            fi
            case "$log" in
                *"[BKYPROXY] ready domain="*)
                    sleep 0.4
                    local reply
                    if reply="$(probe_ready)"; then
                        say "carrier ready: $reply"
                        return 0
                    fi
                    ;;
            esac
            sleep 1
        done
        if [ -n "$rslot" ]; then slot="$rslot"; continue; fi
        say "carrier attempt $attempts ended without becoming ready"
        slot=""
    done
    return 1
}

# ---------------------------------------------------------------- numeric helpers
hex_strip() { printf '%s' "$1" | sed 's/^0*//'; }

hex_lt_2p63() {
    local h
    h="$(hex_strip "$1")"
    [ -z "$h" ] && return 0
    [ "${#h}" -lt 16 ] && return 0
    [ "${#h}" -gt 16 ] && return 1
    case "$h" in [89a-fA-F]*) return 1 ;; esac
    return 0
}

broker() {
    # $1 = ctl command string; returns its textual reply on stdout
    exec_out "$REMOTE_BIN/ctl" -c "$1"
}

# ---------------------------------------------------------------- load sequence
load_module() {
    local out rc_hex

    say "opening and retaining the module fd in the carrier"
    out="$(broker "kfd $MODULE_REMOTE")"
    rc_hex="$(printf '%s\n' "$out" | sed -n 's/.*kfd-open-rc=0x\([0-9a-fA-F]*\).*/\1/p' | head -n 1)"
    [ -n "$rc_hex" ] || die "kfd did not report kfd-open-rc: ${out:-<empty reply>}" 6
    hex_lt_2p63 "$rc_hex" || die "kfd failed (kfd-open-rc=0x$rc_hex): $out" 6
    say "kfd ok (kfd-open-rc=0x$rc_hex)"

    say "re-labelling the retained fd for the init-domain module load"
    out="$(broker "kmodload $MODULE_REMOTE")"
    local bad
    for bad in "stage open/task failed" "no vendor_file SID" "post-switch open rc=" "SID allocation failed"; do
        case "$out" in *"$bad"*) die "module staging did not reach finit ($bad): $out" 6 ;; esac
    done
    case "$out" in *"switched-retained-fd="*) ;; *) die "module staging did not reach finit (no switched-retained-fd): $out" 6 ;; esac
    case "$out" in *"calling finit fd="*) ;; *) die "module staging did not reach finit (no finit call): $out" 6 ;; esac
    case "$out" in *"raw-switch-rc=0x0000000000000000"*) ;; *) die "unexpected credential-switch telemetry: $out" 6 ;; esac
    say "kmodload ok (retained fd switched and handed to finit)"

    say "switching carrier credentials to the cloned init SID"
    out="$(broker "ksys")"
    local match raw ksid
    match="$(printf '%s\n' "$out" | grep -Eo 'ksys-raw-rc=0x[0-9a-fA-F]+[[:space:]]+ksid=0x[0-9a-fA-F]+' | head -n 1 || true)"
    [ -n "$match" ] || die "ksys did not confirm the credential write: ${out:-<empty reply>}" 6
    raw="$(printf '%s' "$match" | sed -n 's/.*ksys-raw-rc=0x\([0-9a-fA-F]*\).*/\1/p')"
    ksid="$(printf '%s' "$match" | sed -n 's/.*ksid=0x\([0-9a-fA-F]*\).*/\1/p')"
    [ -n "$(hex_strip "$raw")" ] || die "ksys raw return is zero: $out" 6
    hex_lt_2p63 "$raw" || die "ksys raw return looks negative: $out" 6
    [ -n "$(hex_strip "$ksid")" ] || die "ksys returned a zero SID: $out" 6
    say "ksys ok (init-clone SID 0x$ksid)"

    # The module's init-time task_work needs a live manager process to deliver its fd to.
    if ! manager_pid >/dev/null; then
        say "manager exited during carrier bring-up; relaunching it before module load"
        ensure_manager
    fi

    say "calling finit_module on the retained fd"
    out="$(broker "kgo")"
    match="$(printf '%s\n' "$out" | grep -Eo 'finit fd=0x[0-9a-fA-F]+ rc=0x[0-9a-fA-F]+' | head -n 1 || true)"
    [ -n "$match" ] || die "kgo did not report the finit result: ${out:-<empty reply>}" 6
    local frc
    frc="$(printf '%s' "$match" | sed -n 's/.*rc=0x\([0-9a-fA-F]*\).*/\1/p')"
    [ -n "$(hex_strip "$frc")" ] || die "finit_module failed (rc=0x$frc): $out" 6
    say "module loaded: finit_module rc=0"
}

# ---------------------------------------------------------------- post-load verification
post_load() {
    local i probe
    say "restarting the KernelSU manager so it picks up the live module"
    sh_out "am force-stop $MANAGER_PACKAGE" >/dev/null
    sleep 2
    ensure_manager
    sleep 2

    probe=""
    i=0
    while [ $i -lt 8 ]; do
        probe="$(sh_out "su -c 'id; cat /proc/self/attr/current'")"
        case "$probe" in *"uid=0(root)"*) break ;; esac
        sleep 2; i=$((i + 1))
    done
    printf '%s\n' "$probe" | sed 's/^/[bkysu]   /'
    case "$probe" in
        *"uid=0(root)"*) ;;
        *) die "su did not return uid=0(root): ${probe:-<empty>}" 7 ;;
    esac
    say "root verified: su -c id -> uid=0(root)"

    local stage tmo log lim inner tail rc_line rc
    for spec in "post-fs-data|50" "services|35" "boot-completed|35"; do
        stage="${spec%%|*}"; tmo="${spec##*|}"
        lim=$((tmo - 5))
        log="$REMOTE_ROOT/ksud_$(printf '%s' "$stage" | tr '-' '_').log"
        say "ksud $stage: running"
        inner="su -c 'timeout $lim /data/adb/ksud $stage > $log 2>&1; echo rc=\$? >> $log'"
        sh_out "$inner" >/dev/null
        tail="$(sh_out "su -c 'tail -n 8 $log'")"
        rc_line="$(printf '%s\n' "$tail" | grep -E '^rc=[0-9]+$' | tail -n 1 || true)"
        rc="${rc_line#rc=}"
        if [ -z "$rc_line" ]; then
            die "ksud $stage produced no exit code (log tail: $(printf '%s' "$tail" | tr '\n' ' '))" 8
        fi
        if [ "$rc" != "0" ]; then
            err "ksud $stage failed (rc=$rc); log tail:"
            printf '%s\n' "$tail" >&2
            exit 8
        fi
        say "ksud $stage: ok (rc=0)"
    done

    local mods ids
    mods="$(sh_out "su -c '/data/adb/ksud module list'")"
    ids="$(printf '%s\n' "$mods" | grep -Eo '"id"[[:space:]]*:[[:space:]]*"[^"]*"' | sed -E 's/.*"[[:space:]]*:[[:space:]]*"([^"]*)"/\1/' | tr '\n' ' ' | sed 's/ *$//' || true)"
    [ -n "$ids" ] || ids="(none reported)"
    say "module list: $ids"
}

# ---------------------------------------------------------------- main
main() {
    local f
    for f in "$MODULE_LOCAL" "$BIN_DIR/carrier" "$BIN_DIR/ctl" "$BIN_DIR/getprop" "$BIN_DIR/sample"; do
        [ -f "$f" ] || die "required payload not found: $f" 4
    done
    verify_local_payloads
    select_serial
    validate_target
    stage_payloads

    if [ "$STAGE_ONLY" -eq 1 ]; then
        say "STAGE ONLY OK: 5 files staged and hash-verified under $REMOTE_ROOT; nothing was loaded"
        exit 0
    fi

    ensure_manager
    if ! wait_carrier_ready; then
        die "Bootstrap Carrier did not become ready after $ATTEMPTS attempt(s); reboot the device (fresh boot) and retry" 5
    fi
    load_module
    post_load
    say "ACTIVATION OK: bkyksu_remote (BKYsu v1.0.0) loaded; uid-0 su verified; ksud stages completed"
}

main
