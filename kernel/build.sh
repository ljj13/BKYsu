#!/usr/bin/env bash
# Build the BKYsu kernel module (bkyksu_remote.ko) out-of-tree against a
# Linux 5.10.43 aarch64 kernel tree and, optionally, re-layout its
# struct module for a Clang-CFI kernel with a reference template module.
#
# Run with --help for options.  Every site-specific location is an option or
# an environment variable; nothing is hard-coded.
set -euo pipefail

usage() {
    cat <<'EOF'
Build the BKYsu kernel module (bkyksu_remote.ko)

Usage:
  ./build.sh --kernel-src <dir> --kernel-out <dir> [options]

Required:
  --kernel-src <dir>     Linux 5.10.43 aarch64 kernel source tree (Makefile at its root)
  --kernel-out <dir>     Kernel output directory (must contain a prepared .config)
Options:
  --cfi-template <ko>    Reference .ko accepted by the target kernel; when given the
                         CFI helper re-layouts struct module from it
  --prebuilts <dir>      Compiler prebuilts path (CLANG_PREBUILTS_PATH)
  --fake-clang <dir>     Directory whose bin/ holds clang-compatible tool symlinks
                         (prepended to PATH; used as CLANG_PREBUILTS_PATH if
                         --prebuilts is not set)
  --clang <name|path>    Compiler for CC= (default: clang)
  --jobs <n>             Parallel jobs (default: BKYSU_JOBS or detected cores)
  --output <ko>          Final module path (default: <script dir>/build/bkyksu_remote.ko)
  --python <exe>         Python with pyelftools (default: python3)
  --make <exe>           make executable (default: make)
  --keep-debug           Do not strip DWARF debug sections from the built module
  -h, --help             Show this help

Environment equivalents: BKYSU_KERNEL_SRC, BKYSU_KERNEL_OUT, BKYSU_CFI_TEMPLATE,
BKYSU_CLANG_PREBUILTS, BKYSU_FAKE_CLANG, BKYSU_CLANG, BKYSU_JOBS, BKYSU_OUTPUT,
BKYSU_PYTHON, BKYSU_MAKE.

The module sources are copied to a scratch directory inside the kernel output
directory before each build (the repository tree is never polluted). Debug
paths are remapped and debug sections are stripped by default. On success:
BUILD_OK size=<bytes> sha256=<hex> path=<file>
EOF
}

die() { echo "BUILD_FAILED: $*" >&2; exit 1; }

KERNEL_SRC="${BKYSU_KERNEL_SRC:-}"
KERNEL_OUT="${BKYSU_KERNEL_OUT:-}"
CFI_TEMPLATE="${BKYSU_CFI_TEMPLATE:-}"
PREBUILTS="${BKYSU_CLANG_PREBUILTS:-}"
FAKE_CLANG="${BKYSU_FAKE_CLANG:-}"
CLANG="${BKYSU_CLANG:-clang}"
JOBS="${BKYSU_JOBS:-}"
OUTPUT="${BKYSU_OUTPUT:-}"
PYTHON="${BKYSU_PYTHON:-python3}"
MAKE="${BKYSU_MAKE:-make}"
KEEP_DEBUG=0

need_arg() { [ $# -ge 2 ] || die "option $1 requires a value"; }
while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --kernel-src) need_arg "$@"; KERNEL_SRC="$2"; shift 2 ;;
        --kernel-src=*) KERNEL_SRC="${1#*=}"; shift ;;
        --kernel-out) need_arg "$@"; KERNEL_OUT="$2"; shift 2 ;;
        --kernel-out=*) KERNEL_OUT="${1#*=}"; shift ;;
        --cfi-template) need_arg "$@"; CFI_TEMPLATE="$2"; shift 2 ;;
        --cfi-template=*) CFI_TEMPLATE="${1#*=}"; shift ;;
        --prebuilts) need_arg "$@"; PREBUILTS="$2"; shift 2 ;;
        --prebuilts=*) PREBUILTS="${1#*=}"; shift ;;
        --fake-clang) need_arg "$@"; FAKE_CLANG="$2"; shift 2 ;;
        --fake-clang=*) FAKE_CLANG="${1#*=}"; shift ;;
        --clang) need_arg "$@"; CLANG="$2"; shift 2 ;;
        --clang=*) CLANG="${1#*=}"; shift ;;
        --jobs) need_arg "$@"; JOBS="$2"; shift 2 ;;
        --jobs=*) JOBS="${1#*=}"; shift ;;
        --output) need_arg "$@"; OUTPUT="$2"; shift 2 ;;
        --output=*) OUTPUT="${1#*=}"; shift ;;
        --python) need_arg "$@"; PYTHON="$2"; shift 2 ;;
        --python=*) PYTHON="${1#*=}"; shift ;;
        --make) need_arg "$@"; MAKE="$2"; shift 2 ;;
        --make=*) MAKE="${1#*=}"; shift ;;
        --keep-debug) KEEP_DEBUG=1; shift ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
done

[ -n "$KERNEL_SRC" ] || die "--kernel-src (or BKYSU_KERNEL_SRC) is required"
[ -n "$KERNEL_OUT" ] || die "--kernel-out (or BKYSU_KERNEL_OUT) is required"
if [ -z "$JOBS" ]; then
    JOBS="$( (command -v nproc >/dev/null 2>&1 && nproc) || (command -v sysctl >/dev/null 2>&1 && sysctl -n hw.ncpu) || echo 1 )"
fi
case "$JOBS" in ''|*[!0-9]*) die "--jobs must be a positive integer" ;; esac
[ "$JOBS" -gt 0 ] || die "--jobs must be a positive integer"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_SRC="$SCRIPT_DIR/src"
HELPER="$SCRIPT_DIR/tools/make_cfi_compatible.py"
[ -f "$MODULE_SRC/Makefile" ] || die "module source tree not found at $MODULE_SRC (missing Makefile)"

# Make paths absolute so the build does not depend on the caller's cwd.
abspath() { case "$1" in /*) printf '%s' "$1" ;; *) printf '%s/%s' "$(pwd)" "$1" ;; esac; }
KERNEL_SRC="$(abspath "$KERNEL_SRC")"
KERNEL_OUT="$(abspath "$KERNEL_OUT")"
[ -n "$PREBUILTS" ] && PREBUILTS="$(abspath "$PREBUILTS")"
[ -n "$FAKE_CLANG" ] && FAKE_CLANG="$(abspath "$FAKE_CLANG")"
if [ -z "$OUTPUT" ]; then OUTPUT="$SCRIPT_DIR/build/bkyksu_remote.ko"; else OUTPUT="$(abspath "$OUTPUT")"; fi
[ -n "$CFI_TEMPLATE" ] && CFI_TEMPLATE="$(abspath "$CFI_TEMPLATE")"

# ------------------------------------------------------------------ preflight
[ -d "$KERNEL_SRC" ] || die "kernel source directory does not exist: $KERNEL_SRC"
[ -f "$KERNEL_SRC/Makefile" ] || die "not a kernel source tree (no Makefile): $KERNEL_SRC"
[ -d "$KERNEL_OUT" ] || die "kernel output directory does not exist: $KERNEL_OUT"
[ -f "$KERNEL_OUT/.config" ] || die "kernel output directory has no .config (prepare the kernel build first): $KERNEL_OUT"
command -v "$MAKE" >/dev/null 2>&1 || die "make executable not found: $MAKE"
case "$CLANG" in
    */*) [ -x "$CLANG" ] || die "clang compiler is not executable: $CLANG" ;;
    *) command -v "$CLANG" >/dev/null 2>&1 || die "clang compiler not on PATH: $CLANG" ;;
esac
if [ -n "$PREBUILTS" ]; then [ -d "$PREBUILTS" ] || die "prebuilts directory does not exist: $PREBUILTS"; fi
if [ -n "$FAKE_CLANG" ]; then [ -d "$FAKE_CLANG" ] || die "fake clang directory does not exist: $FAKE_CLANG"; fi
if [ -n "$CFI_TEMPLATE" ]; then
    [ -f "$CFI_TEMPLATE" ] || die "CFI template not found: $CFI_TEMPLATE"
    [ -s "$CFI_TEMPLATE" ] || die "CFI template is empty: $CFI_TEMPLATE"
    [ -f "$HELPER" ] || die "CFI helper not found: $HELPER"
    "$PYTHON" -c 'import elftools' 2>/dev/null || die "python '$PYTHON' cannot import elftools (pip install pyelftools) for --cfi-template"
fi
mkdir -p "$(dirname "$OUTPUT")" || die "cannot create output directory for $OUTPUT"

echo "[build.sh] kernel_src=$KERNEL_SRC"
echo "[build.sh] kernel_out=$KERNEL_OUT"
echo "[build.sh] jobs=$JOBS cc=$CLANG template=$([ -n "$CFI_TEMPLATE" ] && basename "$CFI_TEMPLATE" || echo '(none, raw module)')"

# ------------------------------------------------------------------ build
WORK="$KERNEL_OUT/bkysu-module-build"
TMPD="$(mktemp -d "${TMPDIR:-/tmp}/bkysu-build.XXXXXX")"
RAW_OUT="$TMPD/raw.ko"
cleanup() {
    rm -rf -- "$WORK" "$TMPD"
}
trap cleanup EXIT

rm -rf -- "$WORK"
mkdir -p -- "$WORK"
cp -a -- "$MODULE_SRC"/. "$WORK"/

export CLANG_PREBUILTS_PATH=""
if [ -n "$PREBUILTS" ]; then
    export CLANG_PREBUILTS_PATH="${PREBUILTS%/}/"
elif [ -n "$FAKE_CLANG" ]; then
    export CLANG_PREBUILTS_PATH="${FAKE_CLANG%/}/"
fi
if [ -n "$FAKE_CLANG" ]; then
    export PATH="${FAKE_CLANG%/}/bin:$PATH"
fi

KCFLAGS_VAL="-fdebug-prefix-map=$KERNEL_SRC=/bkysu/linux-src -fdebug-prefix-map=$KERNEL_OUT=/bkysu/kernel-out -fdebug-prefix-map=$MODULE_SRC=/bkysu/module-src"

echo "[build.sh] make -C $KERNEL_SRC O=$KERNEL_OUT ARCH=arm64 CC=$CLANG CLANG_TRIPLE=aarch64-linux-gnu- CROSS_COMPILE=aarch64-linux-gnu- M=$WORK modules"
set +e
"$MAKE" -C "$KERNEL_SRC" O="$KERNEL_OUT" ARCH=arm64 \
    CC="$CLANG" CLANG_TRIPLE=aarch64-linux-gnu- CROSS_COMPILE=aarch64-linux-gnu- \
    M="$WORK" KCFLAGS="$KCFLAGS_VAL" -j"$JOBS" modules
rc=$?
set -e
if [ "$rc" -ne 0 ]; then
    echo "BUILD_FAILED: kernel module build failed (make exit $rc); see make output above" >&2
    exit 1
fi
KO="$WORK/bkyksu_remote.ko"
[ -s "$KO" ] || { echo "BUILD_FAILED: make reported success but $KO was not produced" >&2; exit 1; }

if [ "$KEEP_DEBUG" -eq 0 ]; then
    OBJCOPY_BIN="$(command -v aarch64-linux-gnu-objcopy || command -v llvm-objcopy || command -v objcopy || true)"
    if [ -n "$OBJCOPY_BIN" ]; then
        "$OBJCOPY_BIN" --strip-debug "$KO" "$KO.stripped"
        mv -f "$KO.stripped" "$KO"
        echo "[build.sh] stripped DWARF debug sections with $OBJCOPY_BIN"
    else
        echo "[build.sh] note: no objcopy found, debug sections kept" >&2
    fi
fi
cp -f -- "$KO" "$RAW_OUT"

# ------------------------------------------------------------------ finalize
if [ -n "$CFI_TEMPLATE" ]; then
    echo "[build.sh] re-layouting struct module with CFI template"
    "$PYTHON" "$HELPER" "$RAW_OUT" "$CFI_TEMPLATE" "$OUTPUT" 'bkyksu_remote'
else
    cp -f -- "$RAW_OUT" "$OUTPUT"
fi

[ -s "$OUTPUT" ] || { echo "BUILD_FAILED: output module was not produced: $OUTPUT" >&2; exit 1; }
SIZE="$(wc -c < "$OUTPUT" | tr -d '[:space:]')"
if command -v sha256sum >/dev/null 2>&1; then
    SHA="$(sha256sum "$OUTPUT" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
    SHA="$(shasum -a 256 "$OUTPUT" | awk '{print $1}')"
else
    SHA="$("$PYTHON" - "$OUTPUT" <<'PY'
import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], 'rb') as f:
    for b in iter(lambda: f.read(1 << 20), b''):
        h.update(b)
print(h.hexdigest())
PY
)"
fi
echo "BUILD_OK size=$SIZE sha256=$SHA path=$OUTPUT"
