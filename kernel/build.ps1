<#
.SYNOPSIS
    Build the BKYsu kernel module (bkyksu_remote.ko) out-of-tree against a
    Linux 5.10.43 aarch64 kernel tree, then optionally re-layout its
    struct module for a Clang-CFI kernel with a reference template module.

.DESCRIPTION
    Works on Windows (through WSL), on Linux/macOS with PowerShell 7, and
    mirrors kernel/build.sh. Every site-specific location is a parameter or
    an environment variable; nothing is hard-coded.

    The module sources are copied to a scratch directory inside the kernel
    output directory before each build (the repository tree is never
    polluted). Debug paths are remapped and debug sections are stripped by
    default so the built .ko carries no host paths. Use -KeepDebug to keep
    DWARF for local debugging.

.EXAMPLE
    ./build.ps1 -KernelSrc /path/to/linux-5.10.43 -KernelOut /path/to/out \
                -CfiTemplate ./reference/bkyksu_remote_template.ko \
                -Output ./build/bkyksu_remote.ko
#>
[CmdletBinding()]
param(
    [string]$KernelSrc = $env:BKYSU_KERNEL_SRC,
    [string]$KernelOut = $env:BKYSU_KERNEL_OUT,
    [string]$CfiTemplate = $env:BKYSU_CFI_TEMPLATE,
    [string]$Prebuilts = $env:BKYSU_CLANG_PREBUILTS,
    [string]$FakeClang = $env:BKYSU_FAKE_CLANG,
    [string]$Clang = $(if ($env:BKYSU_CLANG) { $env:BKYSU_CLANG } else { 'clang' }),
    [int]$Jobs = $(if ($env:BKYSU_JOBS) { [int]$env:BKYSU_JOBS } else { 0 }),
    [string]$Output = $env:BKYSU_OUTPUT,
    [string]$Python = $(if ($env:BKYSU_PYTHON) { $env:BKYSU_PYTHON } else { 'python' }),
    [string]$Make = $(if ($env:BKYSU_MAKE) { $env:BKYSU_MAKE } else { 'make' }),
    [switch]$KeepDebug,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'

function Show-Usage {
    @'
Build the BKYsu kernel module (bkyksu_remote.ko)

Usage:
  ./build.ps1 -KernelSrc <dir> -KernelOut <dir> [options]

Required:
  -KernelSrc <dir>      Linux 5.10.43 aarch64 kernel source tree (Makefile at its root)
  -KernelOut <dir>      Kernel output directory (must contain a prepared .config)
Options:
  -CfiTemplate <ko>     Reference .ko accepted by the target kernel; when given the
                        CFI helper re-layouts struct module from it
  -Prebuilts <dir>      Compiler prebuilts path (CLANG_PREBUILTS_PATH)
  -FakeClang <dir>      Directory whose bin/ holds clang-compatible tool symlinks
                        (prepended to PATH; used as CLANG_PREBUILTS_PATH if -Prebuilts
                        is not set)
  -Clang <name|path>    Compiler for CC= (default: clang). Full path recommended
                        when it is not on PATH, e.g. /usr/bin/clang
  -Jobs <n>             Parallel jobs (default: BKYSU_JOBS or processor count)
  -Output <ko>          Final module path (default: <script dir>/build/bkyksu_remote.ko)
  -Python <exe>         Python with pyelftools (default: python)
  -Make <exe>           make executable (default: make)
  -KeepDebug            Do not strip DWARF debug sections from the built module
  -Help                 Show this help

Environment equivalents: BKYSU_KERNEL_SRC, BKYSU_KERNEL_OUT, BKYSU_CFI_TEMPLATE,
BKYSU_CLANG_PREBUILTS, BKYSU_FAKE_CLANG, BKYSU_CLANG, BKYSU_JOBS, BKYSU_OUTPUT,
BKYSU_PYTHON, BKYSU_MAKE.

On Windows the kernel build runs in WSL; KernelSrc / KernelOut / Prebuilts /
        FakeClang may be Linux-side paths (e.g. /path/to/linux-src) or Windows
paths (converted with wslpath). Success prints: BUILD_OK size=<bytes> sha256=<hex> path=<file>
'@ | Write-Host
}

if ($Help) { Show-Usage; exit 0 }

$IsWin = ($env:OS -eq 'Windows_NT') -or ($PSVersionTable.PSEdition -eq 'Desktop')
$script:UseWsl = $IsWin
if ($IsWin) {
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
        [Console]::Error.WriteLine('BUILD_FAILED: build.ps1 needs WSL (wsl.exe not found) on Windows; use build.sh inside a Linux environment instead')
        exit 1
    }
} else {
    if (-not (Get-Command bash -ErrorAction SilentlyContinue)) {
        [Console]::Error.WriteLine('BUILD_FAILED: bash not found')
        exit 1
    }
}

function Fail([string]$msg) {
    [Console]::Error.WriteLine("BUILD_FAILED: $msg")
    exit 1
}

# Quote a value for single-quoted bash.
function Quote-Bash([string]$s) { return "'" + ($s -replace "'", "'\''") + "'" }

# Convert a path to something the build environment (bash/WSL) can open.
function ConvertTo-BuildPath([string]$p) {
    if ([string]::IsNullOrWhiteSpace($p)) { return '' }
    if ($p -match '^[A-Za-z]:[\\/]' -or $p.StartsWith('\\')) {
        if (-not $script:UseWsl) { return $p }
        # wsl.exe consumes backslashes in its own argv, so hand wslpath forward slashes.
        $pForward = $p -replace '\\', '/'
        $converted = & wsl.exe wslpath -a -u $pForward 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $converted) { Fail "cannot convert path to WSL form: $p" }
        return ([string]($converted | Select-Object -First 1)).Trim()
    }
    if ($p.StartsWith('~/')) {
        if (-not $script:UseWsl) { return $p }
        # Expand inside WSL using a small bash call; avoids host-side assumptions.
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('bkysu-path-' + [Guid]::NewGuid().ToString('N') + '.sh')
        [IO.File]::WriteAllText($tmp, "printf '%s' `"`$HOME`"/" + $p.Substring(2) + "`"", (New-Object System.Text.UTF8Encoding($false)))
        $tmpWsl = & wsl.exe wslpath -a -u ($tmp -replace '\\', '/')
        $res = & wsl.exe bash $tmpWsl 2>$null
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        return ([string]($res | Select-Object -First 1)).Trim()
    }
    return $p
}

# Run a generated bash script in the build environment; returns exit code, output passes through.
function Invoke-BuildScript([string]$body, [switch]$Quiet) {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('bkysu-build-' + [Guid]::NewGuid().ToString('N') + '.sh')
    $text = "#!/usr/bin/env bash`nset -euo pipefail`n" + $body + "`n"
    [IO.File]::WriteAllText($tmp, $text, (New-Object System.Text.UTF8Encoding($false)))
    try {
        if ($script:UseWsl) {
            $tmpB = & wsl.exe wslpath -a -u ($tmp -replace '\\', '/')
            if ($Quiet) {
                $out = & wsl.exe bash $tmpB 2>&1
                $script:LastOut = ($out | ForEach-Object { [string]$_ }) -join "`n"
            } else {
                & wsl.exe bash $tmpB 2>&1 | ForEach-Object { Write-Host $_ }
            }
        } else {
            if ($Quiet) {
                $out = & bash $tmp 2>&1
                $script:LastOut = ($out | ForEach-Object { [string]$_ }) -join "`n"
            } else {
                & bash $tmp 2>&1 | ForEach-Object { Write-Host $_ }
            }
        }
        $rc = $LASTEXITCODE
    } finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
    return $rc
}

function Run-Quiet([string]$body) {
    $rc = Invoke-BuildScript $body -Quiet
    return @{ rc = $rc; out = $script:LastOut }
}

# ---------------------------------------------------------------- inputs
if ([string]::IsNullOrWhiteSpace($KernelSrc)) { Fail '-KernelSrc (or BKYSU_KERNEL_SRC) is required' }
if ([string]::IsNullOrWhiteSpace($KernelOut)) { Fail '-KernelOut (or BKYSU_KERNEL_OUT) is required' }
if ($Jobs -le 0) {
    $Jobs = if ($env:BKYSU_JOBS) { [int]$env:BKYSU_JOBS } else { [Environment]::ProcessorCount }
}
if ($Jobs -le 0) { Fail 'Jobs must be positive' }

$ScriptDir = $PSScriptRoot
$ModuleSrcHost = Join-Path $ScriptDir 'src'
if (-not (Test-Path -LiteralPath (Join-Path $ModuleSrcHost 'Makefile') -PathType Leaf)) {
    Fail "module source tree not found at $ModuleSrcHost (missing Makefile)"
}

$KernelSrcB = ConvertTo-BuildPath $KernelSrc
$KernelOutB = ConvertTo-BuildPath $KernelOut
$ModuleSrcB = ConvertTo-BuildPath $ModuleSrcHost
$PrebuiltsB = if ($Prebuilts) { ConvertTo-BuildPath $Prebuilts } else { '' }
$FakeClangB = if ($FakeClang) { ConvertTo-BuildPath $FakeClang } else { '' }
$ClangB = $Clang
if ($Clang -match '^[A-Za-z]:[\\/]' -or $Clang.StartsWith('\\')) { $ClangB = ConvertTo-BuildPath $Clang }
$MakeB = $Make

if ([string]::IsNullOrWhiteSpace($Output)) { $Output = Join-Path $ScriptDir 'build/bkyksu_remote.ko' }
elseif (-not [IO.Path]::IsPathRooted($Output)) { $Output = Join-Path (Get-Location).Path $Output }
$OutputFull = [IO.Path]::GetFullPath($Output)
$OutputDirHost = Split-Path -Parent $OutputFull
if (-not (Test-Path -LiteralPath $OutputDirHost -PathType Container)) {
    New-Item -ItemType Directory -Path $OutputDirHost -Force | Out-Null
}

$TemplateHost = ''
if ($CfiTemplate) {
    if ($CfiTemplate -match '^/' -and $IsWin) {
        # A Linux-side path: copy it out of WSL to a host-readable temp file.
        $TemplateHost = Join-Path ([IO.Path]::GetTempPath()) ('bkysu-template-' + [Guid]::NewGuid().ToString('N') + '.ko')
        $tWsl = ConvertTo-BuildPath $TemplateHost
        $r = Run-Quiet "cp -- $(Quote-Bash $CfiTemplate) $(Quote-Bash $tWsl)"
        if ($r.rc -ne 0) { Fail "CFI template not found in WSL: $CfiTemplate`n$($r.out)" }
        $script:TemplateTemp = $TemplateHost
    } else {
        if (-not [IO.Path]::IsPathRooted($CfiTemplate)) { $CfiTemplate = Join-Path (Get-Location).Path $CfiTemplate }
        $TemplateHost = [IO.Path]::GetFullPath($CfiTemplate)
        if (-not (Test-Path -LiteralPath $TemplateHost -PathType Leaf)) { Fail "CFI template not found: $TemplateHost" }
    }
}

# ---------------------------------------------------------------- preflight (build environment)
$KCFlags = "-fdebug-prefix-map=$KernelSrcB=/bkysu/linux-src -fdebug-prefix-map=$KernelOutB=/bkysu/kernel-out -fdebug-prefix-map=$ModuleSrcB=/bkysu/module-src"
if ($CfiTemplate) { $null = $null }

$check = @()
$check += "KERNEL_SRC=$(Quote-Bash $KernelSrcB)"
$check += "KERNEL_OUT=$(Quote-Bash $KernelOutB)"
$check += "MODULE_SRC=$(Quote-Bash $ModuleSrcB)"
$check += "CLANG_BIN=$(Quote-Bash $ClangB)"
$check += "MAKE_BIN=$(Quote-Bash $MakeB)"
$check += @'
die() { echo "PREFLIGHT_FAILED: $*" >&2; exit 2; }
[ -d "$KERNEL_SRC" ] || die "kernel source directory does not exist: $KERNEL_SRC"
[ -f "$KERNEL_SRC/Makefile" ] || die "not a kernel source tree (no Makefile): $KERNEL_SRC"
[ -d "$KERNEL_OUT" ] || die "kernel output directory does not exist: $KERNEL_OUT"
[ -f "$KERNEL_OUT/.config" ] || die "kernel output directory has no .config (run the kernel build/olddefconfig first): $KERNEL_OUT"
[ -d "$MODULE_SRC" ] || die "module source directory does not exist: $MODULE_SRC"
command -v "$MAKE_BIN" >/dev/null 2>&1 || die "make executable not found: $MAKE_BIN"
if [[ "$CLANG_BIN" == */* ]]; then
  [ -x "$CLANG_BIN" ] || die "clang compiler is not executable: $CLANG_BIN"
else
  command -v "$CLANG_BIN" >/dev/null 2>&1 || die "clang compiler not on PATH: $CLANG_BIN"
fi
if [ -n "${PREBUILTS_B:-}" ]; then [ -d "$PREBUILTS_B" ] || die "prebuilts directory does not exist: $PREBUILTS_B"; fi
if [ -n "${FAKECLANG_B:-}" ]; then [ -d "$FAKECLANG_B" ] || die "fake clang directory does not exist: $FAKECLANG_B"; fi
echo "PREFLIGHT_OK"
'@
$preBody = "PREBUILTS_B=$(Quote-Bash $PrebuiltsB)`nFAKECLANG_B=$(Quote-Bash $FakeClangB)`n" + ($check -join "`n")
$r = Run-Quiet $preBody
if ($r.rc -ne 0 -or $r.out -notmatch 'PREFLIGHT_OK') { Fail ("input validation failed:`n" + $r.out) }
Write-Host ("[build.ps1] kernel_src={0}" -f $KernelSrcB)
Write-Host ("[build.ps1] kernel_out={0}" -f $KernelOutB)
Write-Host ("[build.ps1] jobs={0} cc={1} template={2}" -f $Jobs, $ClangB, $(if ($TemplateHost) { Split-Path -Leaf $TemplateHost } else { '(none, raw module)' }))

# ---------------------------------------------------------------- build
$WorkB = "$KernelOutB/bkysu-module-build"
$RawHost = Join-Path ([IO.Path]::GetTempPath()) ('bkysu-raw-' + [Guid]::NewGuid().ToString('N') + '.ko')
$RawB = ConvertTo-BuildPath $RawHost

$buildLines = @()
$buildLines += "KERNEL_SRC=$(Quote-Bash $KernelSrcB)"
$buildLines += "KERNEL_OUT=$(Quote-Bash $KernelOutB)"
$buildLines += "MODULE_SRC=$(Quote-Bash $ModuleSrcB)"
$buildLines += "WORK=$(Quote-Bash $WorkB)"
$buildLines += "CLANG_BIN=$(Quote-Bash $ClangB)"
$buildLines += "MAKE_BIN=$(Quote-Bash $MakeB)"
$buildLines += "RAW_OUT=$(Quote-Bash $RawB)"
$buildLines += "PREBUILTS_B=$(Quote-Bash $PrebuiltsB)"
$buildLines += "FAKECLANG_B=$(Quote-Bash $FakeClangB)"
$buildLines += "KCFLAGS_VAL=$(Quote-Bash $KCFlags)"
$buildLines += "DO_STRIP=$([int](-not $KeepDebug))"
$buildLines += @'
rm -rf -- "$WORK"
mkdir -p -- "$WORK"
cp -a -- "$MODULE_SRC"/. "$WORK"/
export CLANG_PREBUILTS_PATH=""
if [ -n "$PREBUILTS_B" ]; then
  export CLANG_PREBUILTS_PATH="${PREBUILTS_B%/}/"
elif [ -n "$FAKECLANG_B" ]; then
  export CLANG_PREBUILTS_PATH="${FAKECLANG_B%/}/"
fi
if [ -n "$FAKECLANG_B" ]; then
  export PATH="${FAKECLANG_B%/}/bin:$PATH"
fi
echo "[build] make -C $KERNEL_SRC O=$KERNEL_OUT ARCH=arm64 CC=$CLANG_BIN CLANG_TRIPLE=aarch64-linux-gnu- CROSS_COMPILE=aarch64-linux-gnu- M=$WORK modules"
set +e
"$MAKE_BIN" -C "$KERNEL_SRC" O="$KERNEL_OUT" ARCH=arm64 \
  CC="$CLANG_BIN" CLANG_TRIPLE=aarch64-linux-gnu- CROSS_COMPILE=aarch64-linux-gnu- \
  M="$WORK" KCFLAGS="$KCFLAGS_VAL" -j"$JOBS" modules
rc=$?
set -e
if [ $rc -ne 0 ]; then echo "MAKE_FAILED rc=$rc" >&2; exit $rc; fi
KO="$WORK/bkyksu_remote.ko"
[ -s "$KO" ] || { echo "MAKE_NO_MODULE: $KO was not produced" >&2; exit 3; }
if [ "$DO_STRIP" = "1" ]; then
  OBJCOPY_BIN="$(command -v aarch64-linux-gnu-objcopy || command -v llvm-objcopy || command -v objcopy || true)"
  if [ -n "$OBJCOPY_BIN" ]; then
    "$OBJCOPY_BIN" --strip-debug "$KO" "$KO.stripped"
    mv -f "$KO.stripped" "$KO"
    echo "[build] stripped DWARF debug sections with $OBJCOPY_BIN"
  else
    echo "[build] note: no objcopy found, debug sections kept" >&2
  fi
fi
cp -f -- "$KO" "$RAW_OUT"
echo "[build] make completed"
'@
$buildBody = "JOBS=$(Quote-Bash ([string]$Jobs))`n" + ($buildLines -join "`n")
$rc = Invoke-BuildScript $buildBody
if ($rc -ne 0) {
    # Best-effort cleanup of the work directory; the raw copy is left to the try/finally below.
    $null = Run-Quiet "rm -rf -- $(Quote-Bash $WorkB)"
    Remove-Item -LiteralPath $RawHost -Force -ErrorAction SilentlyContinue
    Fail "kernel module build failed (exit $rc); see make output above"
}
if (-not (Test-Path -LiteralPath $RawHost -PathType Leaf) -or (Get-Item -LiteralPath $RawHost).Length -lt 4096) {
    $null = Run-Quiet "rm -rf -- $(Quote-Bash $WorkB)"
    Fail "make reported success but the built module was not obtained at $RawHost"
}

try {
    if ($TemplateHost) {
        $helper = Join-Path $ScriptDir 'tools/make_cfi_compatible.py'
        if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) { throw "CFI helper not found: $helper" }
        & $Python -c "import elftools" 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "python '$Python' cannot import elftools (pip install pyelftools) for -CfiTemplate" }
        Write-Host "[build.ps1] re-layouting struct module with CFI template"
        & $Python $helper $RawHost $TemplateHost $OutputFull 'bkyksu_remote'
        if ($LASTEXITCODE -ne 0) { throw "CFI helper failed with exit code $LASTEXITCODE" }
    } else {
        Copy-Item -LiteralPath $RawHost -Destination $OutputFull -Force
    }
} catch {
    Fail ($_.Exception.Message)
} finally {
    $null = Run-Quiet "rm -rf -- $(Quote-Bash $WorkB)"
    Remove-Item -LiteralPath $RawHost -Force -ErrorAction SilentlyContinue
    if ($script:TemplateTemp) { Remove-Item -LiteralPath $script:TemplateTemp -Force -ErrorAction SilentlyContinue }
}

if (-not (Test-Path -LiteralPath $OutputFull -PathType Leaf)) { Fail "output module was not produced: $OutputFull" }
$item = Get-Item -LiteralPath $OutputFull
if ($item.Length -lt 4096) { Fail "output module is unexpectedly small: $OutputFull" }
$sha = (Get-FileHash -LiteralPath $OutputFull -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host ("BUILD_OK size={0} sha256={1} path={2}" -f $item.Length, $sha, $OutputFull)
