<#
.SYNOPSIS
    BKYsu v1.0.0 host-side activation helper for the BKY-W20N fixture (Windows / PowerShell 7+).

.DESCRIPTION
    PowerShell port of scripts/activate.sh: stages the prebuilt module and the
    Bootstrap Carrier / ctl payloads, loads the module through the carrier
    protocol, verifies uid-0 su and runs the ksud boot stages. See scripts/README.md.

    Exit codes: 0 ok, 1 runtime failure, 2 usage, 3 target validation,
                4 staging/verification, 5 carrier not ready, 6 module load,
                7 root verification, 8 ksud stage / module list.

.EXAMPLE
    ./activate.ps1 -StageOnly
    ./activate.ps1 -Serial <id>
#>
[CmdletBinding()]
param(
    [string]$Adb = $(if ($env:BKYSU_ADB) { $env:BKYSU_ADB } else { 'adb' }),
    [string]$Serial = $env:BKYSU_SERIAL,
    [switch]$StageOnly,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'

function Show-Usage {
    @'
BKYsu v1.0.0 host-side activation helper (optional)

Usage:
  scripts/activate.ps1 [-Adb <path>] [-Serial <id>] [-StageOnly] [-Help]

Options:
  -Adb <path>     adb executable (default: $env:BKYSU_ADB, then adb on PATH)
  -Serial <id>    target device (default: $env:BKYSU_SERIAL; if unset, the single
                  connected device is auto-selected, multiple devices are listed)
  -StageOnly      validate the target, push and hash-verify the payloads under
                  /data/local/tmp/bkysu-v1, then exit without loading anything
  -Help           show this help

What it does:
  1. waits for adb online + sys.boot_completed=1, validates product/kernel/uid/manager
  2. pushes bkyksu_remote.ko + carrier ctl getprop sample, verifies remote sha256
  3. starts the carrier, waits for its ready marker and probes ctl ("ks" -> slide=)
  4. kfd -> kmodload -> ksys -> kgo over ctl, validating each step's telemetry
  5. restarts the KernelSU manager, requires `su -c id` to report uid=0(root)
  6. runs ksud post-fs-data, services, boot-completed; prints the module list

Target: BKY-W20N / BKY-W20 product, kernel 5.10.43, original KernelSU manager
package me.weishu.kernelsu installed, adb authorized. Other firmware is not
supported. One boot cycle per activation; never reboots, never writes host
logs, never touches physical partitions. If the carrier never becomes ready,
reboot the device manually and retry.
'@ | Write-Host
}

if ($Help) { Show-Usage; exit 0 }

$script:ScriptDir = $PSScriptRoot
$script:RepoDir = Split-Path -Parent $ScriptDir
$script:ModuleLocal = Join-Path $script:RepoDir 'kernel/prebuilt/bkyksu_remote.ko'
$script:BinDir = Join-Path $ScriptDir 'bin'
$script:RemoteRoot = '/data/local/tmp/bkysu-v1'
$script:RemoteBin = "$($script:RemoteRoot)/bin"
$script:ModuleRemote = "$($script:RemoteRoot)/bkyksu_remote.ko"
$script:ManagerPackage = 'me.weishu.kernelsu'
$script:ManagerActivity = 'me.weishu.kernelsu/.ui.MainActivity'
$script:Binaries = @('carrier', 'ctl', 'getprop', 'sample')

if (-not $env:BKYSU_CARRIER_ATTEMPTS) { $env:BKYSU_CARRIER_ATTEMPTS = '8' }
if (-not $env:BKYSU_CARRIER_ATTEMPT_TIMEOUT) { $env:BKYSU_CARRIER_ATTEMPT_TIMEOUT = '95' }
if (-not $env:BKYSU_CARRIER_TOTAL_TIMEOUT) { $env:BKYSU_CARRIER_TOTAL_TIMEOUT = '540' }

function Say([string]$m) { Write-Host "[bkysu] $m" }
function Err([string]$m) { [Console]::Error.WriteLine("[bkysu] ERROR: $m") }
function Fail([string]$m, [int]$code = 1) { Err $m; exit $code }

# Runs adb with -s <serial> plus the given argument array; returns stdout as text lines joined by \n.
function Invoke-Adb {
    param([string[]]$AdbArgs)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $script:Adb -s $script:Serial @AdbArgs 2>$null
        $rc = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prev }
    $lines = @($out | ForEach-Object { [string]$_ })
    return @{ rc = $rc; text = ($lines -join "`n") }
}

function Invoke-Shell([string]$cmd) {
    $r = Invoke-Adb @('shell', $cmd)
    return ($r.text -replace "`0", '' -replace "`r", '')
}
function Invoke-ExecOut([string[]]$AdbArgs) {
    $r = Invoke-Adb (@('exec-out') + $AdbArgs)
    return ($r.text -replace "`0", '' -replace "`r", '')
}
function Get-AdbDevices { & $script:Adb devices 2>$null }

# ---------------------------------------------------------------- local payload checks
function Get-Sha256([string]$path) {
    return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Read-Sums([string]$file) {
    $h = @{}
    foreach ($line in (Get-Content -LiteralPath $file)) {
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(\S+)\s*$') { $h[$Matches[2]] = $Matches[1].ToLowerInvariant() }
    }
    return $h
}

# ---------------------------------------------------------------- adb helpers
function Get-State { $r = Invoke-Adb @('get-state'); return $r.text.Trim() }

function Wait-Online([int]$timeoutSec) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while ((Get-Date) -lt $deadline) {
        if ((Get-State) -eq 'device') {
            $ident = Invoke-Shell 'id'
            if ($ident -match 'uid=') { return $true }
        }
        Start-Sleep -Milliseconds 1000
    }
    return $false
}
function Wait-BootCompleted([int]$timeoutSec) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while ((Get-Date) -lt $deadline) {
        if ((Get-State) -eq 'device' -and (Invoke-Shell 'getprop sys.boot_completed').Trim() -eq '1') { return $true }
        Start-Sleep -Milliseconds 1000
    }
    return $false
}

function Select-Serial {
    if (-not [string]::IsNullOrWhiteSpace($script:Serial)) {
        $st = Get-State
        if ($st -ne 'device') { Fail "device selected by -Serial/BKYSU_SERIAL is not in 'device' state (state: $st); authorize USB debugging or reconnect" 3 }
        return
    }
    $devs = @(Get-AdbDevices | Select-Object -Skip 1 | ForEach-Object { if ($_ -match '^(\S+)\s+device\b') { $Matches[1] } })
    if ($devs.Count -eq 0) {
        Err 'no adb device in ''device'' state (check USB debugging authorization):'
        Get-AdbDevices | ForEach-Object { [Console]::Error.WriteLine($_) }
        exit 3
    }
    if ($devs.Count -eq 1) {
        $script:Serial = $devs[0]
        Say 'auto-selected the single connected adb device'
        return
    }
    Err 'multiple adb devices are connected; re-run with -Serial <id> (or set BKYSU_SERIAL):'
    Get-AdbDevices | ForEach-Object { [Console]::Error.WriteLine($_) }
    exit 3
}

function Test-Target {
    if (-not (Wait-Online 90)) { Fail 'device is not online/authorized' 3 }
    if (-not (Wait-BootCompleted 150)) { Fail 'adbd is online but Android has not completed booting (sys.boot_completed != 1)' 3 }
    $ident = Invoke-Shell 'id'
    $kernel = Invoke-Shell 'uname -r'
    $model = Invoke-Shell 'getprop ro.product.model'
    $pname = Invoke-Shell 'getprop ro.product.name'
    $pdev = Invoke-Shell 'getprop ro.product.device'
    Say "target online: kernel=$kernel model=$model product=$pname device=$pdev"
    if ($ident -notmatch 'uid=2000\(shell\)') { Fail "expected uid 2000 shell, got: $ident" 3 }
    if ($ident -match 'uid=0\(') { Fail 'adbd shell already runs as uid 0; expected fresh-boot uid 2000 shell' 3 }
    if (-not $kernel.StartsWith('5.10.43')) { Fail "unsupported kernel release: $kernel (expected 5.10.43)" 3 }
    if ($pname -ne 'BKY-W20N' -and $pdev -ne 'BKY-W20N') {
        Fail "unsupported product: ro.product.name=$pname ro.product.device=$pdev (expected BKY-W20N)" 3
    }
    if ($model -ne 'BKY-W20' -and $model -ne 'BKY-W20N') {
        Fail "unsupported model: ro.product.model=$model (expected BKY-W20 or BKY-W20N)" 3
    }
    $pkg = Invoke-Shell "pm path $($script:ManagerPackage)"
    if ($pkg -notmatch 'package:') { Fail "original KernelSU manager package $($script:ManagerPackage) is not installed ($pkg)" 3 }
    Say 'kernel, product and original KernelSU manager package match the validated target'
}

function Invoke-Push([string]$local, [string]$remote, [string]$label) {
    $ErrorActionPreference = 'Continue'
    $null = & $script:Adb -s $script:Serial push $local $remote 2>$null
    $rc = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($rc -ne 0) { Fail "adb push failed for $label" 4 }
}

function Step-Stage {
    Say "staging payloads under $($script:RemoteRoot)"
    $null = Invoke-Shell "mkdir -p $($script:RemoteBin)"
    # Never remove a pre-existing path here: refuse a collision instead of clobbering it.
    if ((Invoke-Shell "test -d $($script:RemoteBin) && echo ok").Trim() -ne 'ok') {
        Fail "remote staging path $($script:RemoteRoot) exists but is not a directory (or could not be created); remove the conflicting file or use a clean device" 4
    }
    Invoke-Push $script:ModuleLocal $script:ModuleRemote 'bkyksu_remote.ko'
    foreach ($b in $script:Binaries) { Invoke-Push (Join-Path $script:BinDir $b) "$($script:RemoteBin)/$b" $b }
    $null = Invoke-Shell "chmod 644 $($script:ModuleRemote) && chmod 755 $($script:RemoteBin)/carrier $($script:RemoteBin)/ctl $($script:RemoteBin)/getprop $($script:RemoteBin)/sample"
    $remoteList = "$($script:ModuleRemote) $($script:RemoteBin)/carrier $($script:RemoteBin)/ctl $($script:RemoteBin)/getprop $($script:RemoteBin)/sample"
    $out = Invoke-Shell "sha256sum $remoteList"
    $observed = @{}
    foreach ($line in ($out -split "`n")) {
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(\S+)\s*$') { $observed[$Matches[2]] = $Matches[1].ToLowerInvariant() }
    }
    $pairs = @(
        @($script:ModuleRemote, $script:ModuleLocal, 'bkyksu_remote.ko'),
        @("$($script:RemoteBin)/carrier", (Join-Path $script:BinDir 'carrier'), 'carrier'),
        @("$($script:RemoteBin)/ctl", (Join-Path $script:BinDir 'ctl'), 'ctl'),
        @("$($script:RemoteBin)/getprop", (Join-Path $script:BinDir 'getprop'), 'getprop'),
        @("$($script:RemoteBin)/sample", (Join-Path $script:BinDir 'sample'), 'sample')
    )
    foreach ($p in $pairs) {
        if (-not $observed.ContainsKey($p[0])) { Fail "remote hash missing for $($p[0]) (sha256sum output: $out)" 4 }
        $want = Get-Sha256 $p[1]
        if ($observed[$p[0]] -ne $want) { Fail "remote hash mismatch for $($p[2]) (remote $($observed[$p[0]]), local $want)" 4 }
    }
    Say 'remote payload hashes match local files (5 files)'
}

function Get-ManagerPid {
    $out = (Invoke-Shell "pidof $($script:ManagerPackage)").Trim()
    foreach ($tok in ($out -split '\s+')) { if ($tok -match '^\d+$') { return [int]$tok } }
    return $null
}
function Show-Manager {
    $null = Invoke-Shell "am start -W -n $($script:ManagerActivity)"
}
function Confirm-Manager {
    if ($null -ne (Get-ManagerPid)) { return }
    Say 'starting the KernelSU manager'
    Show-Manager
    for ($i = 0; $i -lt 35; $i++) {
        if ($null -ne (Get-ManagerPid)) { return }
        Start-Sleep -Seconds 1
    }
    Fail 'KernelSU manager is not running and could not be started (launch it manually, then re-run)' 5
}

function Get-ProbeReply {
    $reply = Invoke-ExecOut @("$($script:RemoteBin)/ctl", '-c', 'ks')
    if ($reply -match 'slide=0x[0-9a-fA-F]+') { return ($reply.Trim()) }
    return $null
}

function Wait-CarrierReady {
    $attemptsLimit = [int]$env:BKYSU_CARRIER_ATTEMPTS
    $attemptTimeout = [int]$env:BKYSU_CARRIER_ATTEMPT_TIMEOUT
    $totalTimeout = [int]$env:BKYSU_CARRIER_TOTAL_TIMEOUT
    $attempts = 0
    $slot = $null
    $end = (Get-Date).AddSeconds($totalTimeout)
    while ($attempts -lt $attemptsLimit -and (Get-Date) -lt $end) {
        if (-not (Wait-Online 75)) { return $false }
        Confirm-Manager
        $attempts++
        if ($slot) { Say "carrier attempt $attempts (SLOT=$slot)" } else { Say "carrier attempt $attempts" }
        $slotExport = if ($slot) { "export SLOT=$slot; " } else { '' }
        $launch = "cd $($script:RemoteRoot) && rm -f activate.log activate.pid && export PATH=$($script:RemoteBin):/system/bin && $slotExport nohup ./bin/carrier > activate.log 2>&1 < /dev/null & echo `$! > activate.pid"
        $null = Invoke-Shell $launch
        $started = Get-Date
        $retrySlot = $null
        while (((Get-Date) - $started).TotalSeconds -lt $attemptTimeout -and (Get-Date) -lt $end) {
            $log = Invoke-ExecOut @('cat', "$($script:RemoteRoot)/activate.log")
            if ($log -match 'SLOT=(\d+)') {
                $retrySlot = $Matches[1]
                Say "carrier requested a retry on this boot (SLOT=$retrySlot)"
                Start-Sleep -Milliseconds 1000
                break
            }
            if ($log.Contains('[BKYPROXY] ready domain=')) {
                Start-Sleep -Milliseconds 400
                $reply = Get-ProbeReply
                if ($reply) { Say "carrier ready: $reply"; return $true }
            }
            Start-Sleep -Milliseconds 1000
        }
        if ($retrySlot) { $slot = $retrySlot; continue }
        Say "carrier attempt $attempts ended without becoming ready"
        $slot = $null
    }
    return $false
}

function Test-HexLt2p63([string]$hex) {
    $h = $hex.TrimStart('0').ToLowerInvariant()
    if ($h.Length -eq 0) { return $true }
    if ($h.Length -lt 16) { return $true }
    if ($h.Length -gt 16) { return $false }
    return ($h[0] -notmatch '[89a-f]')
}
function Test-NonZeroHex([string]$hex) { return ($hex.TrimStart('0').Length -gt 0) }

function Invoke-LoadModule {
    Say 'opening and retaining the module fd in the carrier'
    $out = Invoke-ExecOut @("$($script:RemoteBin)/ctl", '-c', "kfd $($script:ModuleRemote)")
    $m = [regex]::Match($out, 'kfd-open-rc=0x([0-9a-fA-F]+)')
    if (-not $m.Success) { Fail "kfd did not report kfd-open-rc: $out" 6 }
    $rcHex = $m.Groups[1].Value
    if (-not (Test-HexLt2p63 $rcHex)) { Fail "kfd failed (kfd-open-rc=0x$rcHex): $out" 6 }
    Say "kfd ok (kfd-open-rc=0x$rcHex)"

    Say 're-labelling the retained fd for the init-domain module load'
    $out = Invoke-ExecOut @("$($script:RemoteBin)/ctl", '-c', "kmodload $($script:ModuleRemote)")
    foreach ($bad in @('stage open/task failed', 'no vendor_file SID', 'post-switch open rc=', 'SID allocation failed')) {
        if ($out.Contains($bad)) { Fail "module staging did not reach finit ($bad): $out" 6 }
    }
    if (-not $out.Contains('switched-retained-fd=')) { Fail "module staging did not reach finit (no switched-retained-fd): $out" 6 }
    if (-not $out.Contains('calling finit fd=')) { Fail "module staging did not reach finit (no finit call): $out" 6 }
    if (-not $out.Contains('raw-switch-rc=0x0000000000000000')) { Fail "unexpected credential-switch telemetry: $out" 6 }
    Say 'kmodload ok (retained fd switched and handed to finit)'

    Say 'switching carrier credentials to the cloned init SID'
    $out = Invoke-ExecOut @("$($script:RemoteBin)/ctl", '-c', 'ksys')
    $m = [regex]::Match($out, 'ksys-raw-rc=0x([0-9a-fA-F]+)\s+ksid=0x([0-9a-fA-F]+)')
    if (-not $m.Success) { Fail "ksys did not confirm the credential write: $out" 6 }
    $raw = $m.Groups[1].Value; $ksid = $m.Groups[2].Value
    if (-not (Test-NonZeroHex $raw)) { Fail "ksys raw return is zero: $out" 6 }
    if (-not (Test-HexLt2p63 $raw)) { Fail "ksys raw return looks negative: $out" 6 }
    if (-not (Test-NonZeroHex $ksid)) { Fail "ksys returned a zero SID: $out" 6 }
    Say "ksys ok (init-clone SID 0x$ksid)"

    if ($null -eq (Get-ManagerPid)) {
        Say 'manager exited during carrier bring-up; relaunching it before module load'
        Confirm-Manager
    }

    Say 'calling finit_module on the retained fd'
    $out = Invoke-ExecOut @("$($script:RemoteBin)/ctl", '-c', 'kgo')
    $m = [regex]::Match($out, 'finit fd=0x[0-9a-fA-F]+ rc=0x([0-9a-fA-F]+)')
    if (-not $m.Success) { Fail "kgo did not report the finit result: $out" 6 }
    $frc = $m.Groups[1].Value
    if (-not (Test-NonZeroHex $frc)) { Fail "finit_module failed (rc=0x$frc): $out" 6 }
    Say 'module loaded: finit_module rc=0'
}

function Invoke-PostLoad {
    Say 'restarting the KernelSU manager so it picks up the live module'
    $null = Invoke-Shell "am force-stop $($script:ManagerPackage)"
    Start-Sleep -Seconds 2
    Confirm-Manager
    Start-Sleep -Seconds 2

    $probe = ''
    for ($i = 0; $i -lt 8; $i++) {
        $probe = Invoke-Shell "su -c 'id; cat /proc/self/attr/current'"
        if ($probe.Contains('uid=0(root)')) { break }
        Start-Sleep -Seconds 2
    }
    $probe -split "`n" | ForEach-Object { Write-Host "[bkysu]   $_" }
    if (-not $probe.Contains('uid=0(root)')) { Fail "su did not return uid=0(root): $probe" 7 }
    Say 'root verified: su -c id -> uid=0(root)'

    foreach ($spec in @(@('post-fs-data', 50), @('services', 35), @('boot-completed', 35))) {
        $stage = $spec[0]; $lim = [int]$spec[1] - 5
        $log = "$($script:RemoteRoot)/ksud_$($stage -replace '-', '_').log"
        Say "ksud ${stage}: running"
        $inner = "su -c 'timeout $lim /data/adb/ksud $stage > $log 2>&1; echo rc=`$? >> $log'"
        $null = Invoke-Shell $inner
        $tail = Invoke-Shell "su -c 'tail -n 8 $log'"
        $rcLine = @($tail -split "`n" | Where-Object { $_ -match '^rc=\d+$' } | Select-Object -Last 1)
        if ($rcLine.Count -eq 0) { Fail "ksud $stage produced no exit code (log tail: $($tail -replace "`n", ' '))" 8 }
        $rc = $rcLine[0].Substring(3)
        if ($rc -ne '0') { Err "ksud $stage failed (rc=$rc); log tail:"; ($tail -split "`n") | ForEach-Object { [Console]::Error.WriteLine($_) }; exit 8 }
        Say "ksud ${stage}: ok (rc=0)"
    }

    $mods = Invoke-Shell "su -c '/data/adb/ksud module list'"
    $ids = @([regex]::Matches($mods, '"id"\s*:\s*"([^"]+)"') | ForEach-Object { $_.Groups[1].Value })
    if ($ids.Count -eq 0) { $ids = @('(none reported)') }
    Say ("module list: " + ($ids -join ' '))
}

# ---------------------------------------------------------------- main
$localFiles = @($script:ModuleLocal) + ($script:Binaries | ForEach-Object { Join-Path $script:BinDir $_ })
foreach ($f in $localFiles) { if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Fail "required payload not found: $f" 4 } }
$binSumsFile = Join-Path $script:BinDir 'SHA256SUMS'
$modSumsFile = Join-Path (Split-Path -Parent $script:ModuleLocal) 'SHA256SUMS'
if (-not (Test-Path -LiteralPath $binSumsFile)) { Fail "missing $binSumsFile" 4 }
if (-not (Test-Path -LiteralPath $modSumsFile)) { Fail 'missing prebuilt SHA256SUMS' 4 }
$binSums = Read-Sums $binSumsFile
$modSums = Read-Sums $modSumsFile
if (-not $modSums.ContainsKey('bkyksu_remote.ko')) { Fail 'no SHA256SUMS entry for bkyksu_remote.ko' 4 }
if ((Get-Sha256 $script:ModuleLocal) -ne $modSums['bkyksu_remote.ko']) { Fail 'local payload hash mismatch for bkyksu_remote.ko' 4 }
foreach ($b in $script:Binaries) {
    if (-not $binSums.ContainsKey($b)) { Fail "no SHA256SUMS entry for $b" 4 }
    if ((Get-Sha256 (Join-Path $script:BinDir $b)) -ne $binSums[$b]) { Fail "local payload hash mismatch for $b" 4 }
}
Say 'local payload hashes match SHA256SUMS'

$cmd = Get-Command -Name $Adb -ErrorAction SilentlyContinue
if (-not $cmd) {
    if (-not (Test-Path -LiteralPath $Adb -PathType Leaf)) { Fail "adb executable not found: $Adb (use -Adb or BKYSU_ADB)" 1 }
}
foreach ($v in @($env:BKYSU_CARRIER_ATTEMPTS, $env:BKYSU_CARRIER_ATTEMPT_TIMEOUT, $env:BKYSU_CARRIER_TOTAL_TIMEOUT)) {
    if ($v -notmatch '^\d+$' -or [int]$v -le 0) { Fail 'BKYSU_CARRIER_* environment values must be positive integers' 2 }
}

Select-Serial
Test-Target
Step-Stage

if ($StageOnly) {
    Say "STAGE ONLY OK: 5 files staged and hash-verified under $($script:RemoteRoot); nothing was loaded"
    exit 0
}

Confirm-Manager
if (-not (Wait-CarrierReady)) { Fail "Bootstrap Carrier did not become ready after $($env:BKYSU_CARRIER_ATTEMPTS) attempt(s); reboot the device (fresh boot) and retry" 5 }
Invoke-LoadModule
Invoke-PostLoad
Say 'ACTIVATION OK: bkyksu_remote (BKYsu v1.0.0) loaded; uid-0 su verified; ksud stages completed'
