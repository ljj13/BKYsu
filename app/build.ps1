param(
    [string]$Sdk = "",
    [string]$JavaHome = "",
    [string]$KeystorePath = "",
    [string]$KeystorePassword = "",
    [string]$KeyAlias = "",
    [string]$KeyPassword = "",
    [string]$Output = "dist/BKYsu-v1.0.1.apk",
    [string]$Python = "",
    [string]$KotlinLib = "",
    [switch]$SkipTests,
    [switch]$KeepIntermediates
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$isWin = ($env:OS -eq "Windows_NT")
$sep = [IO.Path]::PathSeparator
$exe = if ($isWin) { ".exe" } else { "" }
$bat = if ($isWin) { ".bat" } else { "" }

if ($Sdk) {
    if (-not (Test-Path (Join-Path $Sdk "platforms")) -or -not (Test-Path (Join-Path $Sdk "build-tools"))) {
        throw "Android SDK not found at -Sdk path (need platforms and build-tools)."
    }
    $Sdk = (Resolve-Path $Sdk).Path
} else {
    $candidates = @($env:ANDROID_SDK_ROOT, $env:ANDROID_HOME)
    if ($isWin) {
        if ($env:LOCALAPPDATA) { $candidates += (Join-Path $env:LOCALAPPDATA "Android\Sdk") }
        if ($env:USERPROFILE) { $candidates += (Join-Path $env:USERPROFILE "AppData\Local\Android\Sdk") }
    } else {
        if ($env:HOME) {
            $candidates += (Join-Path $env:HOME "Android/Sdk")
            $candidates += (Join-Path $env:HOME "Library/Android/sdk")
        }
        $candidates += @("/opt/android-sdk", "/opt/android/sdk", "/usr/local/lib/android/sdk", "/usr/lib/android-sdk")
    }
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path (Join-Path $candidate "platforms")) -and (Test-Path (Join-Path $candidate "build-tools"))) {
            $Sdk = (Resolve-Path $candidate).Path
            break
        }
    }
    if (-not $Sdk) {
        throw "Android SDK not found. Pass -Sdk <path containing platforms and build-tools>, or set ANDROID_SDK_ROOT / ANDROID_HOME."
    }
}

if ($JavaHome) {
    if (-not (Test-Path (Join-Path $JavaHome "bin\javac$($exe)")) -and -not (Test-Path (Join-Path $JavaHome "bin/javac$($exe)"))) {
        throw "JDK not found at -JavaHome path (need bin/javac)."
    }
    $JavaHome = (Resolve-Path $JavaHome).Path
} else {
    $candidates = @($env:JAVA_HOME)
    $onPath = Get-Command "javac$($exe)" -ErrorAction SilentlyContinue
    if ($onPath) { $candidates += (Split-Path (Split-Path $onPath.Source -Parent) -Parent) }
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path (Join-Path $candidate "bin/javac$($exe)")) -or ($candidate -and (Test-Path (Join-Path $candidate "bin\javac$($exe)")))) {
            $JavaHome = (Resolve-Path $candidate).Path
            break
        }
    }
    if (-not $JavaHome) {
        throw "JDK not found. Pass -JavaHome <path containing bin/javac>, or set JAVA_HOME."
    }
}

if (-not $Python) {
    foreach ($name in @("python", "python3")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd) { $Python = $cmd.Source; break }
    }
}
if (-not $Python -or -not (Test-Path $Python)) { throw "Python 3 not found. Put python on PATH or pass -Python <path>." }
$Python = (Resolve-Path $Python).Path

if (-not $KotlinLib) {
    $candidates = @()
    if ($env:KOTLIN_LIB) { $candidates += $env:KOTLIN_LIB }
    if ($env:GRADLE_HOME) { $candidates += (Join-Path $env:GRADLE_HOME "lib") }
    $gradleHomes = @()
    if ($env:GRADLE_USER_HOME) { $gradleHomes += $env:GRADLE_USER_HOME }
    if ($env:USERPROFILE) { $gradleHomes += (Join-Path $env:USERPROFILE ".gradle") }
    foreach ($homeDir in $gradleHomes) {
        $dists = Join-Path $homeDir "wrapper\dists"
        if (Test-Path $dists) {
            $found = Get-ChildItem $dists -Recurse -Filter "kotlin-compiler-embeddable-*.jar" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
            if ($found) { $candidates += $found.DirectoryName }
        }
    }
    foreach ($candidate in $candidates) {
        if (-not $candidate -or -not (Test-Path $candidate)) { continue }
        $compiler = Get-ChildItem -LiteralPath $candidate -Filter "kotlin-compiler-embeddable-*.jar" -File -ErrorAction SilentlyContinue | Select-Object -First 1
        $stdlib = Get-ChildItem -LiteralPath $candidate -Filter "kotlin-stdlib-*.jar" -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^kotlin-stdlib-[0-9]' } | Select-Object -First 1
        if ($compiler -and $stdlib) { $KotlinLib = (Resolve-Path $candidate).Path; break }
    }
    if (-not $KotlinLib) {
        throw "Kotlin compiler not found. Pass -KotlinLib <dir containing kotlin-compiler-embeddable-*.jar and kotlin-stdlib-*.jar>, or set KOTLIN_LIB, or have a Gradle distribution under GRADLE_USER_HOME."
    }
}
$KotlinLib = (Resolve-Path $KotlinLib).Path
$kotlinCompilers = @(Get-ChildItem -LiteralPath $KotlinLib -Filter "kotlin-compiler-embeddable-*.jar" -File -ErrorAction SilentlyContinue | Sort-Object Name)
$kotlinStdlibs = @(Get-ChildItem -LiteralPath $KotlinLib -Filter "kotlin-stdlib-*.jar" -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^kotlin-stdlib-[0-9]' } | Sort-Object Name)
if ($kotlinCompilers.Count -ne 1 -or $kotlinStdlibs.Count -ne 1) {
    throw "KotlinLib must contain kotlin-compiler-embeddable-*.jar and kotlin-stdlib-*.jar: $KotlinLib"
}
$kotlinCompilerJar = $kotlinCompilers[0]
$kotlinStdlibJar = $kotlinStdlibs[0]

$buildToolsRoot = Join-Path $Sdk "build-tools"
$buildTools = Get-ChildItem $buildToolsRoot -Directory | Sort-Object { try { [version]$_.Name } catch { [version]"0.0" } } -Descending | Select-Object -First 1
$platforms = Get-ChildItem (Join-Path $Sdk "platforms") -Directory | Where-Object { $_.Name -match "^android-\d+$" } | Sort-Object { [int]($_.Name -replace "^android-", "") } -Descending
$platform = $platforms | Where-Object { $_.Name -eq "android-35" } | Select-Object -First 1
if (-not $platform) { $platform = $platforms | Select-Object -First 1 }
if (-not $buildTools -or -not $platform) { throw "A build-tools directory and a stable Android platform jar are required." }
$androidJar = Join-Path $platform.FullName "android.jar"
$aapt2 = Join-Path $buildTools.FullName "aapt2$($exe)"
$d8 = Join-Path $buildTools.FullName "d8$($bat)"
$zipalign = Join-Path $buildTools.FullName "zipalign$($exe)"
$apksigner = Join-Path $buildTools.FullName "apksigner$($bat)"
$javaBin = Join-Path $JavaHome "bin"
$java = Join-Path $javaBin "java$($exe)"
$javac = Join-Path $javaBin "javac$($exe)"
$keytool = Join-Path $javaBin "keytool$($exe)"
$jar = Join-Path $javaBin "jar$($exe)"
foreach ($tool in @($java, $javac, $keytool, $jar, $aapt2, $d8, $zipalign, $apksigner)) {
    if (-not (Test-Path $tool)) { throw "Required build tool missing: $tool" }
}
$env:JAVA_HOME = $JavaHome
$env:ANDROID_HOME = $Sdk
$env:PATH = $javaBin + $sep + $env:PATH

$srcRoot = Join-Path $root "src"
$resRoot = Join-Path $root "res"
$manifest = Join-Path $root "AndroidManifest.xml"
$payloadRoot = Join-Path $root "runtime\payloads"
$shizukuRoot = Join-Path $root "runtime\shizuku"
$buildDir = Join-Path $root "build"
$genDir = Join-Path $buildDir "gen"
$classesDir = Join-Path $buildDir "classes"
$dexDir = Join-Path $buildDir "dex"
Remove-Item $buildDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $genDir, $classesDir, $dexDir | Out-Null
$apk = if ([IO.Path]::IsPathRooted($Output)) { $Output } else { Join-Path $root $Output }
$apk = [IO.Path]::GetFullPath($apk)

Write-Host "1/9 verify pinned payload set against AppConstants.kt"
$constantsText = [IO.File]::ReadAllText((Join-Path $srcRoot "org\bky\bkysu\AppConstants.kt"))
$payloadRx = [regex]'Payload\("([^"]+)",\s*"([0-9a-f]{64})",\s*(\d+)L\)'
$payloadMatches = $payloadRx.Matches($constantsText)
if ($payloadMatches.Count -ne 5) { throw "Expected exactly five pinned payloads in AppConstants.kt, found $($payloadMatches.Count)." }
$allowed = @("libbkyone_carrier.so", "libbkyone_ctl.so", "libbkyone_module.so", "libbkyone_getprop.so", "libbkyone_sample.so")
$payloads = @()
foreach ($m in $payloadMatches) {
    $name = $m.Groups[1].Value
    $expected = $m.Groups[2].Value
    $expectedSize = [long]$m.Groups[3].Value
    if ($allowed -notcontains $name) { throw "Unexpected payload name in AppConstants.kt: $name" }
    if (@($payloads | Where-Object { $_.Name -eq $name }).Count -gt 0) { throw "Duplicate payload pin: $name" }
    $source = Join-Path $payloadRoot $name
    if (-not (Test-Path $source)) { throw "Payload missing: $source" }
    $actualSize = (Get-Item -LiteralPath $source).Length
    $actual = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualSize -ne $expectedSize) { throw "Payload size mismatch for ${name}: expected $expectedSize, got $actualSize" }
    if ($actual -ne $expected) { throw "Payload SHA-256 mismatch for ${name}: expected $expected, got $actual" }
    $payloads += [pscustomobject]@{ Name = $name; Path = (Resolve-Path $source).Path; Sha256 = $actual; Size = $actualSize }
    Write-Host "  verified $name $actual ($actualSize bytes)"
}
$pinnedSet = (@($payloads | ForEach-Object { $_.Name } | Sort-Object) -join ",")
$allowedSet = (@($allowed | Sort-Object) -join ",")
if ($pinnedSet -ne $allowedSet) {
    throw "The pinned payload set does not match the release manifest."
}

if (-not $SkipTests) {
    Write-Host "2/9 run source-level tests"
    & $Python (Join-Path $root "tests\run_tests.py") --app-root $root --kotlin-lib $KotlinLib --java $java
    if ($LASTEXITCODE -ne 0) { throw "Source-level tests failed" }
} else {
    Write-Host "2/9 source-level tests skipped (-SkipTests)"
}

Write-Host "3/9 compile resources with $($buildTools.Name)"
$resZip = Join-Path $buildDir "res.zip"
& $aapt2 compile --dir $resRoot -o $resZip
if ($LASTEXITCODE -ne 0) { throw "aapt2 compile failed" }
$baseApk = Join-Path $buildDir "base-unsigned.apk"
& $aapt2 link -o $baseApk -I $androidJar --manifest $manifest --min-sdk-version 28 --target-sdk-version 28 --java $genDir $resZip
if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed" }

Write-Host "4/9 compile R.java and Kotlin sources"
$apiJar = (Resolve-Path (Join-Path $shizukuRoot "api-13.1.5-runtime.jar")).Path
$providerJar = (Resolve-Path (Join-Path $shizukuRoot "provider-13.1.5-runtime.jar")).Path
$aidlJar = (Resolve-Path (Join-Path $shizukuRoot "aidl-13.1.5-classes.jar")).Path
foreach ($dependency in @($apiJar, $providerJar, $aidlJar)) {
    if (-not (Test-Path $dependency)) { throw "Missing vendored Shizuku runtime jar: $dependency" }
}
$rJava = Join-Path $genDir "org\bky\bkysu\R.java"
if (-not (Test-Path $rJava)) { throw "aapt2 did not generate R.java" }
& $javac -encoding UTF-8 -source 8 -target 8 -Xlint:-options -nowarn -d $classesDir $rJava
if ($LASTEXITCODE -ne 0) { throw "javac (R.java) failed" }
$sources = @(Get-ChildItem $srcRoot -Recurse -Filter *.kt | ForEach-Object FullName)
if ($sources.Count -lt 18) { throw "Kotlin source list is incomplete." }
$appClasspath = @($androidJar, $classesDir, $apiJar, $providerJar, $aidlJar, $kotlinStdlibJar.FullName) -join $sep
$compilerClasspath = Join-Path $KotlinLib "*"
$kotlincArgs = @("-cp", $compilerClasspath, "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-no-stdlib", "-no-reflect",
    "-jvm-target", "1.8", "-nowarn", "-classpath", $appClasspath, "-d", $classesDir) + $sources
& $java @kotlincArgs
if ($LASTEXITCODE -ne 0) { throw "kotlinc failed" }

Write-Host "5/9 dex application and Shizuku runtime classes"
$classesJar = Join-Path $buildDir "classes.jar"
& $jar cf $classesJar -C $classesDir .
if ($LASTEXITCODE -ne 0) { throw "jar failed" }
$d8Log = Join-Path $buildDir "d8.log"
& $d8 --release --lib $androidJar --min-api 28 --output $dexDir $classesJar $apiJar $providerJar $aidlJar $kotlinStdlibJar.FullName *> $d8Log
$d8Code = $LASTEXITCODE
if ($d8Code -ne 0) {
    Get-Content $d8Log -ErrorAction SilentlyContinue | Select-Object -Last 30 | ForEach-Object { Write-Host $_ }
    throw "d8 failed with exit code $d8Code"
}

Write-Host "6/9 package resources, dex and stored native payloads"
$packArgs = @((Join-Path $root "tools\package_apk.py"), "--input", $baseApk, "--output", (Join-Path $buildDir "unaligned.apk"), "--dex-dir", $dexDir)
foreach ($p in $payloads) {
    $packArgs += @("--payload", "lib/arm64-v8a/$($p.Name)=$($p.Path)")
}
& $Python @packArgs
if ($LASTEXITCODE -ne 0) { throw "APK packaging failed" }

Write-Host "7/9 align APK"
$unalignedApk = Join-Path $buildDir "unaligned.apk"
$alignedApk = Join-Path $buildDir "aligned.apk"
& $zipalign -p -f 4 $unalignedApk $alignedApk
if ($LASTEXITCODE -ne 0) { throw "zipalign failed" }

Write-Host "8/9 sign APK"
$stagingSigningDir = Join-Path $root ".signing"
$ks = $KeystorePath
if (-not $ks) { $ks = $env:BKYSU_KEYSTORE }
$ksPass = $KeystorePassword
if (-not $ksPass) { $ksPass = $env:BKYSU_KEYSTORE_PASS }
$alias = $KeyAlias
if (-not $alias) { $alias = $env:BKYSU_KEY_ALIAS }
$keyPass = $KeyPassword
if (-not $keyPass) { $keyPass = $env:BKYSU_KEY_PASS }
if (-not $ks) {
    New-Item -ItemType Directory -Force $stagingSigningDir | Out-Null
    $ks = Join-Path $stagingSigningDir "local-release.keystore"
    $passwordFile = Join-Path $stagingSigningDir "local-release.password"
    if (-not $alias) { $alias = "bkysu-local" }
    if (Test-Path $ks) {
        if (-not $ksPass) {
            if (-not (Test-Path $passwordFile)) { throw "Local signing keystore exists but its ignored password file is missing. Remove .signing/local-release.keystore or pass -KeystorePassword." }
            $ksPass = (Get-Content -Raw -Encoding UTF8 $passwordFile).Trim()
        }
    } else {
        if (-not $ksPass) {
            $ksPass = [Guid]::NewGuid().ToString("N") + [Guid]::NewGuid().ToString("N").Substring(0, 12)
        }
        [IO.File]::WriteAllText($passwordFile, $ksPass, (New-Object Text.UTF8Encoding($false)))
        if (-not $isWin) { & chmod 600 $passwordFile }
        & $keytool -genkeypair -keystore $ks -storepass $ksPass -keypass $ksPass -alias $alias -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=BKYsu Local Release, O=BKYsu, C=CN"
        if ($LASTEXITCODE -ne 0) { throw "keytool failed while generating the local signing key." }
        Write-Host "  generated ignored local signing key at $ks (not a production identity)"
    }
    if (-not $keyPass) { $keyPass = $ksPass }
    Write-Host "  signing with ignored local key (alias $alias)"
} else {
    if (-not [IO.Path]::IsPathRooted($ks)) { $ks = Join-Path $root $ks }
    if (-not (Test-Path $ks)) { throw "Keystore not found: $ks" }
    if (-not $ksPass) { throw "A keystore password is required. Pass -KeystorePassword, set BKYSU_KEYSTORE_PASS, or omit -KeystorePath to use the ignored local signing key." }
    if (-not $alias) { $alias = "bkysu" }
    if (-not $keyPass) { $keyPass = $ksPass }
    Write-Host "  signing with configured keystore (alias $alias)"
}
New-Item -ItemType Directory -Force (Split-Path $apk -Parent) | Out-Null
& $apksigner sign --ks $ks --ks-key-alias $alias --ks-pass "pass:$ksPass" --key-pass "pass:$keyPass" --out $apk $alignedApk
if ($LASTEXITCODE -ne 0) { throw "apksigner failed" }

Write-Host "9/9 verify signature, alignment, package identity and payload scope"
& $apksigner verify --verbose --print-certs $apk
if ($LASTEXITCODE -ne 0) { throw "signature verification failed" }
& $zipalign -c -p 4 $apk
if ($LASTEXITCODE -ne 0) { throw "zipalign check failed" }
$badging = (& $aapt2 dump badging $apk 2>&1) | Out-String
if ($LASTEXITCODE -ne 0) { throw "aapt2 dump badging failed" }
if ($badging -notmatch "package: name='org\.bky\.bkysu' versionCode='2' versionName='1\.0\.1'") {
    throw "APK identity does not match org.bky.bkysu / versionCode 2 / versionName 1.0.1."
}
$badging -split "`r?`n" | Where-Object { $_ -match "^package:|^sdkVersion:|^targetSdkVersion:|^application-label:|^launchable-activity:|^native-code:" } | ForEach-Object { Write-Host $_ }
$verifyArgs = @((Join-Path $root "tools\verify_apk.py"), "--apk", $apk)
foreach ($p in $payloads) { $verifyArgs += @("--expected", "lib/arm64-v8a/$($p.Name)") }
& $Python @verifyArgs
if ($LASTEXITCODE -ne 0) { throw "APK contents verification failed" }

$hash = (Get-FileHash -LiteralPath $apk -Algorithm SHA256).Hash.ToLowerInvariant()
$length = (Get-Item -LiteralPath $apk).Length
if (-not $SkipTests) {
    & $Python (Join-Path $root "tests\run_tests.py") --app-root $root --kotlin-lib $KotlinLib --java $java --apk $apk | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Post-build tests failed" }
}
Write-Host "APK: $apk"
Write-Host "Bytes: $length"
Write-Host "SHA-256: $hash"
if (-not $KeepIntermediates) { Remove-Item $buildDir -Recurse -Force -ErrorAction SilentlyContinue }
