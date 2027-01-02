#!/usr/bin/env python3
"""Source-level release tests plus a pure-JDK identity/fingerprint harness.

The runtime harness is compiled from the real Kotlin sources (AdbClient.kt,
AppConstants.kt, RuntimeTests.kt) with the Kotlin compiler found in --kotlin-lib.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ALLOWED_PAYLOADS = {
    "libbkyone_carrier.so",
    "libbkyone_ctl.so",
    "libbkyone_module.so",
    "libbkyone_getprop.so",
    "libbkyone_sample.so",
}

# Built from fragments so this checker never ships retired markers as literals.
BANNED = [
    "root" + "d",
    "bky" + "-su",
    "bky" + "rd",
    "bkysu" + "-d11",
    "legacy" + "-bootstrap",
    "Roo" + "td" + "Credentials",
    "ROO" + "TD_PORT",
    "AUTHOR" + "IZED_SERIAL",
    "P1" + "09",
    "P1" + "39",
    "v1" + "83",
    "v1" + "90",
    "v1" + "91",
    "v2" + "50",
    "v3" + "00",
    "v3" + "10",
    "org.bky." + "onekey",
    "ro." + "serialno",
    "Build.get" + "Serial",
]
BANNED_RE = [re.compile(re.escape(x), re.IGNORECASE) for x in BANNED]
TRIAL_RE = re.compile(r"\bround[-_ ]?\d+\b", re.IGNORECASE)
TEXT_SUFFIXES = {".kt", ".java", ".xml", ".ps1", ".py", ".md", ".txt", ".gitignore", ".properties", ".json"}
SKIP_DIRS = {".git", "build", "dist", ".signing", ".gradle", ".kotlin", "__pycache__", "runtime"}


def fail(message: str) -> None:
    raise SystemExit("FAIL: " + message)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--app-root", required=True, type=Path)
    parser.add_argument("--kotlin-lib", required=True, type=Path)
    parser.add_argument("--java", required=True)
    parser.add_argument("--apk", type=Path)
    args = parser.parse_args()
    root = args.app_root.resolve()
    checks = 0

    # 1. Release pins parsed from AppConstants.kt and verified against the payloads.
    constants = (root / "src/org/bky/bkysu/AppConstants.kt").read_text(encoding="utf-8")
    pins = re.findall(r'Payload\("([^"]+)",\s*"([0-9a-f]{64})",\s*(\d+)L\)', constants)
    if len(pins) != 5:
        fail(f"expected five payload pins, got {len(pins)}")
    names = {p[0] for p in pins}
    if names != ALLOWED_PAYLOADS:
        fail(f"payload pin set differs: {sorted(names)}")
    checks += 1
    payload_dir = root / "runtime/payloads"
    actual_files = {p.name for p in payload_dir.iterdir() if p.is_file()}
    if actual_files != ALLOWED_PAYLOADS:
        fail(f"payload directory set differs: {sorted(actual_files)}")
    for name, digest, size in pins:
        data = (payload_dir / name).read_bytes()
        if len(data) != int(size) or hashlib.sha256(data).hexdigest() != digest:
            fail(f"payload pin mismatch: {name}")
        checks += 1

    # 2. Manifest and resource identity.
    manifest = (root / "AndroidManifest.xml").read_text(encoding="utf-8")
    for needle in [
        'package="org.bky.bkysu"',
        'android:versionCode="1"',
        'android:versionName="1.0.0"',
        'android:extractNativeLibs="true"',
        'android:name=".MainActivity"',
        'android:name="org.bky.bkysu.KeepAliveService"',
        'android:name="org.bky.bkysu.BootReceiver"',
        'android:name="rikka.shizuku.ShizukuProvider"',
        'android:authorities="org.bky.bkysu.shizuku"',
    ]:
        if needle not in manifest:
            fail(f"manifest is missing {needle}")
        checks += 1

    # 3. Required build/test documentation.
    for rel, needles in {
        "build.ps1": ["$KeystorePath", "$KeystorePassword", "$KeyAlias", "$KeyPassword", "BKYSU_KEYSTORE", "BKYSU_KEYSTORE_PASS", "BKYSU_KEY_ALIAS", "BKYSU_KEY_PASS", "local-release.keystore", "dist/BKYsu-v1.0.0.apk"],
        ".gitignore": [".signing/", "*.keystore", "*.pk8", "*.jks", "build/", "dist/", "*.log"],
        "README.md": ["BKYsu", "1.0.0", "build.ps1", "BKYSU_KEYSTORE"],
    }.items():
        path = root / rel
        if not path.is_file():
            fail(f"missing {rel}")
        text = path.read_text(encoding="utf-8")
        for needle in needles:
            if needle not in text:
                fail(f"{rel} does not document {needle}")
        checks += 1
    # 4. Static source scan for retired names, trial wording and serial reads.
    scanned = 0
    for directory, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for filename in files:
            path = Path(directory) / filename
            if path.suffix.lower() not in TEXT_SUFFIXES and filename != ".gitignore":
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            rel = path.relative_to(root).as_posix()
            scanned += 1
            for rx in BANNED_RE:
                if rx.search(text):
                    fail(f"retired marker in {rel}: {rx.pattern}")
            if TRIAL_RE.search(text):
                fail(f"trial-style wording in {rel}")
    checks += 1
    if scanned < 15:
        fail(f"static scan covered too few files ({scanned})")

    # 5. No local signing keys or logs in tracked source areas (ignored directories excluded).
    for directory, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for filename in files:
            low = filename.lower()
            if low.endswith((".keystore", ".jks", ".pk8", ".pem", ".key", ".log")):
                fail(f"secret/log file in source area: {Path(directory, filename).relative_to(root)}")
    checks += 1

    # 6. Third-party notice and license text.
    notices = root / "third_party/THIRD_PARTY_NOTICES.md"
    license_text = root / "third_party/licenses/Apache-2.0.txt"
    if not notices.is_file() or "Shizuku" not in notices.read_text(encoding="utf-8"):
        fail("Shizuku notice missing")
    if not license_text.is_file() or "Apache License" not in license_text.read_text(encoding="utf-8"):
        fail("Apache-2.0 license text missing")
    checks += 1

    # 7. Optional APK listing check.
    if args.apk:
        if not args.apk.is_file():
            fail(f"APK missing: {args.apk}")
        with zipfile.ZipFile(args.apk) as z:
            names = set(z.namelist())
            expected = {f"lib/arm64-v8a/{n}" for n in ALLOWED_PAYLOADS}
            got = {n for n in names if n.startswith("lib/")}
            if got != expected:
                fail(f"APK native payload set differs: {sorted(got)}")
            for n in expected:
                src = payload_dir / Path(n).name
                if hashlib.sha256(z.read(n)).hexdigest() != hashlib.sha256(src.read_bytes()).hexdigest():
                    fail(f"APK payload differs from source: {n}")
            if "classes.dex" not in names or "AndroidManifest.xml" not in names:
                fail("APK lacks dex or manifest")
            for n in names:
                low = n.lower()
                if n.startswith("lib/") and not n.endswith(".so"):
                    fail(f"bad native entry: {n}")
                if low.endswith((".keystore", ".jks", ".pk8", ".pem", ".log")) or "adbkey" in low:
                    fail(f"secret/log entry in APK: {n}")
        checks += 1

    # 8. Compile and run the pure-JDK runtime harness against the real Kotlin sources.
    kotlin_lib = args.kotlin_lib.resolve()
    compilers = sorted(kotlin_lib.glob("kotlin-compiler-embeddable-*.jar"))
    stdlibs = sorted(kotlin_lib.glob("kotlin-stdlib-*.jar"))
    if not compilers or not stdlibs:
        fail(f"kotlin-compiler-embeddable-*.jar / kotlin-stdlib-*.jar not found in {kotlin_lib}")
    if compilers[0].stat().st_size == 0 or stdlibs[0].stat().st_size == 0:
        fail("Kotlin compiler or stdlib jar is empty")
    stdlib = stdlibs[0]
    if not (kotlin_lib / "kotlin-compiler-embeddable.properties").is_file():
        # Still usable when only the jars are present.
        pass
    temp = Path(tempfile.mkdtemp(prefix="bkysu-tests-"))
    try:
        out = temp / "classes"
        out.mkdir(parents=True, exist_ok=True)
        sources = [
            root / "src/org/bky/bkysu/AdbClient.kt",
            root / "src/org/bky/bkysu/AppConstants.kt",
            root / "tests/RuntimeTests.kt",
        ]
        for s in sources:
            if not s.is_file():
                fail(f"runtime harness source missing: {s}")
        cmd = [
            args.java,
            "-cp", os.path.join(str(kotlin_lib), "*"),
            "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
            "-no-stdlib", "-no-reflect", "-jvm-target", "1.8", "-nowarn",
            "-classpath", str(stdlib), "-d", str(out),
        ] + [str(s) for s in sources]
        proc = subprocess.run(cmd, text=True, capture_output=True)
        if proc.returncode != 0:
            sys.stderr.write(proc.stdout + proc.stderr)
            fail("runtime test compilation failed")
        proc = subprocess.run(
            [args.java, "-cp", str(out) + os.pathsep + str(stdlib), "org.bky.bkysu.RuntimeTests"],
            text=True, capture_output=True,
        )
        if proc.returncode != 0:
            sys.stderr.write(proc.stdout + proc.stderr)
            fail("runtime tests failed")
        if proc.stdout.strip():
            print(proc.stdout.strip())
        checks += 1
    finally:
        shutil.rmtree(temp, ignore_errors=True)

    print(f"run_tests.py: {checks} checks passed; {scanned} text files scanned.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
