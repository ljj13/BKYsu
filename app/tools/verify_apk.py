#!/usr/bin/env python3
"""Inspect the unsigned or signed APK for payload scope and release hygiene."""
from __future__ import annotations

import argparse
from pathlib import Path
import zipfile


def main() -> int:
    apk_parser = argparse.ArgumentParser()
    apk_parser.add_argument("--apk", required=True, type=Path)
    apk_parser.add_argument("--expected", action="append", default=[], required=True)
    args = apk_parser.parse_args()

    expected = sorted(args.expected)
    bad_parts = [
        "root" + "d", "bky" + "-su", "bky" + "rd", "bkysu" + "-d11", "legacy" + "-bootstrap",
        "P1" + "09", "P1" + "39", "Round" + "00", "v1" + "83", "v1" + "90", "v1" + "91",
        "v2" + "50", "v3" + "00", "v3" + "10", "root" + "client",
    ]
    forbidden_suffixes = (".keystore", ".jks", ".pk8", ".p12", ".pem", ".key", ".log")
    forbidden_names = {"adbkey", "adbkey.pub", "adbkey.pk8", "local.properties"}

    with zipfile.ZipFile(args.apk) as z:
        infos = z.infolist()
        names = [i.filename for i in infos]
        if len(set(names)) != len(names):
            raise SystemExit("duplicate ZIP entries")
        libs = [i for i in infos if i.filename.startswith("lib/")]
        got = sorted(i.filename for i in libs)
        if got != expected:
            raise SystemExit(f"native payload set mismatch\nexpected={expected}\ngot={got}")
        if any(not i.filename.endswith(".so") for i in libs):
            raise SystemExit("non-.so entry under lib/")
        if any(i.compress_type != zipfile.ZIP_STORED for i in libs):
            raise SystemExit("native payload is compressed; it must be stored")
        for name in names:
            low = name.lower()
            base = low.rsplit("/", 1)[-1]
            if any(part.lower() in low for part in bad_parts):
                raise SystemExit(f"retired marker in APK entry name: {name}")
            if low.endswith(forbidden_suffixes) or base in forbidden_names:
                raise SystemExit(f"signing/secret file in APK: {name}")
            if low.endswith(".dex") and not base.startswith("classes"):
                raise SystemExit(f"unexpected dex entry: {name}")
        dex = sorted(n for n in names if n.endswith(".dex"))
        wanted_dex = ["classes.dex"] + [f"classes{i}.dex" for i in range(2, len(dex) + 1)]
        if dex != wanted_dex:
            raise SystemExit(f"non-contiguous dex entries: {dex}")
        if "AndroidManifest.xml" not in names or "resources.arsc" not in names:
            raise SystemExit("missing AndroidManifest.xml or resources.arsc")
        print(f"APK entries: {len(infos)}; dex: {len(dex)}; stored native libs: {len(libs)}")
        for i in libs:
            print(f"  {i.file_size:>10}  {i.filename}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
