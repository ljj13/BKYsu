#!/usr/bin/env python3
"""Package BKYsu resources, classes*.dex files and stored native payloads."""
from __future__ import annotations

import argparse
from pathlib import Path
import zipfile


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, type=Path, help="resource APK from aapt2")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--dex-dir", required=True, type=Path)
    parser.add_argument("--payload", action="append", default=[], metavar="ENTRY=FILE")
    args = parser.parse_args()

    dex_files = sorted(args.dex_dir.glob("classes*.dex"))
    if not dex_files or not (args.dex_dir / "classes.dex").is_file():
        raise SystemExit("missing primary classes.dex")
    expected_dex = ["classes.dex"] + [f"classes{i}.dex" for i in range(2, len(dex_files) + 1)]
    if [p.name for p in dex_files] != expected_dex:
        raise SystemExit(f"non-contiguous dex output: {[p.name for p in dex_files]}")

    payloads: list[tuple[str, Path]] = []
    for spec in args.payload:
        name, sep, raw = spec.partition("=")
        if not sep or not name.startswith("lib/arm64-v8a/") or not name.endswith(".so"):
            raise SystemExit(f"bad payload entry: {spec}")
        path = Path(raw)
        if not path.is_file():
            raise SystemExit(f"payload missing: {path}")
        payloads.append((name, path))
    if len({name for name, _ in payloads}) != len(payloads):
        raise SystemExit("duplicate payload entry")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(args.input) as src, zipfile.ZipFile(args.output, "w") as dst:
        for old in src.infolist():
            name = old.filename
            if name.endswith(".dex") or name.startswith("META-INF/") or name.startswith("lib/"):
                continue
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 29, 0, 0, 0))
            info.compress_type = old.compress_type
            info.external_attr = old.external_attr
            info.create_system = 0
            dst.writestr(info, src.read(name))

        def add_stored(name: str, data: bytes) -> None:
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 29, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = 0o100644 << 16
            info.create_system = 3
            dst.writestr(info, data)

        for dex in dex_files:
            add_stored(dex.name, dex.read_bytes())
        for name, path in payloads:
            add_stored(name, path.read_bytes())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
