#!/usr/bin/env python3
"""BKYsu release artifact consistency check (pure Python 3 standard library).

Verifies, without any device or network access:
  1. the pinned Kernel Module ships in the repository exactly once as
     kernel/prebuilt/bkyksu_remote.ko, and no other .ko file exists anywhere
     in the repository tree;
  2. the module embedded in the Android app payloads (app/runtime/payloads)
     is byte-identical to the prebuilt module;
  3. both copies hash to the pinned SHA-256.

Usage:
    python tools/verify_artifacts.py [--repo <staging root>]
                                     [--json <report path>]
                                     [--app-module <path relative to repo>]

Exit status: 0 = PASS, 1 = FAIL, 2 = usage error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

# SHA-256 of the released Kernel Module (bkyksu_remote.ko).
PINNED_SHA256 = "6832e856193d5a8de5182f5b78b4d9a81d7e4399019942dc7ac1105cd2dab932"

KERNEL_MODULE_REL = "kernel/prebuilt/bkyksu_remote.ko"
PAYLOAD_DIR_REL = "app/runtime/payloads"
MODULE_SUFFIXES = (".so", ".ko")
MODULE_NAME_HINTS = ("module",)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def walk_files(repo: Path):
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for fn in filenames:
            yield Path(dirpath) / fn


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="verify_artifacts.py", description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--json", dest="json_path", default=None)
    ap.add_argument("--app-module", default=None,
                    help="explicit app payload module path relative to the repo")
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print("verify_artifacts: repo root not found: %s" % repo, file=sys.stderr)
        return 2

    checks = []

    def check(name, ok, detail):
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    ko_files = sorted(p.relative_to(repo).as_posix() for p in walk_files(repo) if p.suffix == ".ko")
    kernel_ko = repo / KERNEL_MODULE_REL
    check("kernel module present", kernel_ko.is_file(), KERNEL_MODULE_REL)
    check("only one .ko in the repository", ko_files == [KERNEL_MODULE_REL],
          "found: %s" % (", ".join(ko_files) if ko_files else "(none)"))

    kernel_hash = None
    kernel_size = None
    if kernel_ko.is_file():
        kernel_hash = sha256_file(kernel_ko)
        kernel_size = kernel_ko.stat().st_size
        check("prebuilt module matches pinned SHA-256", kernel_hash == PINNED_SHA256,
              "sha256=%s" % kernel_hash)
    else:
        check("prebuilt module matches pinned SHA-256", False, "module missing")

    payload_dir = repo / PAYLOAD_DIR_REL
    module_candidates = []
    if args.app_module:
        module_candidates = [repo / args.app_module]
    elif payload_dir.is_dir():
        for p in sorted(payload_dir.iterdir()):
            if not p.is_file():
                continue
            if p.suffix.lower() not in MODULE_SUFFIXES:
                continue
            if any(h in p.name.lower() for h in MODULE_NAME_HINTS) and "modc" not in p.name.lower():
                module_candidates.append(p)
    check("exactly one module in %s" % PAYLOAD_DIR_REL, len(module_candidates) == 1,
          "found: %s" % (", ".join(p.relative_to(repo).as_posix() for p in module_candidates if p.is_relative_to(repo))
                         if module_candidates else "(none)"))

    if len(module_candidates) == 1 and module_candidates[0].is_file() and kernel_hash is not None:
        app_mod = module_candidates[0]
        app_hash = sha256_file(app_mod)
        try:
            rel = app_mod.relative_to(repo).as_posix()
        except ValueError:
            rel = str(app_mod)
        check("app payload module identical to prebuilt module",
              app_hash == kernel_hash and app_mod.stat().st_size == kernel_size,
              "%s sha256=%s size=%d" % (rel, app_hash, app_mod.stat().st_size))
        check("app payload module matches pinned SHA-256", app_hash == PINNED_SHA256,
              "sha256=%s" % app_hash)
    else:
        check("app payload module identical to prebuilt module", False, "module not resolved")
        check("app payload module matches pinned SHA-256", False, "module not resolved")

    passed = all(c["ok"] for c in checks)
    print("BKYsu artifact verification")
    print("  repo: %s" % repo)
    print("  pinned SHA-256: %s" % PINNED_SHA256)
    if kernel_hash:
        print("  kernel module:  %s (%d bytes)" % (KERNEL_MODULE_REL, kernel_size))
    for c in checks:
        print("  [%s] %s -- %s" % ("PASS" if c["ok"] else "FAIL", c["name"], c["detail"]))
    print("RESULT: %s" % ("PASS" if passed else "FAIL"))

    if args.json_path:
        jp = Path(args.json_path)
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(json.dumps({
            "repo": str(repo),
            "pinned_sha256": PINNED_SHA256,
            "kernel_module": {"path": KERNEL_MODULE_REL, "sha256": kernel_hash, "size": kernel_size},
            "checks": checks,
            "pass": passed,
        }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
