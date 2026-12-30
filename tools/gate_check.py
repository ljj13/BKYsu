#!/usr/bin/env python3
"""BKYsu release gate: zero-tolerance scanner for the files that would be committed.

Pure Python 3 standard library. Usage:

    python tools/gate_check.py [--repo <staging root>] [--extra <pattern file>]
                               [--json <report.json>] [--max-hits N] [extra paths...]

What is scanned
  * every file returned by ``git ls-files --cached --others --exclude-standard``
    (works in a repository with no commits yet); ``.git/`` is never scanned;
  * plus any extra file or directory paths given on the command line.
  * raw bytes are decoded as latin-1 (byte transparent) and, when a file looks
    like UTF-16 text, as UTF-16 as well; non-text payloads are scanned too.

Categories (all must be zero for PASS)
  device-serial      literal serials / tokens / OS user names supplied at run time
                     through --extra <file> or BKYSU_GATE_EXTRA_PATTERNS
                     (lines "serial=<literal>" or "device=<literal>").
                     The values themselves never live in this file and are
                     never echoed in the report.
  internal-codename  internal engineering tags (case-insensitive, bounded).
  private-key        PEM private key blocks in content; key file names and
                     signing directories (actual files only, ignore rules in
                     .gitignore are not flagged).
  log-artifact       log / evidence files: .log .png .dmesg .bin .klog ...,
                     screenshot names, runs/evidence/logs directories, and
                     in-content kernel or logcat capture patterns.
  host-path          user-specific absolute paths: drive-letter user profiles,
                     /home/<name>/ /Users/<name>/ and other fixed drive paths.
  legacy             retired component / runtime names.
  legacy-auth-symbol retired authorization symbol name.
  extra-secret       tokens supplied via --extra as "token=<literal>" or
                     "re:<regex>" (category label only).
  host-path          also receives "user=<literal>" / "path=<literal>" lines.

Self exclusion
  This scanner contains the banned words as pattern definitions, so its own
  path (tools/gate_check.py) is excluded from content checks only. Its file
  name is still checked and every other file is checked in full.

Exit status: 0 = PASS (every category zero), 1 = FAIL, 2 = usage error.
"""

from __future__ import annotations

import argparse
import bisect
import json
import os
import re
import subprocess
import sys
from pathlib import Path

CATEGORY_ORDER = [
    "device-serial",
    "internal-codename",
    "private-key",
    "log-artifact",
    "host-path",
    "legacy",
    "legacy-auth-symbol",
]

SELF_RELPATH = "tools/gate_check.py"

# ---------------------------------------------------------------------------
# content rules
# ---------------------------------------------------------------------------

# Internal engineering tags. Kept bounded so semantic versions such as
# "v1.0.0" or "v2.10.3" never match (the look-arounds reject a following or
# preceding dot, letter or digit). The vNNN rule is lower-case and
# case-sensitive on purpose: toolchain symbols such as _ZNSt3_V214error_category
# are not internal tags.
_CODENAME_RULES = [
    ("codename-p", re.compile(r"(?i)(?<![0-9a-z])p(?:109|139)(?![0-9a-z])")),
    (
        "codename-v",
        re.compile(r"(?<![0-9A-Za-z_.])v(?:18[3-9]|19\d|2\d\d|300|310)(?![0-9A-Za-z_.])"),
    ),
    ("codename-round", re.compile(r"(?i)(?<![0-9a-z])round[\s_-]*\d+(?![0-9a-z])")),
]

_PRIVATE_KEY_RULES = [
    # A real PEM private key: BEGIN line, optional RFC 1421 headers, at least
    # two base64 body lines, then the matching END line. Source code that only
    # builds the "-----BEGIN ... PRIVATE KEY-----" header string is not a key.
    (
        "pem-private-key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\r\n]+"
            r"(?:[A-Za-z-]+:[^\r\n]*[\r\n]+)*"
            r"(?:[A-Za-z0-9+/=]{20,}[\r\n]+){2,}"
            r"-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    ("putty-private-key", re.compile(r"PuTTY-User-Key-File-\d+")),
]

_LEGACY_RULES = [
    ("legacy-runtime", re.compile(r"(?i)rootd")),
    ("legacy-name", re.compile(r"(?i)bky[- ]su(?![a-z])")),
    ("legacy-bootstrap", re.compile(r"(?i)legacy[-_ ]bootstrap")),
]

_LEGACY_SYMBOL_RULES = [
    ("legacy-auth-symbol", re.compile(r"AUTHORIZED_SERIAL", re.IGNORECASE)),
]

# Host specific paths. Captured user-name segments are compared with a
# placeholder allow-list before a finding is recorded.
_WIN_PROFILE_RE = re.compile(r"(?i)(?<![0-9a-z])[a-z]:[\\/]+Users[\\/]+([^\\/\s\"'<>|:;,)]+)")
_WIN_ANY_RE = re.compile(
    r"(?i)(?<![0-9a-z])[a-z]:[\\/]+([A-Za-z0-9_.<%~$-][A-Za-z0-9_.<>/\\%~$-]*)"
)
_WSL_PROFILE_RE = re.compile(r"(?i)/mnt/[a-z]/Users/([^/\s\"'<>:;,)]+)")
_HOME_RE = re.compile(r"(?i)(?<![\w/])/home/([^/\s\"'<>:;,)]+)")
_MAC_HOME_RE = re.compile(r"(?<![\w/])/Users/([^/\s\"'<>:;,)]+)")

_PLACEHOLDERS = {
    "user", "username", "name", "you", "yourname", "your-name", "your-user",
    "example", "runner", "ubuntu", "dev", "<user>",
    "<name>", "<username>", "<user-name>", "public", "shared", "guest",
    "$user", "${user}", "%username%",
}
_DRIVE_ALLOW_FIRST = {
    "windows", "program", "programdata", "android", "androidsdk", "sdk",
    "java", "jdk", "python", "tools", "mingw64", "msys64", "cygwin64",
    "llvm", "build-tools", "platforms", "system32", "temp", "tmp", "path",
    "secure",  # documentation placeholder example ("D:\secure\<file>")

    "users",  # deeper user check is done by the profile rule
}

# In-content captured logs: line oriented rules fire only when enough lines
# match; explicit markers fire on the first occurrence.
_LOGCAT_LINE_RE = re.compile(
    r"(?m)^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3,}\s+\d+\s+\d+\s+[VDIWEFS]\s"
)
_KLOG_LINE_RE = re.compile(r"(?m)^\[\s*\d+\.\d+\]\s")
_PRINTK_LINE_RE = re.compile(r"(?m)^<\d+>\[[^\]]*\]\s")
_LOGCAT_MARKER_RE = re.compile(r"--------- (?:beginning of|switch to) (?:main|system|crash|kernel|radio|events)")

# ---------------------------------------------------------------------------
# path (file name) rules
# ---------------------------------------------------------------------------

_ARTIFACT_SUFFIXES = {
    ".log": "log-file",
    ".png": "png-image",
    ".dmesg": "dmesg-capture",
    ".bin": "bin-artifact",
    ".klog": "klog-capture",
    ".pcap": "packet-capture",
    ".pcapng": "packet-capture",
    ".har": "http-capture",
    ".hprof": "heap-dump",
    ".trace": "trace-capture",
}
_IMAGE_EVIDENCE_SUFFIXES = {".jpg", ".jpeg", ".webp", ".bmp", ".gif", ".mp4", ".mov"}
_KEY_FILE_SUFFIXES = {
    ".pk8": "private-key-file",
    ".keystore": "keystore-file",
    ".jks": "keystore-file",
    ".p12": "keystore-file",
    ".pfx": "keystore-file",
    ".p8": "private-key-file",
    ".key": "private-key-file",
    ".pem": "pem-file",
}
_KEY_FILE_BASENAMES = {
    "adbkey": "adb-private-key-file",
    "id_rsa": "ssh-private-key-file",
    "id_dsa": "ssh-private-key-file",
    "id_ecdsa": "ssh-private-key-file",
    "id_ed25519": "ssh-private-key-file",
}
_EVIDENCE_DIRS = {
    "runs": "runs-directory",
    "evidence": "evidence-directory",
    "screenshots": "screenshots-directory",
    "screenshot": "screenshots-directory",
    "logcat": "logcat-directory",
    "dmesg": "dmesg-directory",
    "klog": "klog-directory",
    ".signing": "signing-directory",
}
_EVIDENCE_NAME_WORDS = ("dmesg", "logcat", "klog", "screenshot", "screen_", "screen-", "capture_")
_EVIDENCE_NAME_SUFFIXES = {".txt", ".out", ".json", ".md", ".html", ".htm", ".xml", ".csv", ".tsv", ""}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _category(name: str) -> str:
    return name if name in CATEGORY_ORDER else "extra-secret"


class Finding:
    __slots__ = ("category", "path", "line", "rule", "detail")

    def __init__(self, category, path, line, rule, detail=None):
        self.category = category
        self.path = path
        self.line = line
        self.rule = rule
        self.detail = detail

    def as_dict(self):
        return {
            "category": self.category,
            "path": self.path,
            "line": self.line,
            "rule": self.rule,
            "detail": self.detail,
        }

    def render(self):
        loc = self.path if self.line is None else "%s:%d" % (self.path, self.line)
        return "%-60s [%s] %s" % (loc, self.category, self.detail or self.rule)


_EXTRA_KINDS = {
    "serial": "device-serial",
    "device": "device-serial",
    "user": "host-path",
    "path": "host-path",
    "token": "extra-secret",
}


def _load_extra(paths):
    """Load run-time literal patterns. Returns list of (index, compiled, category)."""
    patterns = []
    seen = set()
    for raw_path in paths:
        p = Path(raw_path)
        try:
            raw = p.read_bytes()
            if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
                data = raw.decode("utf-16")
            else:
                data = raw.decode("utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            raise SystemExit("gate_check: cannot read extra pattern file: %s" % exc)
        for lineno, line in enumerate(data.splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line in seen:
                continue
            seen.add(line)
            idx = len(patterns) + 1
            category = "extra-secret"
            kind = ""
            for prefix in tuple(_EXTRA_KINDS) + ("re",):
                if line.startswith(prefix + "=") or line.startswith(prefix + ":"):
                    kind = prefix
                    line = line[len(prefix) + 1:]
                    break
            if kind == "re":
                try:
                    rx = re.compile(line, re.IGNORECASE)
                except re.error as exc:
                    raise SystemExit("gate_check: bad regex in extra patterns line %d: %s" % (lineno, exc))
                patterns.append((idx, rx, category))
                continue
            if kind in _EXTRA_KINDS:
                category = _EXTRA_KINDS[kind]
            elif not kind and line.lower().startswith("d:"):
                kind = "path"
                category = "host-path"
            if not line:
                continue
            body = re.escape(line)
            # Short pure-alphanumeric literals get boundaries so a
            # user name such as "wu" does not hit random base64 noise.
            if len(line) < 6 and line.isalnum():
                body = r"(?i)(?<![0-9a-z])" + body + r"(?![0-9a-z])"
            else:
                body = r"(?i)" + body
            rx = re.compile(body)
            patterns.append((idx, rx, category))
    return patterns


def _git_files(repo: Path):
    try:
        # Only trust git when <repo> itself is the top level of its work tree;
        # otherwise git would silently list an enclosing repository instead.
        top = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--show-toplevel"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        if top.returncode != 0:
            return None
        toplevel = top.stdout.decode("utf-8", "replace").strip()
        if os.path.normcase(os.path.realpath(toplevel)) != os.path.normcase(os.path.realpath(str(repo))):
            return None
        proc = subprocess.run(
            ["git", "-C", str(repo), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except (OSError, ValueError):
        return None
    if proc.returncode != 0:
        return None
    raw = proc.stdout.decode("utf-8", "surrogateescape")
    return [p for p in raw.split("\0") if p]


def _walk_files(root: Path):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for fn in filenames:
            full = Path(dirpath) / fn
            out.append(full.relative_to(root).as_posix())
    return out


def _newline_index(text: str):
    return [m.start() for m in re.finditer("\n", text)]


def _line_of(newlines, offset: int) -> int:
    return bisect.bisect_left(newlines, offset) + 1


def _decoded_views(data: bytes):
    """Return list of (text, is_primary). latin-1 always; UTF-16 when it looks like it."""
    views = [(data.decode("latin-1"), True)]
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        try:
            views.append((data.decode("utf-16"), False))
        except UnicodeDecodeError:
            pass
    elif len(data) >= 4 and len(data) % 2 == 0:
        sample = data[:4096]
        odd_nul = sample[1::2].count(0)
        if odd_nul > len(sample) // 4:
            try:
                views.append((data.decode("utf-16-le"), False))
            except UnicodeDecodeError:
                pass
    return views


def _user_segment_ok(seg: str) -> bool:
    s = seg.strip().lower().rstrip(".")
    if not s:
        return True
    if s in _PLACEHOLDERS:
        return True
    if s.startswith("<") and s.endswith(">"):
        return True
    if s.startswith("%") and s.endswith("%"):
        return True
    if s.startswith("$") or s.startswith("${"):
        return True
    if "..." in s or s in {"...", "…"}:
        return True
    return False


# ---------------------------------------------------------------------------
# scanners
# ---------------------------------------------------------------------------


class Gate:
    def __init__(self, repo: Path, extra_patterns, max_hits: int):
        self.repo = repo
        self.extra = extra_patterns
        self.max_hits = max_hits
        self.counts = {c: 0 for c in CATEGORY_ORDER + ["extra-secret"]}
        self.hits = []
        self.files_scanned = 0
        self.bytes_scanned = 0
        self._per_file_rule_hits = {}

    def _record(self, category, rel, line, rule, detail=None):
        cat = _category(category)
        self.counts[cat] += 1
        if len(self.hits) < self.max_hits:
            self.hits.append(Finding(cat, rel, line, rule, detail))

    # ---- file name / path rules -----------------------------------------
    def scan_path(self, rel: str, is_self: bool):
        parts = [p for p in rel.replace("\\", "/").split("/") if p]
        low = [p.lower() for p in parts]
        name = low[-1] if low else ""
        suffix = ""
        if "." in name and not name.startswith("."):
            suffix = "." + name.rsplit(".", 1)[1]

        # every directory segment except the file name
        for seg_low, seg in zip(low[:-1], parts[:-1]):
            if seg_low in _EVIDENCE_DIRS:
                self._record("log-artifact", rel, None, _EVIDENCE_DIRS[seg_low], "directory '%s/'" % seg)

        # file name rules
        if name in _KEY_FILE_BASENAMES:
            self._record("private-key", rel, None, _KEY_FILE_BASENAMES[name], "private key file name")
        if suffix in _KEY_FILE_SUFFIXES:
            self._record("private-key", rel, None, _KEY_FILE_SUFFIXES[suffix], "key material file suffix")
        if suffix in _ARTIFACT_SUFFIXES:
            self._record("log-artifact", rel, None, _ARTIFACT_SUFFIXES[suffix], "artifact suffix")
        if suffix in _IMAGE_EVIDENCE_SUFFIXES and any(
            w in name for w in ("screenshot", "screen_", "screen-", "shot", "evidence", "capture")
        ):
            self._record("log-artifact", rel, None, "image-evidence", "screenshot/evidence image name")
        if suffix in _EVIDENCE_NAME_SUFFIXES and any(w in name for w in _EVIDENCE_NAME_WORDS):
            self._record("log-artifact", rel, None, "artifact-name", "log/evidence file name keyword")

        # name-based content rules (codenames, legacy names) on the path itself
        if not is_self:
            for label, rx in _CODENAME_RULES + _LEGACY_RULES + _LEGACY_SYMBOL_RULES:
                if rx.search(rel):
                    self._record("internal-codename" if label.startswith("codename") else
                                 ("legacy" if label.startswith("legacy-runtime") or label == "legacy-name"
                                  or label == "legacy-bootstrap" else "legacy-auth-symbol"),
                                 rel, None, "name-" + label, "banned token in file path")
            for idx, rx, category in self.extra:
                if rx.search(rel):
                    self._record(category, rel, None, "extra-pattern#%d" % idx,
                                 "run-time pattern in file path (value redacted)")

    # ---- content rules ----------------------------------------------------
    def scan_file(self, full: Path, rel: str):
        try:
            data = full.read_bytes()
        except OSError as exc:
            self._record("log-artifact", rel, None, "unreadable-file", str(exc))
            return
        self.files_scanned += 1
        self.bytes_scanned += len(data)
        is_self = rel.replace("\\", "/").lower() == SELF_RELPATH
        if is_self:
            return

        views = _decoded_views(data)
        for text, primary in views:
            newlines = _newline_index(text)
            # simple regex rules
            for category, rules in (
                ("internal-codename", _CODENAME_RULES),
                ("private-key", _PRIVATE_KEY_RULES),
                ("legacy", _LEGACY_RULES),
                ("legacy-auth-symbol", _LEGACY_SYMBOL_RULES),
            ):
                for label, rx in rules:
                    for m in rx.finditer(text):
                        line = _line_of(newlines, m.start())
                        self._record(category, rel, line, label, "%s match" % label)
                        if not primary:
                            break
            # run-time extra patterns
            for idx, rx, category in self.extra:
                for m in rx.finditer(text):
                    line = _line_of(newlines, m.start())
                    self._record(category, rel, line, "extra-pattern#%d" % idx,
                                 "run-time secret pattern matched (value redacted)")
                    if not primary:
                        break
            # host paths
            self._scan_host_paths(text, newlines, rel)
            # log content heuristics
            self._scan_log_content(text, newlines, rel)

    def _scan_host_paths(self, text, newlines, rel):
        seen = set()

        def add(off):
            if off in seen:
                return
            seen.add(off)
            self._record("host-path", rel, _line_of(newlines, off), "host-specific-path",
                         "user-specific absolute path (text redacted)")

        for m in _WIN_PROFILE_RE.finditer(text):
            if not _user_segment_ok(m.group(1)):
                add(m.start())
        for m in _WSL_PROFILE_RE.finditer(text):
            if not _user_segment_ok(m.group(1)):
                add(m.start())
        for m in _HOME_RE.finditer(text):
            if not _user_segment_ok(m.group(1)):
                add(m.start())
        for m in _MAC_HOME_RE.finditer(text):
            if not _user_segment_ok(m.group(1)):
                add(m.start())
        for m in _WIN_ANY_RE.finditer(text):
            rest = m.group(1)
            first = re.split(r"[\\/]", rest, maxsplit=1)[0].strip().lower()
            first_base = first.split(" ", 1)[0]
            if first in ("users",):
                continue  # profile rule above decides with the placeholder list
            if first_base in _DRIVE_ALLOW_FIRST or first in _DRIVE_ALLOW_FIRST:
                # A user profile below an allowed root (e.g. C:\Users\name) was handled above.
                continue
            if first.startswith("<") or first.startswith("%") or first.startswith("$"):
                continue
            if first in ("...", "…"):
                continue
            # "C:\path with spaces\..." -> compare only the first word
            add(m.start())

    def _scan_log_content(self, text, newlines, rel):
        logcat = 0
        first = None
        for m in _LOGCAT_LINE_RE.finditer(text):
            logcat += 1
            first = first if first is not None else m.start()
            if logcat >= 5:
                break
        if logcat >= 5:
            self._record("log-artifact", rel, _line_of(newlines, first), "logcat-content",
                         "logcat threadtime lines in file content")
        klog = 0
        kfirst = None
        for rx in (_KLOG_LINE_RE, _PRINTK_LINE_RE):
            for m in rx.finditer(text):
                klog += 1
                kfirst = kfirst if kfirst is not None else m.start()
                if klog >= 5:
                    break
            if klog >= 5:
                break
        if klog >= 5:
            self._record("log-artifact", rel, _line_of(newlines, kfirst), "kernel-log-content",
                         "kernel log lines in file content")
        m = _LOGCAT_MARKER_RE.search(text)
        if m:
            self._record("log-artifact", rel, _line_of(newlines, m.start()), "logcat-marker",
                         "logcat capture marker")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="gate_check.py",
        description="BKYsu release gate: zero-tolerance scan of the files that would be committed.",
    )
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent),
                    help="repository root (default: parent of tools/)")
    ap.add_argument("--extra", action="append", default=[],
                    help="file with run-time secret literals (one per line, # comments, re:<regex> allowed)")
    ap.add_argument("--json", dest="json_path", default=None,
                    help="write a machine readable report to this path (keep it outside the repo)")
    ap.add_argument("--max-hits", type=int, default=60, help="maximum hit locations kept in the report")
    ap.add_argument("--quiet", action="store_true", help="only print the final RESULT line")
    ap.add_argument("paths", nargs="*", help="additional files or directories to scan")
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print("gate_check: repo root not found: %s" % repo, file=sys.stderr)
        return 2

    extra_files = list(args.extra)
    env_extra = os.environ.get("BKYSU_GATE_EXTRA_PATTERNS", "").strip()
    if env_extra:
        extra_files.append(env_extra)
    try:
        extra_patterns = _load_extra(extra_files)
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 2

    git_list = _git_files(repo)
    used_git = git_list is not None
    rel_files = list(git_list) if used_git else _walk_files(repo)

    # extra positional paths (files or directories) are scanned in addition
    extra_full = []
    for raw in args.paths:
        p = Path(raw)
        if not p.is_absolute():
            cand = repo / p
            p = cand if cand.exists() else p.resolve()
        if not p.exists():
            print("gate_check: path not found: %s" % raw, file=sys.stderr)
            return 2
        if p.is_dir():
            for rel in _walk_files(p):
                extra_full.append((p / rel, str(p / rel)))
        else:
            extra_full.append((p, str(p)))

    gate = Gate(repo, extra_patterns, args.max_hits)
    seen_real = set()
    for rel in rel_files:
        rel_norm = rel.replace("\\", "/")
        if rel_norm.startswith(".git/") or "/.git/" in rel_norm or rel_norm == ".git":
            continue
        full = repo / rel_norm
        if not full.is_file():
            continue
        seen_real.add(str(full.resolve()).lower())
        gate.scan_path(rel_norm, rel_norm.lower() == SELF_RELPATH)
        gate.scan_file(full, rel_norm)
    for full, label in extra_full:
        key = str(full.resolve()).lower()
        if key in seen_real:
            continue
        gate.scan_path(label, False)
        gate.scan_file(full, label)

    total = sum(gate.counts.values())
    passed = total == 0

    if not args.quiet:
        print("BKYsu release gate")
        print("  repo:            %s" % repo)
        print("  file list:       %s" % ("git ls-files --cached --others --exclude-standard" if used_git
                                          else "directory walk (git unavailable)"))
        print("  files scanned:   %d" % gate.files_scanned)
        print("  bytes scanned:   %d" % gate.bytes_scanned)
        print("  extra patterns:  %d (values never printed)" % len(extra_patterns))
        print("  self-excluded:   %s (content checks only; file name still checked)" % SELF_RELPATH)
        print("  category counts:")
        for cat in CATEGORY_ORDER + ["extra-secret"]:
            print("    %-20s %d" % (cat, gate.counts[cat]))
        print("  hits (first %d of %d):" % (len(gate.hits), total))
        if not gate.hits:
            print("    (none)")
        for f in gate.hits:
            print("    " + f.render())

    report = {
        "repo": str(repo),
        "file_list_source": "git" if used_git else "walk",
        "files_scanned": gate.files_scanned,
        "bytes_scanned": gate.bytes_scanned,
        "extra_patterns_loaded": len(extra_patterns),
        "counts": gate.counts,
        "total": total,
        "pass": passed,
        "self_excluded_from_content_checks": [SELF_RELPATH],
        "hits": [h.as_dict() for h in gate.hits],
        "hits_truncated_to": args.max_hits,
    }
    if args.json_path:
        jp = Path(args.json_path)
        try:
            jp.parent.mkdir(parents=True, exist_ok=True)
            jp.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            print("gate_check: cannot write json report: %s" % exc, file=sys.stderr)
            return 2
        if not args.quiet:
            print("  json report:     %s" % jp)

    print("RESULT: %s (files=%d, bytes=%d, hits=%d)" % ("PASS" if passed else "FAIL",
                                                          gate.files_scanned, gate.bytes_scanned, total))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
