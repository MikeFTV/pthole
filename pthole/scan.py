"""Scanning logic: find startup hooks in site-packages and score them."""

from __future__ import annotations

import csv
import os
import re
import site
import sys
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

# Python's site.py runs any line of a .pth file that starts with "import"
# followed by a space or a tab. Every other line is only a path to add.
EXEC_LINE = re.compile(r"^import[ \t]")

HOOK_NAMES = ("sitecustomize.py", "usercustomize.py")

# (pattern, weight, reason). The weights add up to a score per line.
SIGNALS: List[Tuple["re.Pattern[str]", int, str]] = [
    (re.compile(r"\b(exec|eval)\s*\("), 3, "runs text as code"),
    (
        re.compile(
            r"b64decode|b85decode|a85decode|decompress|marshal\.loads|"
            r"bytes\.fromhex|codecs\.decode|binascii\.unhexlify"
        ),
        3,
        "decodes a hidden payload",
    ),
    (
        re.compile(r"\bsubprocess\b|os\.system|os\.popen|\bPopen\b|pty\.spawn"),
        3,
        "starts other programs",
    ),
    (
        re.compile(
            r"urllib|urlopen|\brequests\b|http\.client|\bsocket\b|ftplib|"
            r"smtplib|\bhttpx\b|aiohttp"
        ),
        3,
        "talks to the network",
    ),
    (re.compile(r"os\.environ|getenv|getpass"), 1, "reads environment variables"),
    (re.compile(r"__import__"), 1, "imports by name at runtime"),
]
LONG_LINE = 300

# Lines that well-known packages ship. They stay "known" only when an
# installed package owns the file; the same text in an unowned file is
# worth a look.
KNOWN: List[Tuple["re.Pattern[str]", str]] = [
    (re.compile(r"^import _distutils_hack"), "setuptools"),
    (re.compile(r"^import os; var = 'SETUPTOOLS_USE_DISTUTILS'"), "setuptools"),
    (re.compile(r"^import _virtualenv\s*$"), "virtualenv"),
    (re.compile(r"^import __editable__"), "editable install"),
    (re.compile(r"^import sys, types, os;\s*has_mfs"), "namespace package"),
    (re.compile(r"^import coverage; coverage\.process_startup\(\)\s*$"), "coverage"),
]

LEVELS = {"ok": 0, "warn": 1, "danger": 2}


@dataclass
class Finding:
    file: str  # file name inside its site dir
    site_dir: str
    kind: str  # "pth" or "hook"
    owner: Optional[str]
    level: str
    score: int
    reasons: List[str] = field(default_factory=list)
    known: Optional[str] = None
    line_no: Optional[int] = None
    snippet: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "file": self.file,
            "site_dir": self.site_dir,
            "kind": self.kind,
            "owner": self.owner,
            "level": self.level,
            "score": self.score,
            "reasons": self.reasons,
            "known": self.known,
            "line": self.line_no,
            "snippet": self.snippet,
        }


@dataclass
class Report:
    site_dirs: List[str]
    pth_files: int
    findings: List[Finding]

    @property
    def worst(self) -> str:
        worst = "ok"
        for f in self.findings:
            if LEVELS[f.level] > LEVELS[worst]:
                worst = f.level
        return worst


def default_site_dirs() -> List[str]:
    dirs: List[str] = []
    try:
        dirs.extend(site.getsitepackages())
    except AttributeError:  # very old virtualenv site.py
        pass
    try:
        dirs.append(site.getusersitepackages())
    except Exception:
        pass
    dirs.extend(p for p in sys.path if p.endswith(("site-packages", "dist-packages")))
    return _dedupe(d for d in dirs if os.path.isdir(d))


def _dedupe(paths: Iterable[str]) -> List[str]:
    seen = set()
    out = []
    for p in paths:
        real = os.path.realpath(p)
        if real not in seen:
            seen.add(real)
            out.append(p)
    return out


def resolve_target(path: str) -> List[str]:
    """Turn a user argument into site directories.

    The argument can be a virtualenv, a site-packages folder, or any folder
    that holds .pth files directly.
    """
    if not os.path.isdir(path):
        raise ValueError("not a directory: " + path)
    found: List[str] = []
    for lib in ("lib", "lib64", "Lib"):
        base = os.path.join(path, lib)
        if not os.path.isdir(base):
            continue
        direct = os.path.join(base, "site-packages")
        if os.path.isdir(direct):
            found.append(direct)
        for name in sorted(os.listdir(base)):
            cand = os.path.join(base, name, "site-packages")
            if name.startswith("python") and os.path.isdir(cand):
                found.append(cand)
    if found:
        return _dedupe(found)
    if any(n.endswith(".pth") or n in HOOK_NAMES for n in os.listdir(path)) or (
        os.path.basename(os.path.normpath(path)) in ("site-packages", "dist-packages")
    ):
        return [path]
    raise ValueError("no site-packages found under " + path)


def owners(site_dir: str) -> Dict[str, str]:
    """Map each installed file to 'name version' using dist-info/RECORD."""
    result: Dict[str, str] = {}
    try:
        names = os.listdir(site_dir)
    except OSError:
        return result
    for name in names:
        if not name.endswith(".dist-info"):
            continue
        record = os.path.join(site_dir, name, "RECORD")
        stem = name[: -len(".dist-info")]
        dist = stem.replace("-", " ", 1) if "-" in stem else stem
        try:
            with open(record, newline="", encoding="utf-8", errors="replace") as fh:
                for row in csv.reader(fh):
                    if row:
                        result[os.path.normpath(row[0])] = dist
        except OSError:
            continue
    return result


def score_text(text: str) -> Tuple[int, List[str]]:
    score = 0
    reasons: List[str] = []
    for pattern, weight, why in SIGNALS:
        if pattern.search(text):
            score += weight
            reasons.append(why)
    if len(text) > LONG_LINE:
        score += 2
        reasons.append("one very long line (%d characters)" % len(text))
    return score, reasons


def _level(score: int) -> str:
    if score >= 3:
        return "danger"
    if score >= 2:
        return "warn"
    return "ok"


def _clip(text: str, width: int = 96) -> str:
    text = text.strip()
    return text if len(text) <= width else text[: width - 3] + "..."


def _read(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def scan_site_dir(site_dir: str) -> Tuple[int, List[Finding]]:
    own = owners(site_dir)
    findings: List[Finding] = []
    pth_count = 0
    try:
        names = sorted(os.listdir(site_dir))
    except OSError as exc:
        print("pthole: skipping %s: %s" % (site_dir, exc.strerror or exc), file=sys.stderr)
        return 0, findings
    for name in names:
        full = os.path.join(site_dir, name)
        if not os.path.isfile(full):
            continue
        if name.endswith(".pth"):
            pth_count += 1
            findings.extend(_scan_pth(site_dir, name, full, own.get(name)))
        elif name in HOOK_NAMES:
            findings.append(_scan_hook(site_dir, name, full, own.get(name)))
    return pth_count, findings


def _scan_pth(site_dir: str, name: str, full: str, owner: Optional[str]) -> List[Finding]:
    out: List[Finding] = []
    try:
        # Like site.addpackage: only \n, \r\n and \r end a line (_read translates them to \n).
        lines = _read(full).split("\n")
    except OSError:
        return out
    for no, line in enumerate(lines, 1):
        if not EXEC_LINE.match(line):
            continue
        score, reasons = score_text(line)
        known = next((label for pat, label in KNOWN if pat.search(line)), None)
        if owner is None:
            score += 1
            reasons.append("no installed package owns this file")
        if known and owner is not None and score <= 2:
            level, shown = "ok", known
        else:
            level, shown = _level(score), None
            if known and owner is None:
                reasons.append("looks like %s but nothing installed claims it" % known)
                if level == "danger" and score <= 3:
                    level = "warn"
        out.append(
            Finding(name, site_dir, "pth", owner, level, score, reasons, shown, no, _clip(line))
        )
    return out


def _scan_hook(site_dir: str, name: str, full: str, owner: Optional[str]) -> Finding:
    try:
        text = _read(full)
    except OSError:
        text = ""
    score, reasons = score_text(text)
    reasons.insert(0, "runs at every interpreter start")
    first = next(
        (ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")), ""
    )
    return Finding(
        name, site_dir, "hook", owner, _level(score), score, reasons, None, None, _clip(first)
    )


def scan(targets: Optional[List[str]] = None) -> Report:
    if targets:
        dirs: List[str] = []
        for t in targets:
            dirs.extend(resolve_target(t))
        dirs = _dedupe(dirs)
    else:
        dirs = default_site_dirs()
    findings: List[Finding] = []
    total = 0
    for d in dirs:
        count, found = scan_site_dir(d)
        total += count
        findings.extend(found)
    findings.sort(key=lambda f: (-LEVELS[f.level], f.file, f.line_no or 0))
    return Report(dirs, total, findings)
