"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__
from .scan import LEVELS, Finding, Report, scan

COLORS = {"danger": "\033[1;31m", "warn": "\033[1;33m", "ok": "\033[32m", "dim": "\033[2m"}
RESET = "\033[0m"
LABEL = {"danger": "DANGER", "warn": "WARN  ", "ok": "ok    "}


def _paint(text: str, key: str, color: bool) -> str:
    return COLORS[key] + text + RESET if color else text


def _where(f: Finding) -> str:
    if f.line_no is None:
        return f.file
    return "%s:%d" % (f.file, f.line_no)


def render(report: Report, show_all: bool, color: bool) -> str:
    runs = len(report.findings)
    out: List[str] = []
    out.append(
        "pthole %s  %d site dir%s, %d .pth file%s, %d startup hook%s"
        % (
            __version__,
            len(report.site_dirs),
            "" if len(report.site_dirs) == 1 else "s",
            report.pth_files,
            "" if report.pth_files == 1 else "s",
            runs,
            "" if runs == 1 else "s",
        )
    )
    out.append("")
    hidden = 0
    for f in report.findings:
        if f.level == "ok" and not show_all:
            hidden += 1
            continue
        owner = f.owner or "no owner"
        head = "%s %-28s %s" % (_paint(LABEL[f.level], f.level, color), _where(f), owner)
        if f.known:
            head += "  (known: %s)" % f.known
        out.append(head)
        if f.level != "ok":
            out.append("       " + _paint(f.snippet, "dim", color))
            out.append("       why: " + ", ".join(f.reasons))
            out.append("       in:  " + f.site_dir)
            out.append("")
    if hidden:
        out.append(
            "%d known or harmless hook%s hidden (use --all to list)."
            % (hidden, "" if hidden == 1 else "s")
        )
    worst = report.worst
    if worst == "ok":
        out.append(_paint("Nothing suspicious runs at startup.", "ok", color))
    else:
        n = sum(1 for f in report.findings if f.level == worst)
        out.append(
            _paint(
                "%d %s finding%s. Read the lines above before you run Python again."
                % (n, worst, "" if n == 1 else "s"),
                worst,
                color,
            )
        )
    return "\n".join(out)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pthole",
        description="List the code that runs every time Python starts "
        "(.pth import lines, sitecustomize.py, usercustomize.py).",
    )
    p.add_argument(
        "paths",
        nargs="*",
        help="virtualenv or site-packages folders to check (default: the current interpreter)",
    )
    p.add_argument("--all", action="store_true", help="also list known and harmless hooks")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument("--no-color", action="store_true", help="plain text output")
    p.add_argument(
        "--fail-on",
        choices=["warn", "danger", "never"],
        default="warn",
        help="exit with status 1 from this level up (default: warn)",
    )
    p.add_argument("--version", action="version", version="pthole " + __version__)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = scan(args.paths or None)
    except ValueError as exc:
        print("pthole: " + str(exc), file=sys.stderr)
        return 2
    if args.json:
        payload = {
            "version": __version__,
            "site_dirs": report.site_dirs,
            "pth_files": report.pth_files,
            "worst": report.worst,
            "findings": [f.to_dict() for f in report.findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        color = (
            not args.no_color
            and "NO_COLOR" not in os.environ
            and (sys.stdout.isatty() or os.environ.get("FORCE_COLOR") is not None)
        )
        print(render(report, args.all, color))
    if args.fail_on != "never" and LEVELS[report.worst] >= LEVELS[
        "danger" if args.fail_on == "danger" else "warn"
    ]:
        return 1
    return 0
