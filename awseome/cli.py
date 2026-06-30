"""AWSEOme command-line interface and scan orchestration."""

from __future__ import annotations

import argparse
import sys
from typing import List

from . import __version__
from .checks import Context, all_checks, get_checks
from .core import AwseomeError, build_session, list_regions
from .core.finding import Finding, Severity
from .core.report import exit_code, render_json, render_text
from .utils import console


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="awseome",
        description="AWSEOme — AWS security posture scanner (AWS + EO + awesome).",
    )
    p.add_argument("--profile", help="AWS profile to use.")
    p.add_argument("--region", help="Single region to scan (default: the profile's region).")
    p.add_argument("--all-regions", action="store_true",
                   help="Scan every enabled region for regional checks.")
    p.add_argument("--check", action="append", metavar="KEY", dest="checks",
                   help="Run only this check (repeatable). See --list-checks.")
    p.add_argument("--list-checks", action="store_true", help="List available checks and exit.")
    p.add_argument("--json", action="store_true", help="Emit findings as JSON.")
    p.add_argument("-o", "--output", metavar="FILE", help="Write output to FILE instead of stdout.")
    p.add_argument("--fail-on", default="high",
                   choices=["info", "low", "medium", "high", "critical"],
                   help="Exit non-zero if any finding is at or above this severity (default: high).")
    p.add_argument("--no-color", action="store_true", help="Disable colored output.")
    p.add_argument("-V", "--version", action="version", version=f"awseome {__version__}")
    return p


def _list_checks(stream) -> None:
    print("Available checks:\n", file=stream)
    for c in sorted(all_checks(), key=lambda c: c.key):
        print(f"  {c.key:<16} [{c.scope:<8}] {c.title}", file=stream)


def _run_scan(args) -> List[Finding]:
    session, account_id, region = build_session(args.profile, args.region)
    console.init(force_disable=args.no_color)

    checks = get_checks(args.checks)
    if args.checks and not checks:
        raise AwseomeError(f"no matching checks for: {', '.join(args.checks)}")

    regional = [region]
    if args.all_regions:
        regional = list_regions(session)

    findings: List[Finding] = []
    for check in checks:
        if check.scope == "global":
            findings.extend(check.run(Context(session, account_id, region)))
        else:
            for r in regional:
                findings.extend(check.run(Context(session, account_id, r)))

    _meta = {
        "account_id": account_id,
        "regions_scanned": len(regional),
        "checks_run": len(checks),
        "version": __version__,
    }
    _run_scan.meta = _meta  # stash for the caller
    return findings


def _force_utf8() -> None:
    # Windows consoles default to cp1252, which can't encode the box-drawing
    # and symbol characters in the report. Reconfigure to UTF-8 where possible.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv: List[str] | None = None) -> int:
    _force_utf8()
    args = _build_parser().parse_args(argv)
    console.init(force_disable=args.no_color)

    if args.list_checks:
        _list_checks(sys.stdout)
        return 0

    try:
        findings = _run_scan(args)
    except AwseomeError as exc:
        print(console.colorize(f"error: {exc}", "red"), file=sys.stderr)
        return 2

    meta = getattr(_run_scan, "meta", {})
    stream = open(args.output, "w", encoding="utf-8") if args.output else sys.stdout
    try:
        if args.json:
            render_json(findings, meta, stream)
        else:
            render_text(findings, meta, stream)
    finally:
        if args.output:
            stream.close()

    return exit_code(findings, Severity.parse(args.fail_on))


if __name__ == "__main__":
    raise SystemExit(main())
