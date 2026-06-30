"""Reporters: turn a list of Findings into output.

Text and JSON are projections of the same findings. Exit-code logic lives here
too, so a single source decides what "failure" means for CI.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Dict, List, TextIO

from ..utils import console
from .finding import Finding, Severity

_SEVERITY_STYLE = {
    Severity.CRITICAL: ("red", "bold"),
    Severity.HIGH: ("red",),
    Severity.MEDIUM: ("yellow",),
    Severity.LOW: ("cyan",),
    Severity.INFO: ("grey",),
}


def summarize(findings: List[Finding]) -> Dict[str, int]:
    counts = Counter(f.severity.label for f in findings)
    return {sev.label: counts.get(sev.label, 0) for sev in reversed(Severity)}


def render_text(findings: List[Finding], meta: Dict[str, Any], stream: TextIO) -> None:
    title = console.colorize("AWSEOme — AWS Security Assessment", "bold")
    print(f"\n{title}", file=stream)
    print(
        console.colorize(
            f"account {meta.get('account_id', '?')} · "
            f"{meta.get('regions_scanned', '?')} region(s) · "
            f"{meta.get('checks_run', '?')} check group(s)",
            "grey",
        ),
        file=stream,
    )

    if not findings:
        print("\n" + console.colorize("No findings. 🎉", "green"), file=stream)
        _print_summary(findings, stream)
        return

    for f in sorted(findings, key=Finding.sort_key):
        tag = console.colorize(f" {f.severity.label} ", *_SEVERITY_STYLE[f.severity])
        loc = f.region if f.region != "global" else "global"
        print(f"\n[{tag}] {console.colorize(f.service, 'bold')} · {f.title}", file=stream)
        print(f"    resource:    {f.resource}  ({loc})", file=stream)
        print(f"    issue:       {f.description}", file=stream)
        print(f"    remediation: {f.remediation}", file=stream)

    _print_summary(findings, stream)


def _print_summary(findings: List[Finding], stream: TextIO) -> None:
    counts = summarize(findings)
    parts = []
    for sev in reversed(Severity):
        n = counts[sev.label]
        if n:
            parts.append(console.colorize(f"{n} {sev.label}", *_SEVERITY_STYLE[sev]))
    line = "  ".join(parts) if parts else console.colorize("clean", "green")
    print("\n" + console.colorize("─" * 50, "grey"), file=stream)
    print(f"Total: {len(findings)} finding(s)    {line}", file=stream)


def render_json(findings: List[Finding], meta: Dict[str, Any], stream: TextIO) -> None:
    payload = {
        "tool": "awseome",
        "version": meta.get("version", ""),
        "account_id": meta.get("account_id", ""),
        "regions_scanned": meta.get("regions_scanned", 0),
        "summary": summarize(findings),
        "findings": [f.to_dict() for f in sorted(findings, key=Finding.sort_key)],
    }
    json.dump(payload, stream, indent=2)
    stream.write("\n")


def exit_code(findings: List[Finding], fail_on: Severity) -> int:
    """Return 1 if any finding is at or above *fail_on*, else 0."""
    return 1 if any(f.severity >= fail_on for f in findings) else 0
