"""Check base class and the registry that the CLI scans against.

A Check declares the AWS service it needs, whether it is global or per-region,
and produces Findings. The registry lets the CLI list/select checks by key
without importing each module by hand.
"""

from __future__ import annotations

from typing import Dict, List, Optional

import boto3

from ..core.finding import Finding


# A run-context the orchestrator hands to every check.
class Context:
    def __init__(self, session: "boto3.Session", account_id: str, region: str):
        self.session = session
        self.account_id = account_id
        self.region = region


class Check:
    """Base class for a security check.

    Subclasses set ``key``, ``service``, ``scope`` ("global"|"regional") and
    implement ``run(ctx) -> List[Finding]``.
    """

    key: str = ""
    service: str = ""
    title: str = ""
    scope: str = "regional"   # "global" runs once; "regional" runs per region

    def run(self, ctx: Context) -> List[Finding]:  # pragma: no cover - interface
        raise NotImplementedError


_REGISTRY: Dict[str, Check] = {}


def register(check: Check) -> Check:
    if not check.key:
        raise ValueError("check is missing a key")
    _REGISTRY[check.key] = check
    return check


def all_checks() -> List[Check]:
    return list(_REGISTRY.values())


def get_checks(keys: Optional[List[str]] = None) -> List[Check]:
    if not keys:
        return all_checks()
    return [_REGISTRY[k] for k in keys if k in _REGISTRY]
