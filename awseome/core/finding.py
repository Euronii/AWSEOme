"""The Finding model — the single currency every check speaks.

Checks return Findings; reporters render them. Keeping this one typed object
between detection and output means text, JSON, and exit-code logic all share
one contract.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Dict, List


class Severity(IntEnum):
    """Ordered severity. IntEnum so findings sort and threshold naturally."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:  # pragma: no cover - guarded by argparse choices
            raise ValueError(f"unknown severity: {value!r}") from exc


@dataclass
class Finding:
    """A single security finding produced by a check."""

    service: str          # IAM | S3 | EC2 | RDS | ...
    check_id: str         # stable slug, e.g. "iam-admin-access"
    severity: Severity
    title: str            # short human summary
    resource: str         # ARN or identifier the finding is about
    description: str      # what's wrong
    remediation: str      # how to fix it
    region: str = "global"
    account_id: str = ""
    references: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "service": self.service,
            "check_id": self.check_id,
            "severity": self.severity.label,
            "title": self.title,
            "resource": self.resource,
            "description": self.description,
            "remediation": self.remediation,
            "region": self.region,
            "account_id": self.account_id,
            "references": list(self.references),
        }

    def sort_key(self) -> tuple:
        # Highest severity first, then grouped sensibly.
        return (-int(self.severity), self.service, self.region, self.resource)
