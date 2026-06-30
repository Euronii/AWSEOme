"""CloudTrail checks. Global scope (run once in the home region).

Flags accounts with no trail, trails that exist but aren't logging, and the
absence of any multi-region trail.
"""

from __future__ import annotations

from typing import List

from botocore.exceptions import ClientError

from ..core.finding import Finding, Severity
from .base import Check, Context, register


class CloudTrailCheck(Check):
    key = "cloudtrail"
    service = "CloudTrail"
    title = "CloudTrail logging coverage"
    scope = "global"

    def run(self, ctx: Context) -> List[Finding]:
        findings: List[Finding] = []
        ct = ctx.session.client("cloudtrail", region_name=ctx.region)
        try:
            trails = ct.describe_trails(includeShadowTrails=False).get("trailList", [])
        except ClientError:
            return findings

        account = f"account:{ctx.account_id}"
        if not trails:
            findings.append(Finding(
                service="CloudTrail", check_id="cloudtrail-none", severity=Severity.HIGH,
                title="No CloudTrail trail configured", resource=account, account_id=ctx.account_id,
                description="No CloudTrail trail exists, so API activity is not recorded.",
                remediation="Create a multi-region CloudTrail trail with log file validation enabled.",
            ))
            return findings

        has_multiregion = False
        for trail in trails:
            name = trail.get("Name")
            arn = trail.get("TrailARN", name)
            if trail.get("IsMultiRegionTrail"):
                has_multiregion = True
            try:
                status = ct.get_trail_status(Name=arn)
            except ClientError:
                continue
            if not status.get("IsLogging", False):
                findings.append(Finding(
                    service="CloudTrail", check_id="cloudtrail-not-logging", severity=Severity.HIGH,
                    title="CloudTrail trail is not logging", resource=arn, account_id=ctx.account_id,
                    description=f"Trail '{name}' exists but logging is turned off.",
                    remediation="Start logging on the trail (StartLogging).",
                ))

        if not has_multiregion:
            findings.append(Finding(
                service="CloudTrail", check_id="cloudtrail-not-multiregion", severity=Severity.MEDIUM,
                title="No multi-region CloudTrail trail", resource=account, account_id=ctx.account_id,
                description="No multi-region trail exists; activity in other regions may be unlogged.",
                remediation="Enable a multi-region trail to capture every region.",
            ))
        return findings


register(CloudTrailCheck())
