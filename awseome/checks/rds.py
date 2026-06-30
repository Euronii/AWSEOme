"""RDS checks. Regional scope.

Public accessibility, unencrypted storage, and disabled automated backups.
"""

from __future__ import annotations

from typing import List

from botocore.exceptions import ClientError

from ..core.finding import Finding, Severity
from .base import Check, Context, register


class RdsCheck(Check):
    key = "rds-instances"
    service = "RDS"
    title = "RDS instances: public access, encryption, backups"
    scope = "regional"

    def run(self, ctx: Context) -> List[Finding]:
        findings: List[Finding] = []
        rds = ctx.session.client("rds", region_name=ctx.region)
        try:
            pages = rds.get_paginator("describe_db_instances").paginate()
        except ClientError:
            return findings
        for page in pages:
            for inst in page["DBInstances"]:
                findings.extend(self._check_instance(inst, ctx))
        return findings

    def _check_instance(self, inst, ctx) -> List[Finding]:
        out: List[Finding] = []
        arn = inst["DBInstanceArn"]

        if inst.get("PubliclyAccessible", False):
            out.append(Finding(
                service="RDS", check_id="rds-public", severity=Severity.HIGH,
                title="RDS instance is publicly accessible", resource=arn,
                region=ctx.region, account_id=ctx.account_id,
                description="The instance has a public endpoint reachable from outside the VPC.",
                remediation="Set PubliclyAccessible to false and reach the DB via private networking.",
            ))

        if not inst.get("StorageEncrypted", False):
            out.append(Finding(
                service="RDS", check_id="rds-unencrypted", severity=Severity.MEDIUM,
                title="RDS storage is not encrypted at rest", resource=arn,
                region=ctx.region, account_id=ctx.account_id,
                description="Storage encryption is disabled for this instance.",
                remediation="Recreate the instance from an encrypted snapshot to enable encryption at rest.",
            ))

        if inst.get("BackupRetentionPeriod", 0) == 0:
            out.append(Finding(
                service="RDS", check_id="rds-no-backups", severity=Severity.MEDIUM,
                title="Automated backups are disabled", resource=arn,
                region=ctx.region, account_id=ctx.account_id,
                description="BackupRetentionPeriod is 0, so automated backups are off.",
                remediation="Set a backup retention period of at least 7 days.",
            ))
        return out


register(RdsCheck())
