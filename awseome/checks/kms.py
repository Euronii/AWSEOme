"""KMS checks. Regional scope.

Flags customer-managed symmetric keys that do not have automatic annual
rotation enabled. AWS-managed and asymmetric keys are skipped (they can't be
rotated the same way).
"""

from __future__ import annotations

from typing import List

from botocore.exceptions import ClientError

from ..core.finding import Finding, Severity
from .base import Check, Context, register


class KmsRotationCheck(Check):
    key = "kms-rotation"
    service = "KMS"
    title = "Customer KMS keys without automatic rotation"
    scope = "regional"

    def run(self, ctx: Context) -> List[Finding]:
        findings: List[Finding] = []
        kms = ctx.session.client("kms", region_name=ctx.region)
        try:
            pages = kms.get_paginator("list_keys").paginate()
        except ClientError:
            return findings

        for page in pages:
            for key in page.get("Keys", []):
                kid = key["KeyId"]
                try:
                    meta = kms.describe_key(KeyId=kid)["KeyMetadata"]
                except ClientError:
                    continue
                if meta.get("KeyManager") != "CUSTOMER":
                    continue
                if meta.get("KeyState") != "Enabled":
                    continue
                if meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT":
                    continue
                try:
                    rotating = kms.get_key_rotation_status(KeyId=kid).get("KeyRotationEnabled", False)
                except ClientError:
                    continue
                if not rotating:
                    findings.append(Finding(
                        service="KMS", check_id="kms-no-rotation", severity=Severity.LOW,
                        title="Customer KMS key without automatic rotation",
                        resource=meta["Arn"], region=ctx.region, account_id=ctx.account_id,
                        description="Automatic yearly rotation is disabled for this customer-managed key.",
                        remediation="Enable automatic key rotation on the CMK.",
                    ))
        return findings


register(KmsRotationCheck())
