"""S3 checks. Global scope (the bucket list is account-wide).

For each bucket: public ACL grants, public bucket policy statements, missing
Block Public Access, and missing default encryption. Regional clients are
created from the session — not by reaching into boto internals.
"""

from __future__ import annotations

import json
from typing import List

from botocore.exceptions import ClientError

from ..core.finding import Finding, Severity
from .base import Check, Context, register

_PUBLIC_GROUPS = ("AllUsers", "AuthenticatedUsers")


def _as_list(value):
    if isinstance(value, dict):
        return [value]
    return value or []


class S3Check(Check):
    key = "s3-buckets"
    service = "S3"
    title = "S3 buckets: public ACL/policy, Block Public Access, encryption"
    scope = "global"

    def run(self, ctx: Context) -> List[Finding]:
        findings: List[Finding] = []
        base = ctx.session.client("s3")
        try:
            buckets = base.list_buckets().get("Buckets", [])
        except ClientError:
            return findings

        for bucket in buckets:
            name = bucket["Name"]
            client = self._regional_client(ctx, base, name)
            if client is None:
                continue
            findings.extend(self._check_bucket(client, name, ctx.account_id))
        return findings

    def _regional_client(self, ctx: Context, base, name):
        try:
            loc = base.get_bucket_location(Bucket=name).get("LocationConstraint")
            region = loc or "us-east-1"
        except ClientError:
            return base  # fall back; the per-call handlers tolerate this
        if region == base.meta.region_name:
            return base
        return ctx.session.client("s3", region_name=region)

    def _check_bucket(self, client, name, account_id) -> List[Finding]:
        out: List[Finding] = []
        arn = f"arn:aws:s3:::{name}"

        # Public ACL grants
        try:
            for grant in client.get_bucket_acl(Bucket=name)["Grants"]:
                grantee = grant.get("Grantee", {})
                uri = grantee.get("URI", "")
                if grantee.get("Type") == "Group" and any(g in uri for g in _PUBLIC_GROUPS):
                    out.append(Finding(
                        service="S3", check_id="s3-public-acl", severity=Severity.HIGH,
                        title="Bucket ACL grants public access", resource=arn, account_id=account_id,
                        description=f"ACL grants '{grant.get('Permission')}' to '{uri.split('/')[-1]}'.",
                        remediation="Remove public ACL grants and enable S3 Block Public Access.",
                    ))
        except ClientError:
            pass

        # Public bucket policy (unconditional Principal '*')
        try:
            policy = json.loads(client.get_bucket_policy(Bucket=name)["Policy"])
            for stmt in _as_list(policy.get("Statement")):
                principal = stmt.get("Principal", {})
                is_star = principal == "*" or principal.get("AWS") == "*"
                if stmt.get("Effect") == "Allow" and is_star and not stmt.get("Condition"):
                    out.append(Finding(
                        service="S3", check_id="s3-public-policy", severity=Severity.HIGH,
                        title="Bucket policy allows public access", resource=arn, account_id=account_id,
                        description=f"Policy statement '{stmt.get('Sid', 'n/a')}' allows Principal '*' with no conditions.",
                        remediation="Restrict the Principal or add conditions; enable Block Public Access.",
                    ))
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in ("NoSuchBucketPolicy", "AccessDenied"):
                pass

        # Block Public Access
        try:
            cfg = client.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            if not all(cfg.get(k, False) for k in (
                "BlockPublicAcls", "IgnorePublicAcls",
                "BlockPublicPolicy", "RestrictPublicBuckets",
            )):
                out.append(Finding(
                    service="S3", check_id="s3-bpa-incomplete", severity=Severity.MEDIUM,
                    title="Block Public Access not fully enabled", resource=arn, account_id=account_id,
                    description="One or more Block Public Access settings are disabled.",
                    remediation="Enable all four Block Public Access settings on the bucket (and account).",
                ))
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchPublicAccessBlockConfiguration":
                out.append(Finding(
                    service="S3", check_id="s3-bpa-missing", severity=Severity.MEDIUM,
                    title="Block Public Access not configured", resource=arn, account_id=account_id,
                    description="The bucket has no Block Public Access configuration.",
                    remediation="Enable all four Block Public Access settings on the bucket.",
                ))

        # Default encryption
        try:
            client.get_bucket_encryption(Bucket=name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ServerSideEncryptionConfigurationNotFoundError":
                out.append(Finding(
                    service="S3", check_id="s3-no-encryption", severity=Severity.MEDIUM,
                    title="Default encryption disabled", resource=arn, account_id=account_id,
                    description="The bucket has no default server-side encryption configured.",
                    remediation="Enable default encryption (SSE-S3 or SSE-KMS) on the bucket.",
                ))

        return out


register(S3Check())
