"""Lambda checks. Regional scope.

Flags functions whose resource policy grants invoke access to a wildcard
principal without conditions (i.e. effectively public).
"""

from __future__ import annotations

import json
from typing import List

from botocore.exceptions import ClientError

from ..core.finding import Finding, Severity
from .base import Check, Context, register


def _is_wildcard(principal) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return principal.get("AWS") == "*" or principal.get("Service") == "*"
    return False


class LambdaPublicCheck(Check):
    key = "lambda-public"
    service = "Lambda"
    title = "Lambda functions invokable by anyone"
    scope = "regional"

    def run(self, ctx: Context) -> List[Finding]:
        findings: List[Finding] = []
        lam = ctx.session.client("lambda", region_name=ctx.region)
        try:
            pages = lam.get_paginator("list_functions").paginate()
        except ClientError:
            return findings

        for page in pages:
            for fn in page.get("Functions", []):
                name = fn["FunctionName"]
                arn = fn["FunctionArn"]
                try:
                    policy = json.loads(lam.get_policy(FunctionName=name)["Policy"])
                except ClientError:
                    continue
                for stmt in policy.get("Statement", []):
                    if (stmt.get("Effect") == "Allow"
                            and _is_wildcard(stmt.get("Principal"))
                            and not stmt.get("Condition")):
                        findings.append(Finding(
                            service="Lambda", check_id="lambda-public", severity=Severity.HIGH,
                            title="Lambda function allows public invocation", resource=arn,
                            region=ctx.region, account_id=ctx.account_id,
                            description=f"Resource policy statement '{stmt.get('Sid', 'n/a')}' grants a wildcard principal without conditions.",
                            remediation="Restrict the function policy to specific principals/accounts and add a SourceArn/SourceAccount condition.",
                        ))
                        break
        return findings


register(LambdaPublicCheck())
