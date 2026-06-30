"""IAM checks. Global scope (IAM is not regional).

Covers the highest-signal IAM misconfigurations:
- roles with AdministratorAccess attached
- roles with an inline ``*:*`` policy
- roles whose trust policy allows any AWS principal
- users without MFA and with old/active access keys
"""

from __future__ import annotations

import datetime
from typing import List

from botocore.exceptions import ClientError

from ..core.finding import Finding, Severity
from .base import Check, Context, register

_ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
_ACCESS_KEY_MAX_AGE_DAYS = 90


def _as_list(value):
    if isinstance(value, dict):
        return [value]
    return value or []


class IamRolesCheck(Check):
    key = "iam-roles"
    service = "IAM"
    title = "IAM roles: admin access, wildcard inline policies, open trust"
    scope = "global"

    def run(self, ctx: Context) -> List[Finding]:
        findings: List[Finding] = []
        iam = ctx.session.client("iam")
        paginator = iam.get_paginator("list_roles")
        for page in paginator.paginate():
            for role in page["Roles"]:
                findings.extend(self._check_role(iam, role, ctx.account_id))
        return findings

    def _check_role(self, iam, role, account_id) -> List[Finding]:
        out: List[Finding] = []
        name, arn = role["RoleName"], role["Arn"]

        try:
            for pol in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
                if pol["PolicyArn"] == _ADMIN_POLICY_ARN:
                    out.append(Finding(
                        service="IAM", check_id="iam-admin-access", severity=Severity.CRITICAL,
                        title="Role has AdministratorAccess", resource=arn, account_id=account_id,
                        description="The AdministratorAccess managed policy is attached to this role.",
                        remediation="Replace AdministratorAccess with least-privilege policies scoped to what the role needs.",
                    ))
        except ClientError:
            pass

        try:
            for pol_name in iam.list_role_policies(RoleName=name)["PolicyNames"]:
                doc = iam.get_role_policy(RoleName=name, PolicyName=pol_name)["PolicyDocument"]
                for stmt in _as_list(doc.get("Statement")):
                    if (stmt.get("Effect") == "Allow"
                            and stmt.get("Action") == "*"
                            and stmt.get("Resource") == "*"):
                        out.append(Finding(
                            service="IAM", check_id="iam-wildcard-inline", severity=Severity.CRITICAL,
                            title="Inline policy allows *:*", resource=f"{arn} (inline:{pol_name})",
                            account_id=account_id,
                            description="An inline policy grants all actions on all resources (*:*).",
                            remediation="Scope the inline policy to specific actions and resources.",
                        ))
                        break
        except ClientError:
            pass

        for stmt in _as_list(role.get("AssumeRolePolicyDocument", {}).get("Statement")):
            principal = stmt.get("Principal", {})
            if stmt.get("Effect") == "Allow" and (principal == "*" or principal.get("AWS") == "*"):
                out.append(Finding(
                    service="IAM", check_id="iam-open-trust", severity=Severity.HIGH,
                    title="Trust policy allows any AWS principal", resource=arn, account_id=account_id,
                    description="The role can be assumed by any AWS principal ('*').",
                    remediation="Restrict the trust policy Principal to specific accounts, services, or roles.",
                ))
                break
        return out


class IamUsersCheck(Check):
    key = "iam-users"
    service = "IAM"
    title = "IAM users: missing MFA, stale/active access keys"
    scope = "global"

    def run(self, ctx: Context) -> List[Finding]:
        findings: List[Finding] = []
        iam = ctx.session.client("iam")
        now = datetime.datetime.now(datetime.timezone.utc)
        for page in iam.get_paginator("list_users").paginate():
            for user in page["Users"]:
                findings.extend(self._check_user(iam, user, now, ctx.account_id))
        return findings

    def _check_user(self, iam, user, now, account_id) -> List[Finding]:
        out: List[Finding] = []
        name, arn = user["UserName"], user["Arn"]

        try:
            mfa = iam.list_mfa_devices(UserName=name)["MFADevices"]
            has_login = True
            try:
                iam.get_login_profile(UserName=name)
            except ClientError:
                has_login = False
            if has_login and not mfa:
                out.append(Finding(
                    service="IAM", check_id="iam-user-no-mfa", severity=Severity.HIGH,
                    title="Console user without MFA", resource=arn, account_id=account_id,
                    description="This user can sign in to the console but has no MFA device.",
                    remediation="Enforce MFA for all console users (and via an IAM policy / SCP).",
                ))
        except ClientError:
            pass

        try:
            for key in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
                if key["Status"] != "Active":
                    continue
                age = (now - key["CreateDate"]).days
                if age >= _ACCESS_KEY_MAX_AGE_DAYS:
                    out.append(Finding(
                        service="IAM", check_id="iam-old-access-key", severity=Severity.MEDIUM,
                        title=f"Active access key older than {_ACCESS_KEY_MAX_AGE_DAYS} days",
                        resource=f"{arn} (key:{key['AccessKeyId']})", account_id=account_id,
                        description=f"Access key is {age} days old and still active.",
                        remediation="Rotate access keys regularly; prefer short-lived role credentials.",
                    ))
        except ClientError:
            pass
        return out


register(IamRolesCheck())
register(IamUsersCheck())
