import json

import boto3
from moto import mock_aws

from awseome.checks.base import Context
from awseome.checks.iam import IamRolesCheck, IamUsersCheck
from awseome.core.finding import Severity

_TRUST_SERVICE = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_TRUST_OPEN = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}],
}


def _ids(findings):
    return {f.check_id for f in findings}


@mock_aws
def test_admin_access_is_critical():
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_role(RoleName="r", AssumeRolePolicyDocument=json.dumps(_TRUST_SERVICE))
    iam.attach_role_policy(RoleName="r", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")

    findings = IamRolesCheck().run(Context(boto3.Session(region_name="us-east-1"), "111122223333", "us-east-1"))
    admin = [f for f in findings if f.check_id == "iam-admin-access"]
    assert admin and admin[0].severity == Severity.CRITICAL


@mock_aws
def test_wildcard_inline_policy_flagged():
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_role(RoleName="r", AssumeRolePolicyDocument=json.dumps(_TRUST_SERVICE))
    iam.put_role_policy(RoleName="r", PolicyName="god",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    findings = IamRolesCheck().run(Context(boto3.Session(region_name="us-east-1"), "acct", "us-east-1"))
    assert "iam-wildcard-inline" in _ids(findings)


@mock_aws
def test_open_trust_policy_flagged():
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_role(RoleName="r", AssumeRolePolicyDocument=json.dumps(_TRUST_OPEN))
    findings = IamRolesCheck().run(Context(boto3.Session(region_name="us-east-1"), "acct", "us-east-1"))
    assert "iam-open-trust" in _ids(findings)


@mock_aws
def test_clean_role_has_no_findings():
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_role(RoleName="r", AssumeRolePolicyDocument=json.dumps(_TRUST_SERVICE))
    findings = IamRolesCheck().run(Context(boto3.Session(region_name="us-east-1"), "acct", "us-east-1"))
    assert findings == []


@mock_aws
def test_console_user_without_mfa_flagged():
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_user(UserName="u")
    iam.create_login_profile(UserName="u", Password="Sup3rSecret!123")
    findings = IamUsersCheck().run(Context(boto3.Session(region_name="us-east-1"), "acct", "us-east-1"))
    assert "iam-user-no-mfa" in _ids(findings)
