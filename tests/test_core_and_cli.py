import io
import json

import boto3
from moto import mock_aws

from awseome.cli import main
from awseome.core.finding import Finding, Severity
from awseome.core.report import exit_code, render_json, summarize

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _finding(sev, cid="x"):
    return Finding(service="IAM", check_id=cid, severity=sev, title="t",
                   resource="r", description="d", remediation="m")


def test_severity_parse_and_order():
    assert Severity.parse("high") == Severity.HIGH
    assert Severity.CRITICAL > Severity.HIGH > Severity.MEDIUM


def test_exit_code_threshold():
    findings = [_finding(Severity.MEDIUM)]
    assert exit_code(findings, Severity.HIGH) == 0
    findings.append(_finding(Severity.CRITICAL))
    assert exit_code(findings, Severity.HIGH) == 1


def test_summarize_counts():
    findings = [_finding(Severity.HIGH), _finding(Severity.HIGH), _finding(Severity.LOW)]
    s = summarize(findings)
    assert s["HIGH"] == 2 and s["LOW"] == 1 and s["CRITICAL"] == 0


def test_render_json_is_valid():
    buf = io.StringIO()
    render_json([_finding(Severity.HIGH)], {"account_id": "acct", "version": "2.0.0"}, buf)
    data = json.loads(buf.getvalue())
    assert data["tool"] == "awseome"
    assert data["findings"][0]["severity"] == "HIGH"


@mock_aws
def test_cli_end_to_end_json(capsys):
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_role(RoleName="r", AssumeRolePolicyDocument=_TRUST)
    iam.attach_role_policy(RoleName="r", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")

    code = main(["--check", "iam-roles", "--region", "us-east-1", "--json", "--fail-on", "high"])
    out = capsys.readouterr().out
    data = json.loads(out)

    assert any(f["check_id"] == "iam-admin-access" for f in data["findings"])
    assert code == 1  # a CRITICAL finding trips --fail-on high
