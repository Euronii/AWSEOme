"""Shared test fixtures. Everything runs against moto-mocked AWS — no real
credentials or accounts are ever touched.
"""


import boto3
import pytest

REGION = "us-east-1"


@pytest.fixture(autouse=True)
def _aws_env(monkeypatch):
    """Force fake credentials so a stray real call can never escape."""
    for k, v in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SECURITY_TOKEN": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": REGION,
        # Make AWS-managed policies (e.g. AdministratorAccess) attachable in moto.
        "MOTO_IAM_LOAD_MANAGED_POLICIES": "true",
    }.items():
        monkeypatch.setenv(k, v)


@pytest.fixture
def session():
    return boto3.Session(region_name=REGION)
