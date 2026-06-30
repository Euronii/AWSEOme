import boto3
from moto import mock_aws

from awseome.checks.base import Context
from awseome.checks.ec2 import Ec2SecurityGroupCheck
from awseome.checks.rds import RdsCheck
from awseome.checks.s3 import S3Check
from awseome.core.finding import Severity

REGION = "us-east-1"


def _ids(findings):
    return {f.check_id for f in findings}


def _ctx():
    return Context(boto3.Session(region_name=REGION), "111122223333", REGION)


@mock_aws
def test_public_acl_bucket_flagged():
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="leaky")
    s3.put_bucket_acl(Bucket="leaky", ACL="public-read")
    findings = S3Check().run(_ctx())
    assert "s3-public-acl" in _ids(findings)


@mock_aws
def test_locked_down_bucket_no_public_findings():
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="safe")
    s3.put_public_access_block(
        Bucket="safe",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_encryption(
        Bucket="safe",
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )
    ids = _ids(S3Check().run(_ctx()))
    assert "s3-public-acl" not in ids
    assert "s3-public-policy" not in ids
    assert "s3-bpa-missing" not in ids
    assert "s3-no-encryption" not in ids


@mock_aws
def test_open_ssh_security_group_is_high():
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="open", Description="open", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    )
    findings = Ec2SecurityGroupCheck().run(_ctx())
    open_sg = [f for f in findings if f.check_id == "ec2-sg-open-ingress" and f.resource == sg]
    assert open_sg and open_sg[0].severity == Severity.HIGH


@mock_aws
def test_public_rds_instance_flagged():
    rds = boto3.client("rds", region_name=REGION)
    rds.create_db_instance(
        DBInstanceIdentifier="db1", DBInstanceClass="db.t3.micro", Engine="mysql",
        MasterUsername="admin", MasterUserPassword="Sup3rSecret!123",
        AllocatedStorage=20, PubliclyAccessible=True,
    )
    ids = _ids(RdsCheck().run(_ctx()))
    assert "rds-public" in ids
    assert "rds-unencrypted" in ids  # moto default StorageEncrypted is False
