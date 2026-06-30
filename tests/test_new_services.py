import io
import json
import zipfile

import boto3
from moto import mock_aws

from awseome.checks.awslambda import LambdaPublicCheck
from awseome.checks.base import Context
from awseome.checks.cloudtrail import CloudTrailCheck
from awseome.checks.ec2 import Ec2PublicAmiCheck
from awseome.checks.kms import KmsRotationCheck

REGION = "us-east-1"


def _ctx():
    return Context(boto3.Session(region_name=REGION), "111122223333", REGION)


def _ids(findings):
    return {f.check_id for f in findings}


# ── KMS ──────────────────────────────────────────────────────

@mock_aws
def test_kms_key_without_rotation_flagged():
    kms = boto3.client("kms", region_name=REGION)
    kms.create_key(Description="cmk")
    assert "kms-no-rotation" in _ids(KmsRotationCheck().run(_ctx()))


@mock_aws
def test_kms_key_with_rotation_clean():
    kms = boto3.client("kms", region_name=REGION)
    kid = kms.create_key(Description="cmk")["KeyMetadata"]["KeyId"]
    kms.enable_key_rotation(KeyId=kid)
    assert "kms-no-rotation" not in _ids(KmsRotationCheck().run(_ctx()))


# ── CloudTrail ───────────────────────────────────────────────

@mock_aws
def test_cloudtrail_absent_is_high():
    findings = CloudTrailCheck().run(_ctx())
    assert "cloudtrail-none" in _ids(findings)


@mock_aws
def test_cloudtrail_logging_multiregion_clean():
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="trail-bucket")
    s3.put_bucket_policy(Bucket="trail-bucket", Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AWSCloudTrailAclCheck", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": "arn:aws:s3:::trail-bucket"},
            {"Sid": "AWSCloudTrailWrite", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": "arn:aws:s3:::trail-bucket/AWSLogs/111122223333/*"},
        ],
    }))
    ct = boto3.client("cloudtrail", region_name=REGION)
    ct.create_trail(Name="main", S3BucketName="trail-bucket", IsMultiRegionTrail=True)
    ct.start_logging(Name="main")
    assert CloudTrailCheck().run(_ctx()) == []


# ── EC2 public AMI ───────────────────────────────────────────

@mock_aws
def test_public_ami_flagged():
    ec2 = boto3.client("ec2", region_name=REGION)
    inst = ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1)["Instances"][0]
    image_id = ec2.create_image(InstanceId=inst["InstanceId"], Name="my-ami")["ImageId"]
    ec2.modify_image_attribute(
        ImageId=image_id,
        LaunchPermission={"Add": [{"Group": "all"}]},
    )
    assert "ec2-public-ami" in _ids(Ec2PublicAmiCheck().run(_ctx()))


# ── Lambda public invoke ─────────────────────────────────────

def _zip_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("lambda_function.py", "def handler(event, context):\n    return 1\n")
    return buf.getvalue()


@mock_aws
def test_public_lambda_flagged():
    iam = boto3.client("iam", region_name=REGION)
    role = iam.create_role(
        RoleName="lambda-role",
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
    )["Role"]["Arn"]
    lam = boto3.client("lambda", region_name=REGION)
    lam.create_function(
        FunctionName="fn", Runtime="python3.12", Role=role,
        Handler="lambda_function.handler", Code={"ZipFile": _zip_bytes()},
    )
    lam.add_permission(
        FunctionName="fn", StatementId="public", Action="lambda:InvokeFunction",
        Principal="*",
    )
    assert "lambda-public" in _ids(LambdaPublicCheck().run(_ctx()))
