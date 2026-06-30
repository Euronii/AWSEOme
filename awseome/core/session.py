"""AWS session and client management.

Centralizes credential validation, client creation, and region discovery so
the individual checks never have to think about it. Raises AwseomeError with a
clear, actionable message instead of leaking raw botocore exceptions to the
user.
"""

from __future__ import annotations

from typing import List, Optional, Tuple

import boto3
from botocore.exceptions import (
    ClientError,
    NoCredentialsError,
    NoRegionError,
    PartialCredentialsError,
)


class AwseomeError(Exception):
    """A user-facing error with a message worth printing verbatim."""


def build_session(
    profile: Optional[str] = None,
    region: Optional[str] = None,
) -> Tuple[boto3.Session, str, str]:
    """Create a validated boto3 session.

    Returns (session, account_id, resolved_region). Raises AwseomeError on any
    credential/region/auth problem with a message suitable for display.
    """
    try:
        session = boto3.Session(profile_name=profile, region_name=region)
        identity = session.client("sts").get_caller_identity()
    except (NoCredentialsError, PartialCredentialsError) as exc:
        raise AwseomeError(
            "AWS credentials not found or incomplete. Configure them with "
            "`aws configure`, environment variables, or an IAM role."
        ) from exc
    except NoRegionError as exc:
        raise AwseomeError(
            "AWS region not configured. Pass --region, set AWS_DEFAULT_REGION, "
            "or set a region in your AWS config."
        ) from exc
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        who = profile or "default"
        if code == "ExpiredTokenException":
            raise AwseomeError(f"AWS credentials for profile '{who}' are expired.") from exc
        if code in ("InvalidClientTokenId", "SignatureDoesNotMatch", "AuthFailure"):
            raise AwseomeError(f"Invalid AWS credentials for profile '{who}'.") from exc
        if code == "AccessDenied":
            raise AwseomeError(
                "Access denied validating credentials. The principal needs "
                "sts:GetCallerIdentity."
            ) from exc
        raise AwseomeError(f"AWS error establishing session: {exc}") from exc

    account_id = identity["Account"]
    resolved_region = session.region_name or region or "us-east-1"
    return session, account_id, resolved_region


def create_client(session: boto3.Session, service: str, region: Optional[str] = None):
    """Create a service client bound to the session (and optionally a region)."""
    return session.client(service, region_name=region)


def list_regions(session: boto3.Session, service: str = "ec2") -> List[str]:
    """Return the list of regions enabled for the account.

    Falls back to the session's own region if discovery is not permitted.
    """
    try:
        client = session.client(service, region_name=session.region_name or "us-east-1")
        resp = client.describe_regions(AllRegions=False)
        regions = sorted(r["RegionName"] for r in resp.get("Regions", []))
        if regions:
            return regions
    except Exception:
        pass
    return [session.region_name or "us-east-1"]
