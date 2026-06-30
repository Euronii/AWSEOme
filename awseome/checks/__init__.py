"""Check registry. Importing this package registers every built-in check."""

from . import (  # noqa: F401  (import for side-effect: registration)
    awslambda,
    cloudtrail,
    ec2,
    iam,
    kms,
    rds,
    s3,
)
from .base import Check, Context, all_checks, get_checks, register

__all__ = ["Check", "Context", "all_checks", "get_checks", "register"]
