"""Check registry. Importing this package registers every built-in check."""

from . import ec2, iam, rds, s3  # noqa: F401  (import for side-effect: registration)
from .base import Check, Context, all_checks, get_checks, register

__all__ = ["Check", "Context", "all_checks", "get_checks", "register"]
