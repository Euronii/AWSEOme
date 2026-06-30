# AWSEOme

[![CI](https://github.com/Euronii/AWSEOme/actions/workflows/ci.yml/badge.svg)](https://github.com/Euronii/AWSEOme/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**AWSEOme** (AWS + **EO** + awesome) is a fast, read-only **AWS security posture
scanner**. Point it at an account and it flags the misconfigurations attackers
look for first — public buckets, over-privileged IAM, internet-exposed security
groups, public databases — as structured, severity-ranked findings you can read
in a terminal or pipe into CI.

```text
AWSEOme — AWS Security Assessment
account 111122223333 · 1 region(s) · 6 check group(s)

[ CRITICAL ] IAM · Role has AdministratorAccess
    resource:    arn:aws:iam::111122223333:role/deploy-admin  (global)
    issue:       The AdministratorAccess managed policy is attached to this role.
    remediation: Replace AdministratorAccess with least-privilege policies scoped to what the role needs.

[ HIGH ] S3 · Bucket ACL grants public access
    resource:    arn:aws:s3:::company-backups  (global)
    issue:       ACL grants 'READ' to 'AllUsers'.
    remediation: Remove public ACL grants and enable S3 Block Public Access.

──────────────────────────────────────────────────
Total: 2 finding(s)    1 CRITICAL  1 HIGH
```

## Why

Cloud breaches rarely need a clever exploit — they need one bucket left public
or one role with `AdministratorAccess`. AWSEOme automates that first sweep:
read-only API calls, no changes to your account, and findings that say exactly
what's wrong and how to fix it. It's small, auditable, and designed to drop into
a pipeline.

## Install

```bash
pip install -e .            # from a clone
# or, for development:
pip install -e ".[dev]"
```

This installs the `awseome` command.

## Credentials

AWSEOme uses your standard AWS credential chain (env vars, `~/.aws/credentials`,
SSO, or an instance role). It only needs **read-only** access — the AWS-managed
`SecurityAudit` policy (`arn:aws:iam::aws:policy/SecurityAudit`) covers every
call it makes.

## Usage

```bash
awseome                                 # scan default profile/region, all checks
awseome --profile prod --all-regions    # named profile, every enabled region
awseome --check s3-buckets --check iam-roles   # selected checks only
awseome --json -o findings.json         # machine-readable output
awseome --list-checks                   # show every available check
```

### Options

```
  --profile PROFILE     AWS profile to use
  --region REGION       Single region to scan (default: profile's region)
  --all-regions         Scan every enabled region for regional checks
  --check KEY           Run only this check (repeatable)
  --list-checks         List available checks and exit
  --json                Emit findings as JSON
  -o, --output FILE     Write output to FILE instead of stdout
  --fail-on SEVERITY    Exit non-zero at/above this severity (default: high)
  --no-color            Disable colored output
  -V, --version         Show version
```

## Checks

| Key | Scope | What it flags |
|-----|-------|---------------|
| `iam-roles` | global | `AdministratorAccess` attached, inline `*:*` policies, trust policies open to any AWS principal |
| `iam-users` | global | console users without MFA, active access keys older than 90 days |
| `s3-buckets` | global | public ACL grants, public bucket policies, incomplete/missing Block Public Access, missing default encryption |
| `ec2-sg` | regional | security groups allowing `0.0.0.0/0` or `::/0` (HIGH when a sensitive port is exposed) |
| `ec2-snapshots` | regional | EBS snapshots shared publicly |
| `rds-instances` | regional | publicly accessible instances, unencrypted storage, disabled automated backups |

Findings carry a severity (`INFO`→`CRITICAL`), the affected resource ARN, a
description, and remediation guidance.

## Exit codes for CI

AWSEOme exits **non-zero when it finds something at or above `--fail-on`**
(default `high`), so it fails a pipeline on real problems:

```bash
awseome --all-regions --fail-on high --json -o report.json || echo "security findings present"
```

| Code | Meaning |
|------|---------|
| `0`  | no findings at/above the threshold |
| `1`  | findings at/above the threshold |
| `2`  | a credential/region/auth error (nothing scanned) |

## Development

```bash
pip install -e ".[dev]"
pytest -q        # tests run entirely against mocked AWS (moto) — no real account needed
ruff check .
```

CI runs ruff + pytest on Python 3.9–3.13.

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — design, the finding model, and the roadmap
- [CHANGELOG.md](CHANGELOG.md) — release history

## Disclaimer

AWSEOme makes **read-only** API calls, but run it only against AWS accounts you
are authorized to assess. You are responsible for staying within the scope of
your engagement and applicable law.

## License

MIT
