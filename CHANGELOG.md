# Changelog

## [2.0.0] — full rework

A ground-up rework from the original script-style tool into a structured,
testable security scanner.

### Added
- **Structured findings.** Every check returns typed `Finding` objects
  (service, check_id, severity, resource, description, remediation, region).
- **JSON output** (`--json`) alongside colored text, both projections of the
  same findings.
- **CI-friendly exit codes** — `--fail-on SEVERITY` (default `high`) makes the
  tool fail a pipeline on real problems; exit `2` for credential/region errors.
- **Multi-region scanning** (`--all-regions`) for regional services.
- **Check registry + selection** — `--list-checks` and repeatable `--check KEY`.
- **Ten checks across seven services:** IAM roles and users, S3, EC2 (security
  groups, public AMIs, public snapshots), RDS, KMS key rotation, CloudTrail
  coverage, and public Lambda functions.
- **Test suite** (20 tests) running entirely against mocked AWS (`moto`) — no
  real account required.
- **GitHub Actions CI** (ruff + pytest on Python 3.9–3.13).
- Packaging (`pyproject.toml`, `awseome` console command), a real
  `requirements.txt`, a `LICENSE`, and `docs/ARCHITECTURE.md`.

### Fixed
- **`requirements.txt` was empty** — the tool could not run from a fresh clone.
- **README was wrapped in a code fence** and documented the wrong run command.
- **README claimed checks that didn't exist** (S3 encryption/logging); the
  claims and the implementation now match.
- **S3 regional-client creation reached into private boto internals**; it now
  uses the session.

### Changed
- Credential/session handling raises clear, actionable errors instead of
  printing and calling `exit()` deep in a helper.
- One reporting layer renders text/JSON and decides exit status.

## [1.x] — original

CLI scanner for IAM roles, S3 buckets, EC2 security groups, and RDS instances,
with per-service modules and AWS error handling.
