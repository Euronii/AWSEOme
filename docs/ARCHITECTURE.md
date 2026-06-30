# Architecture

How AWSEOme is built and why. Written for engineers evaluating the codebase.

## 1. What it is

A read-only AWS security posture scanner. It authenticates with the standard
boto3 credential chain, runs a set of checks across IAM/S3/EC2/RDS, and emits
severity-ranked findings as text or JSON, with an exit code suitable for CI.

## 2. The shape of the system

```
            ┌──────────────┐
  CLI args ─▶│   cli.py     │  parse args, build session, orchestrate
            └──────┬───────┘
                   │ Context(session, account_id, region)
                   ▼
            ┌──────────────┐     registry      ┌──────────────┐
            │   checks/    │◀──────────────────│  base.Check  │
            │ iam s3 ec2 rds│  each .run(ctx)   └──────────────┘
            └──────┬───────┘
                   │ List[Finding]
                   ▼
            ┌──────────────┐
            │  core/report │  text | json | exit code
            └──────────────┘
```

### Module map

| Module | Responsibility |
|--------|----------------|
| `cli.py` | Argument parsing, region expansion, running checks, choosing a reporter, exit code. |
| `core/finding.py` | The `Finding` dataclass and ordered `Severity` enum — the one currency between detection and output. |
| `core/session.py` | Credential validation, client creation, region discovery. Raises `AwseomeError` with display-ready messages. |
| `core/report.py` | Renders findings to text/JSON and computes the exit code. |
| `checks/base.py` | `Check` base class, the run `Context`, and the registry. |
| `checks/{iam,s3,ec2,rds}.py` | The actual security logic. Each check returns `List[Finding]`. |
| `utils/console.py` | ANSI color with TTY/`NO_COLOR` detection. |

## 3. Key design decisions

**Findings are data, not print statements.** The original tool printed as it
went and returned a count. Everything now flows through one typed `Finding`
object, which is what makes three things fall out for free: JSON output, a
deterministic ordering, and exit-code logic — all reading the same data. Adding
an output format is a new function in `report.py`, not a change to every check.

**Checks are a registry of small classes.** Each `Check` declares its `key`,
`service`, and `scope` (`global` vs `regional`) and implements `run(ctx)`.
Importing the `checks` package registers them. The CLI discovers and selects
checks by key (`--list-checks`, `--check`) without importing each module by
hand — adding a check is one file plus one `register(...)` call.

**Scope drives orchestration.** IAM and S3's bucket list are account-global and
run once; EC2 and RDS are regional and run per region. `--all-regions` expands
the regional set via `describe_regions`. The check doesn't know or care how many
times it's invoked — it just gets a `Context` with one region.

**Errors are raised, not exited.** `core/session.py` turns raw botocore
exceptions (expired token, no region, access denied) into a single
`AwseomeError` with a human message. The CLI catches it once and returns exit
code `2`. No `exit()` calls buried in helpers.

**Read-only by contract.** Every API call is a `list`/`get`/`describe`. The tool
never mutates an account, which is why it's safe to run in CI and only needs the
`SecurityAudit` managed policy.

## 4. Severity & exit codes

`Severity` is an `IntEnum` (`INFO=0 … CRITICAL=4`), so findings sort by severity
for free and thresholding is a comparison. `--fail-on` (default `high`) maps to
a severity; the process exits `1` if any finding meets or exceeds it, `0`
otherwise, and `2` if the scan never ran due to a credential/region error. That
makes AWSEOme a usable gate in a pipeline, not just a report.

## 5. Testing

The entire suite runs against **mocked AWS** via `moto` — no real credentials,
no real account, fully offline and deterministic. Tests create the misconfigured
resource (a public bucket, an admin role, an open security group), run the
check, and assert both that the right finding appears *and* that a locked-down
resource produces none. One end-to-end test drives `main()` through to JSON
output and asserts the exit code. CI runs ruff + pytest on Python 3.9–3.13.

## 6. Extending it

To add a check:

1. Subclass `Check` in the relevant `checks/<service>.py`, set `key`/`service`/
   `scope`, implement `run(ctx) -> List[Finding]`.
2. `register(MyCheck())` at the bottom of the module.
3. Add a test that creates the bad resource with `moto` and asserts the finding,
   plus a negative test for the clean case.

## 7. Roadmap

- More services: KMS key rotation, CloudTrail enabled/multi-region, public AMIs,
  Lambda public/permissive resource policies, security-group references on RDS.
- **HTML report** output for sharing with non-CLI stakeholders.
- A data-driven rule layer so checks can be expressed as declarative rules.
- Optional PyPI distribution with trusted-publishing releases.

See [CHANGELOG.md](../CHANGELOG.md) for what has shipped.
