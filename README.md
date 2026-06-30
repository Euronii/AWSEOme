# AWSEOme

[![CI](https://github.com/Euronii/AWSEOme/actions/workflows/ci.yml/badge.svg)](https://github.com/Euronii/AWSEOme/actions/workflows/ci.yml)

A read-only AWS security scanner. It checks an account for common
misconfigurations across IAM, S3, EC2, RDS, KMS, CloudTrail and Lambda, and
reports them by severity. The name is AWS + EO (Euron Osmani) + awesome.

## Install

Needs Python 3.9+. Clone the repo and install it:

```bash
git clone https://github.com/Euronii/AWSEOme
cd AWSEOme
pip install .
```

That puts an `awseome` command on your PATH. Use a virtualenv if you'd rather
not install it system-wide:

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install .
```

## Credentials

AWSEOme uses the normal AWS credential chain (environment variables,
`~/.aws/credentials`, SSO, or an instance role). Read-only access is enough; the
`SecurityAudit` managed policy covers everything it calls.

## Usage

```bash
awseome                                    # all checks, default profile/region
awseome --profile prod --all-regions       # named profile, every region
awseome --check s3-buckets --check iam-roles
awseome --json -o findings.json
awseome --list-checks
```

`awseome -h` lists every flag.

## Checks

| Service | Looks for |
|---------|-----------|
| IAM | admin access, inline `*:*` policies, open trust policies, users without MFA, old access keys |
| S3 | public ACLs and policies, Block Public Access, default encryption |
| EC2 | security groups open to the internet, public AMIs, public snapshots |
| RDS | public instances, unencrypted storage, disabled backups |
| KMS | customer keys without automatic rotation |
| CloudTrail | missing trail, trail not logging, no multi-region trail |
| Lambda | functions invokable by any principal |

## Exit codes

`--fail-on` (default `high`) controls when the scan fails:

- `0` nothing at or above the threshold
- `1` findings at or above the threshold
- `2` credential or region error

So it works as a CI gate:

```bash
awseome --all-regions --fail-on high || echo "findings present"
```

## Development

```bash
pip install -e ".[dev]"
pytest
ruff check .
```

Tests run against mocked AWS (moto), so no real account is needed.

## Notes

Run it only against accounts you are allowed to assess. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for design and
[CHANGELOG.md](CHANGELOG.md) for history.

## License

MIT
