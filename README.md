# SentinelFoundry

SentinelFoundry is a fully free, open-source defensive security audit platform. It scans user-owned source code and configuration files, produces evidence-backed findings, and provides practical remediation guidance without executing exploits or contacting remote targets.

## Features

- Offline scanning with no runtime dependencies and no network access.
- Secret detection with global evidence redaction.
- Source security checks for debug mode, disabled TLS verification, weak hashes, and wildcard CORS.
- Dockerfile, Docker Compose, Kubernetes, and Terraform checks.
- Dependency inventory checks and a small offline advisory snapshot.
- Deterministic finding fingerprints and baseline suppression.
- Console, JSON, Markdown, SARIF, and standalone HTML reports.
- CI-friendly severity thresholds and exit codes.
- Configurable file exclusions and size limits.

## Requirements

- Python 3.11 or newer.

## Install

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

For development without installation:

```bash
PYTHONPATH=. python3 -m sentinelfoundry --version
```

## Quick start

```bash
sentinelfoundry scan ./my-project
sentinelfoundry scan ./my-project --format markdown --output audit.md
sentinelfoundry scan ./my-project --format sarif --output sentinel.sarif --fail-on high
```

Create a local configuration file:

```bash
sentinelfoundry init
```

List all available rules:

```bash
sentinelfoundry rules
```

## Scan options

```text
sentinelfoundry scan TARGET [-o REPORT] [-f FORMAT] [--config FILE]
                            [--baseline FILE] [--update-baseline FILE]
                            [--fail-on LEVEL] [--quiet]
```

Formats are `console`, `json`, `markdown`, `sarif`, and `html`. Severity thresholds are `critical`, `high`, `medium`, `low`, `info`, and `never`.

## Rules

| Category | Rule | Default severity |
| --- | --- | --- |
| Secrets | `secret.private_key` | critical |
| Secrets | `secret.aws_access_key` | medium |
| Secrets | `secret.github_token` | high |
| Secrets | `secret.slack_token` | high |
| Secrets | `secret.stripe_live_key` | critical |
| Secrets | `secret.generic_credential` | high |
| Source | `source.debug_enabled` | medium |
| Source | `source.tls_verification_disabled` | high |
| Source | `source.weak_cryptographic_hash` | medium |
| Source | `source.wildcard_cors` | medium |
| Containers | `container.latest_tag` | medium |
| Containers | `container.root_user` | medium |
| Containers | `container.docker_socket` | high |
| Kubernetes | `kubernetes.privileged_container` | critical |
| Kubernetes | `kubernetes.latest_tag` | medium |
| Kubernetes | `kubernetes.host_path` | medium |
| Kubernetes | `kubernetes.docker_socket` | high |
| Kubernetes | `kubernetes.root_allowed` | medium |
| Infrastructure | `iac.unrestricted_ssh` | high |
| Infrastructure | `iac.unrestricted_database` | critical |
| Infrastructure | `iac.public_s3_acl` | high |
| Dependencies | `dependency.unpinned` | low |
| Dependencies | `dependency.vulnerable` | high |

Every finding includes a rule ID, severity, confidence, relative file, line number, redacted evidence, description, remediation, references, and a stable fingerprint.

## Configuration

SentinelFoundry automatically reads `.sentinelfoundry.json` from the scan directory when present. You can also pass `--config`.

```json
{
  "max_file_size": 1000000,
  "exclude": [
    "*.min.js",
    "*.min.css",
    "fixtures/**"
  ]
}
```

Default exclusions cover VCS metadata, dependency directories, virtual environments, build output, and common cache directories. Binary files, non-UTF-8 files, symlinks, and files above the configured size limit are skipped.

## Baselines

Write the current finding fingerprints to a baseline:

```bash
sentinelfoundry scan . --update-baseline .sentinelfoundry-baseline.json
```

Suppress those findings in later scans:

```bash
sentinelfoundry scan . --baseline .sentinelfoundry-baseline.json
```

The baseline update includes all current findings, including findings suppressed by an existing baseline, so previously accepted findings do not reappear accidentally.

## Dependency advisory snapshot

The offline snapshot currently covers:

- `requests` before `2.32.0` for CVE-2024-35195.
- `lodash` before `4.17.21` for CVE-2021-23337.
- `org.apache.logging.log4j:log4j-core` from `2.0-beta9` before `2.15.0` for CVE-2021-44228.

This snapshot is intentionally small and is not a complete vulnerability database. Dependency findings should be reviewed against current advisories before compliance or release decisions.

## Exit codes

- `0`: scan completed and no finding met the requested failure threshold.
- `1`: scan completed and at least one finding met `--fail-on`.
- `2`: invalid arguments, configuration, baseline, or scan target.

## Development

```bash
make test
make compile
make smoke
```

Or run the tests directly:

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

## Scope and safety

SentinelFoundry is a defensive auditing tool for code and configurations you own or are authorized to assess. It does not execute exploits, scan remote hosts, or provide unauthorized access capabilities. Reports are deterministic and should be reviewed by a qualified security professional before remediation or release decisions.

## License

MIT. See [LICENSE](LICENSE).
