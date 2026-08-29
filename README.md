# keyaudit-cli

Key Audit checks shell profile files for exported variables whose names resemble credentials. It reports file, line, and variable name, never the assigned value.

## Quick start

```sh
./bin/keyaudit --config keyaudit.toml tests/fixtures/profile.sh
```

Example output:

```text
tests/fixtures/profile.sh:4: exported secret-like variable API_TOKEN
tests/fixtures/profile.sh:6: exported secret-like variable AWS_SECRET_ACCESS_KEY
```

## Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `--config PATH` | `keyaudit.toml` | TOML file with scan settings and allowlists. |
| `--format text/json` | `text` | Output format for findings. |
| `--strict` | off | Treat missing or unreadable profile paths as errors. |
| `--fail-on-findings` | off | Exit with status 1 when at least one finding exists. |
| `--exclude TEXT` | empty | Skip paths containing TEXT; may be repeated. |
| `-h`, `--help` | off | Print usage and exit. |

## Configuration

The TOML file controls size limits, secret-name heuristics, allowlisted names, and excluded paths.

| Key | Type | Purpose |
| --- | --- | --- |
| `scan.max_bytes` | integer | Maximum profile size to inspect. |
| `scan.extensions` | array | Extension list reserved for callers that pre-filter files. |
| `heuristics.secret_names` | string | Extended regular expression matched against uppercase variable names. |
| `heuristics.require_export` | boolean | When true, only `export` statements are scanned. |
| `allow.names` | array | Exact variable names that should not be reported. |
| `exclude.paths` | array | Substrings that suppress matching paths. |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed with no error, or findings were allowed. |
| `1` | Findings were present and `--fail-on-findings` was used. |
| `2` | Command-line usage error. |
| `3` | Configuration or runtime error. |

## Tests

```sh
bash tests/run_tests.sh
```

The suite checks text output, JSON output, allowlisting, exclusions, the strict missing-file path, and the finding exit code.

## Notes

The heuristic is deliberately name-based. A variable named `DB_PASSWORD` is reported even if its value is empty, because the audit targets profile hygiene rather than credential validity. Review findings before changing a profile; exported values are not printed.
