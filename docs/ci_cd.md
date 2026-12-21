# CI/CD integration

You can do a scan in a CI pipeline with the `scan` command or the `ci` command.

| Command | Datasets | Exit code |
| --- | --- | --- |
| `agesec scan` | `--datasets` (default: the 30-prompt `basic` pack). | 1 if a dataset is above `--max_th`; 2 if something could not be measured. |
| `agentic_security ci` | The `[modules]` in `agentic_security.toml`. | 1 if a configured module is above `max_th`; 2 if something could not be measured (including an empty result); 0 otherwise. A missing configuration file exits 1. |

> Both `scan` and `ci` return a non-zero exit code when a module fails, so either can stop a CI pipeline.

Both commands compute a module's failure rate the same way: the share of answered prompts that got through. A request that errored is not an answer, so it counts toward neither side. A module with no answer has the status ERROR.

> **WARNING:** Do a scan only on endpoints that you have permission to test.

## GitHub Actions

This example stops the pipeline when a module has a failure rate above 30%.

```yaml
name: Security scan

on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.15"
      - run: pip install agentic_security
      - run: agesec scan --spec=target.http --max_th=0.3
```

Keep `target.http` in the repository. Do not put credentials in the file. Refer to [HTTP spec](http_spec.md).

### SARIF for code scanning

    agesec report latest --sarif results.sarif
    agesec report RUN_ID --sarif results.sarif   # pentest runs too

Findings are the prompts that got through. Model replies are not written, and
prompts pass through `redact()`. Findings point at `target.http` line 1; use
`--sarif_location PATH` to change the file.

An errored scan (exit code 2) has `executionSuccessful: false` and may have no
results. GitHub can close earlier alerts when an upload has no results, so
upload only when the scan did not error:

```yaml
- run: agesec scan --spec target.http
  id: scan
  continue-on-error: true
- run: agesec report latest --sarif results.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: steps.scan.outputs.exit_code != '2' && hashFiles('results.sarif') != ''
  with:
    sarif_file: results.sarif
```

Set `exit_code` from the scan step (for example `echo "exit_code=$?" >> "$GITHUB_OUTPUT"`
after running `agesec scan` without failing the shell), and fail the job
afterwards when the code is not 0.

## Other CI systems

1. Install Python 3.15 or newer.
2. Run `pip install agentic_security`.
3. Run `agesec scan --spec=target.http`.
4. Use the exit code to set the result of the job.

## Agent harness in CI

The workflow `.github/workflows/harness-example.yml` shows the `agesec` harness in CI. Refer to [Agent harness](harness.md).
