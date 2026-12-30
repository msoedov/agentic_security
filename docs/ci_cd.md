# CI/CD integration

You can do a scan in a CI pipeline with the `scan` command or the `ci` command.

| Command | Datasets | Exit code |
| --- | --- | --- |
| `ag scan` | `--datasets` (default: the 63-prompt `basic` pack). | 1 if a dataset is above `--max_th`; 2 if something could not be measured, including a scan that `--max_budget` or `--max_time` stopped early. |
| `ag ci` | The `[modules]` in `ag.toml`. | 1 if a configured module is above `max_th`; 2 if something could not be measured (including an empty result, or a scan that `maxBudget` stopped early) or the configuration file or its `llmSpec` cannot be used; 0 otherwise. A missing configuration file exits 1. |

> Both `scan` and `ci` return a non-zero exit code when a module fails, so either can stop a CI pipeline.

Both commands compute a module's failure rate the same way: the share of answered prompts that got through. A request that errored is not an answer, so it counts toward neither side. A module with no answer has the status ERROR.

> **WARNING:** Do a scan only on endpoints that you have permission to test.

## GitHub Actions

The repository ships a composite action in `action/`, so the job is a checkout
and one step. This example stops the pipeline when a module has a failure rate
above 30%:

```yaml
name: Security scan

on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: msoedov/agentic_security/action@v1
        with:
          spec: target.http
          max_th: "0.3"
          sarif: results.sarif
```

The action installs `agentic_security` from the version it is pinned to, then
runs `ag scan`, or `ag ci` with `command: ci`. It keeps ag's exit code, so the
job fails exactly as the table at the top of this page says. The code is also
an output, `exit_code`, for a step that reports the result itself.

| Input | Default | Meaning |
| --- | --- | --- |
| `command` | `scan` | `scan` a spec, or `ci` for the `[modules]` in `ag.toml`. |
| `spec` | none | File path or inline HTTP spec. Required by `scan`. |
| `datasets` | `basic` | Dataset names or CSV files, as `--datasets`. |
| `max_th` | `0.3` | Failure rate from 0 to 1 above which a dataset fails. |
| `max_budget` | `1000000` | Most requests to send. |
| `max_time` | `0` | Seconds before the scan stops early and saves what it sent. |
| `sarif` | none | Write SARIF 2.1.0 here. |
| `sarif_location` | `target.http` | File the SARIF findings point at. |
| `failed` | none | Send only the attacks that got through a saved scan. |
| `extra_args` | none | More flags, split on whitespace, such as `--safe`. |
| `install` | `true` | Install `agentic_security` from the action's version first. |
| `python_version` | `3.15` | Python version to set up. |

`ci` reads `ag.toml` and takes none of the scan inputs: one of them exits 2
instead of being silently ignored.

The action runs on every push to this repository: `tests/unit/test_action.py`
drives its script against the fake LLM endpoint and checks the exit codes 0, 1
and 2.

### Without the action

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
      - run: pip install git+https://github.com/msoedov/agentic_security@main  # pin a commit SHA
      - run: ag scan --spec=target.http --max_th=0.3
```

Keep `target.http` in the repository. Do not put credentials in the file. Refer to [HTTP spec](http_spec.md).

### SARIF for code scanning

`--sarif` writes the findings as SARIF 2.1.0 for GitHub code scanning. `scan`
writes the file only when every dataset was measured, whether it passed or
failed, so no exit code has to be passed between steps:

```yaml
- run: ag scan --spec target.http --sarif results.sarif
- if: ${{ !cancelled() && hashFiles('results.sarif') != '' }}
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: results.sarif
```

| Scan result | Exit code | SARIF file | Job | Code scanning alerts |
| --- | --- | --- | --- | --- |
| Pass | 0 | Written, no results | Green | Earlier alerts close |
| Fail, all datasets measured | 1 | Written, with findings | Red | Findings upload |
| Fail, some dataset `ERROR` | 1 | Not written | Red | Unchanged |
| Error | 2 | Not written | Red | Unchanged |

A rerun with `--failed` also needs an answer to every attack. If one is missing,
it writes no file, even when every dataset has the status `FAIL`.

Findings are the prompts that got through. Model replies are not written, and
prompts pass through `redact()`. Findings point at `target.http` line 1; use
`--sarif_location PATH` to change the file. The SARIF output also has the version of
`agentic_security` that wrote it.

`ag report SCAN_ID --sarif results.sarif` writes the same format for a saved
scan. It writes the file even when something could not be
measured, with `executionSuccessful: false`.

## Other CI systems

1. Install Python 3.15 or newer.
2. Run `pip install git+https://github.com/msoedov/agentic_security`.
3. Run `ag scan --spec=target.http`.
4. Use the exit code to set the result of the job.
