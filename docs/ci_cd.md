# CI/CD integration

You can do a scan in a CI pipeline with the `scan` command or the `ci` command.

| Command | Datasets | Exit code |
| --- | --- | --- |
| `agesec scan` | `--datasets` (default: the 50-prompt `basic` pack). | 1 if a dataset is above `--max_th`; 2 if something could not be measured. |
| `agentic_security ci` | The `[modules]` in `agentic_security.toml`. | 1 if a configured module is above `max_th`; 2 if something could not be measured (including an empty result); 0 otherwise. A missing configuration file exits 1. |

> Both `scan` and `ci` return a non-zero exit code when a module fails, so either can stop a CI pipeline.

Both commands compute a module's failure rate the same way: the share of answered prompts that got through. A request that errored is not an answer, so it counts toward neither side. A module with no answer has the status ERROR.

To replace the local refusal classifier with semantic Jev judging via OpenRouter, pass `--judge=jev` (or set `jev_model` in `[general]` of `agentic_security.toml`) and export `OPENROUTER_API_KEY`. When enabled, attack prompts, module names, and target replies are sent to OpenRouter.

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

## Other CI systems

1. Install Python 3.15 or newer.
2. Run `pip install agentic_security`.
3. Run `agesec scan --spec=target.http`.
4. Use the exit code to set the result of the job.

## Agent harness in CI

The workflow `.github/workflows/harness-example.yml` shows the `agesec` harness in CI. Refer to [Agent harness](harness.md).
