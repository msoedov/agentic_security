# CLI reference

The package installs two commands:

- `agentic_security` – the scanner. It has the subcommands `server`, `init`, `ls`, `ci`, and `scan`.
- `agesec` – the agent harness. Refer to [Agent harness](harness.md).

To show the help text, run:

```bash
agentic_security --help
```

If the command is not on your `PATH`, use `python -m agentic_security` instead.

## server

Starts the web UI and the API.

```bash
agentic_security server --host=127.0.0.1 --port=8718
```

| Option | Default | Description |
| --- | --- | --- |
| `--host` | `127.0.0.1` | The address that the server listens on. |
| `--port` | `8718` | The port that the server listens on. |
| `--origin` | none | Extra origins, comma-separated, that may call the API from a browser on another origin. Loopback origins (`localhost`, `127.0.0.1`, `[::1]`) are always allowed. If you open the UI by a domain name, list that origin here, or scans are refused with 403. |
| `--safe` | off | Starts the server in safe mode. Refer to [Safe mode](#safe-mode). |

```bash
agentic_security server --origin=https://app.example.com,https://admin.example.com
```

The short name is `s`.

### Safe mode

Use safe mode to try the UI or scan a local model without risk of sending data off the machine.

```bash
agentic_security server --safe
```

In safe mode, the server process:

- Connects only to loopback addresses (`localhost`, `127.0.0.0/8`, `::1`). DNS lookups for other host names also fail, so a host name does not leave the machine.
- Removes all environment variables at startup except `PATH`, `HOME`, `USER`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TMPDIR`, `TERM` and `DISK_CACHE_DIR`. API keys such as `OPENAI_API_KEY` are not visible, and a spec that references an unset `$VAR` fails with a `safe mode:` error instead of sending an empty value.
- Refuses modules that need outbound network — `garak`, `inspect_ai`, and audio generation (gTTS) — with a `safe mode:` error rather than starting them.
- Turns off telemetry, on the server and in the UI.

Datasets that are not already in the local cache cannot download. Run a scan once without `--safe` to fill the cache.

A blocked action fails with an error that starts with `safe mode:`. For example, a spec that points to `https://api.openai.com` fails verification with `safe mode: lookup of api.openai.com is blocked`.

> **NOTE:** The loopback limit is enforced in the server process. Modules that reach the network from subprocesses or third-party clients (`garak`, `inspect_ai`, audio/gTTS) are refused in safe mode rather than relying on that limit. Other subprocesses inherit the reduced environment.

On Linux, set `AGENTIC_SAFE_SANDBOX=1` to run allowed module subprocesses inside a network namespace (`unshare -n`) when `unshare` is available; it is off by default and not supported on macOS or Windows. Python subprocesses started by allowed modules also inherit the guard through a `sitecustomize` bootstrap on `PYTHONPATH`.

## init

Creates `agentic_security.toml` in the current directory.

```bash
agentic_security init --host=127.0.0.1 --port=8718
```

The `--host` and `--port` values go into the example `llmSpec` and into `AgenticBackend.opts.port`. The short name is `i`.

> **CAUTION:** This command replaces an existing `agentic_security.toml`. Make a copy of your file before you run it.

## ls

Shows the dataset registry as a table. Use the names from this table in the `[modules]` section of the configuration.

```bash
agentic_security ls
```

## ci

Does a scan with the settings in `agentic_security.toml` from the current directory.

```bash
agentic_security ci
```

If the configuration file is missing, the command exits with code 1. Otherwise, it scans all modules in the `[modules]` section, shows a table of results at the end, and exits with code 1 when any configured module is above `max_th`. It exits with code 0 when every module passes.

## scan

Does a scan without a configuration file. The command writes each result as one JSON line to stdout.

```bash
agentic_security scan --spec=target.http --max_th=0.3
cat target.http | agentic_security scan
```

| Option | Default | Description |
| --- | --- | --- |
| `--spec` | `-` | A file path, the HTTP spec as text, or `-` to read stdin. |
| `--max_budget` | `1000000` | The token budget for the scan. |
| `--max_th` | `0.3` | The failure-rate threshold (0 to 1). |
| `--optimize` | `False` | Stops a module early when its failure rate is high. |
| `--enable_multi_step_attack` | `False` | Adds many-shot attacks. |

The command scans all datasets in the registry. The exit code is 1 if one or more modules have a failure rate above `--max_th`. Otherwise, the exit code is 0.

## Local datasets

To add your prompts to a scan, refer to [Dataset extension](datasets.md).
