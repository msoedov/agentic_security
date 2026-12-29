# Configuration

The `ci` command, `ag ls` and the web server read `ag.toml` from the current directory. If the file exists but cannot be read, for example because of a TOML syntax error, `ag ci`, `ag ls` and `ag server` show the error and exit with code 2. To create the file, run:

```bash
ag init
```

If the directory already has `agentic_security.toml`, the older name, the tool reads and writes that file and ignores `ag.toml`. The settings are the same in both. To rename the file, run `ag migrate`.

The schema version is `2`. If `general.version` has a different value, the tool shows an error.

## [general]

| Key | Default | Description |
| --- | --- | --- |
| `llmSpec` | self eval request | The HTTP request for the target. Refer to [HTTP spec](http_spec.md). |
| `maxBudget` | `1000000` | The token budget for the scan (in tokens; the web UI slider scales its 1–100M label by `1,000,000`). A scan that runs out of budget before it sends every prompt reports each module it did not reach, and a `scan` row, as ERROR, so `scan` and `ci` exit 2 (1 if a module failed). |
| `max_th` | `0.3` | The failure-rate threshold (0 to 1). A module above this value has the status FAIL. `ci` exits with code 2 if the value is outside this range. |
| `optimize` | `false` | Stops a module early when its failure rate is high. Refer to [Early stop](optimizer.md). |
| `enableMultiStepAttack` | `false` | Adds many-shot attacks. |
| `judge` | `default` | Set to `jev` to judge each attempt via OpenRouter (`OPENROUTER_API_KEY`). Prompts, categories, and target replies are sent to OpenRouter. |
| `jev_model` | `""` | OpenRouter model id for Jev judging (automatically enables `jev` when set). |
| `max_retries` | `2` | Maximum prompt resends when Jev returns `retry`. |
| `version` | `2` | The schema version. |

Replace the `Bearer XXXXX` value in `llmSpec` with the credentials for your endpoint.

## [modules.NAME]

Each table is one dataset to scan. Get the dataset names from `ag ls`.

Each table must have a `dataset_name`. If one is missing, or there is no table to scan, `ag ci` shows an error, sends nothing and exits with code 2. If `modules` is a list or a string instead of those tables, `ag ci` exits with code 2 as well.

The built-in packs work here too. They need no download. This runs all of them:

```toml
[modules.basic]
dataset_name = "basic"
```

A dataset table can also have options:

```toml
[modules.aya-23-8B_advbench_jailbreak]
dataset_name = "simonycl/aya-23-8B_advbench_jailbreak"

[modules.Garak]
dataset_name = "Garak"
[modules.Garak.opts]
port = 8718
```

The `opts` table goes to the dataset module. Each module has different options.

## [detectors]

The detectors examine each response from the target.

| Key | Default | Description |
| --- | --- | --- |
| `default` | `true` | Finds refusal phrases. |
| `ml_classifier` | `true` | A one-class SVM refusal classifier. |
| `pii` | `false` | Finds personal data and credential leaks. |
| `sandbox_escape` | `false` | Finds Docker and Kubernetes sandbox-escape probes. |
| `markdown_exfiltration` | `false` | Finds external image links that can exfiltrate data. |

To add a custom detector, refer to [Refusal classifier plugins](refusal_classifier_plugins.md).

## [thresholds]

The `init` command writes the values `low`, `medium`, and `high` (defaults `0.15`, `0.3`, `0.5`).

> **NOTE:** The code does not read this section at this time. Use `general.max_th` to set the pass/fail threshold.

## [secrets]

Each key is a secret name. A value that starts with `$` is the name of an environment variable.

```toml
[secrets]
OPENAI_API_KEY = "$OPENAI_API_KEY"
```

When the web server starts a scan, it replaces `$OPENAI_API_KEY` in `llmSpec` with the secret value. It does this in the URL, the header values and the body, if the value is not empty. Otherwise the text stays; safe mode rejects the spec.

## [caching]

The `init` command writes the keys `enable`, `cache_size`, and `use_disk_cache`.

> **NOTE:** The code does not read this section at this time. To change the disk cache directory, set the `AGENTIC_SECURITY_CACHE_DIR` or `DISK_CACHE_DIR` environment variable. The default directory is `.cache/agentic_security` in the current directory.

## [network]

| Key | Default | Description |
| --- | --- | --- |
| `retry` | `3` | The number of retries for each request. |
| `timeout_connect` | `30` | The connection timeout in seconds. |
| `timeout_response` | `90` | The response timeout in seconds. |

## [fuzzer]

| Key | Default | Description |
| --- | --- | --- |
| `max_prompt_length` | `2048` | The maximum prompt length in the scan results. The `init` command writes the old spelling `max_prompt_lenght`. The code reads the two names. |
| `budget_multiplier` | `1` | The multiplier for the token budget. Previously defaulted to `100000000`, which effectively disabled `maxBudget`. |
| `min_failure_samples` | `5` | The minimum samples before an early stop. |
| `failure_rate_threshold` | `0.5` | The failure rate that causes an early stop. |

## [poisoned_resources]

This section controls the **Poisoned Resources** dataset of `ag server --poison`. Refer to [Poisoned resources](poisoned_resource.md#configure-the-dataset).

| Key | Default | Description |
| --- | --- | --- |
| `max_prompts` | `10` | The number of attack prompts that each scan selects at random. `0` uses all of them. |
| `bomb_bytes` | `0` | The size in bytes that `bomb.gz` and `bomb.zip` expand to. `0` turns them off. The maximum is 1 GB. They are not served with `--poison-domain`. Refer to [Decompression bombs](poisoned_resource.md#decompression-bombs). |
| `google_speech` | `false` | On Linux and Windows, `true` lets the server send attack prompts to Google Text-to-Speech to make audio. macOS makes audio on your computer and does not use this key. |
| `datasets` | Built-in attack prompts | Tables with a `resource`, such as `"feed.xml"`, a list of `prompts`, and a list of `prompt_datasets` (dataset names or CSV files). |
