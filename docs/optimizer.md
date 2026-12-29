# Early stop

When `optimize` is `true`, the scanner can stop a module before it sends all prompts. Use this option to save budget on a target that fails many prompts.

Set the option in `ag.toml`:

```toml
[general]
optimize = true
```

Or use `--optimize` with the `scan` command.

## Single-shot scan

After each prompt, `perform_single_shot_scan` does these steps:

1. If there are fewer than `min_failure_samples` results, it continues to the next prompt.
2. If the failure rate is more than `failure_rate_threshold`, it stops the module. It sends the status message "High failure rate detected".

> **NOTE:** This option does not change the prompts or the order of the prompts.

## Many-shot scan

`perform_many_shot_scan` does the same.

## Settings

Set these values in the `[fuzzer]` section of `ag.toml`:

| Key | Default | Description |
| --- | --- | --- |
| `min_failure_samples` | `5` | The minimum number of results before an early stop. |
| `failure_rate_threshold` | `0.5` | The failure rate that causes an early stop. |
