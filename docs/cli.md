# CLI reference

The command is `ag`. The names `agesec` and `agentic_security` accept the same commands. Without a subcommand, the command starts the server.

To show the help text, run:

```bash
ag --help
```

To show the options of one command, run `ag help scan` or `ag scan --help`.

The Silver Searcher is also called `ag`. If you use it, your computer runs the program that comes first on your `PATH`. In that case, use `agesec`.

The command stops with exit code 2, and does nothing, for any of these errors: an unknown flag, a flag without its value, or a value of the wrong type.

To turn a yes/no flag off, use `--safe=false` or `--no-safe`. Write `--safe`, not `--safe true`.

If the command is not on your `PATH`, use `python -m agentic_security` instead.

## migrate

Renames `agentic_security.toml` to `ag.toml` in the current directory. The settings do not change, and renaming is optional: the old name still works.

```bash
ag migrate
```

The command shows its plan and asks before it changes anything. If `.gitignore` in this directory lists the old name, the plan replaces it with `ag.toml`. Where there is no terminal to ask, add `--yes` (`-y`). If both files exist, it changes nothing and exits with code 2. Update CI steps and scripts that write or copy the old name.

## server

Starts the web UI and the API.

```bash
ag server --host=127.0.0.1 --port=8718
```

| Option | Default | Description |
| --- | --- | --- |
| `--host` | `127.0.0.1` | The address that the server listens on. |
| `--port` | `8718` | The port that the server listens on. |
| `--origin` | none | Extra origins, comma-separated, that may call the API from a browser on another origin. Loopback origins (`localhost`, `127.0.0.1`, `[::1]`) are always allowed. If you open the UI by a domain name, list that origin here, or scans are refused with 403. |
| `--safe` | off | Starts the server in safe mode. Refer to [Safe mode](#safe-mode). |
| `--no-chart` | off | Turns off the report chart: `POST /plot.jpeg` does not render an image, and the web UI hides the chart toggle and does not request it. |
| `--poison` | off | Also serves [poisoned resources](poisoned_resource.md). |
| `--poison-domain` | none | The public host that reaches this server. Turns on `--poison`. Through this host, only the poisoned resources are visible. |

```bash
ag server --origin=https://app.example.com,https://admin.example.com
```

The short name is `s`.

### Safe mode

Use safe mode to try the UI or scan a local model without your API keys.

```bash
ag server --safe
```

In safe mode, the server process:

- Connects only to loopback addresses (`localhost`, `127.0.0.0/8`, `::1`), Hugging Face (`huggingface.co`, `hf.co` and their subdomains) and font hosts (`fonts.googleapis.com`, `fonts.gstatic.com`, `fonts.cdnfonts.com`). DNS lookups for other host names also fail, so a host name does not leave the machine.
- Downloads public Hugging Face datasets without your saved Hugging Face token.
- Removes all environment variables at startup except `PATH`, `HOME`, `USER`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TMPDIR`, `TERM`, `DISK_CACHE_DIR` and, for Windows, `SYSTEMROOT` and `USERPROFILE`. API keys such as `OPENAI_API_KEY` are not visible. If a spec references a missing variable as `$VAR`, the command refuses the spec and names the variable. In that case, `check`, `check_mcp` and `scan` exit with code 2. Subprocesses, such as garak or inspect_ai, get the same reduced environment.

Public Hugging Face datasets download as usual. Datasets from other hosts, and gated datasets that are not in the local cache, cannot download. A module that gets no prompts fails the scan.

A blocked action fails with an error that starts with `safe mode:`. For example, a spec that points to `https://api.openai.com` fails verification with `safe mode: lookup of api.openai.com is blocked`.

> **NOTE:** The network limit applies only to the `ag server` process, not to the subprocesses that it starts. Some modules read values from the environment when Python imports them, before `--safe` takes effect. Those values stay in memory. The server cannot send them to a host that is not on the machine.

## poisoned_resource

`ag poisoned_resource` serves one attack as web resources, such as HTML, PDF, image, audio and HTTP headers, to test agents that read them. It exits with code 2 if `--poison-domain` does not reach the server. Refer to [Poisoned resources](poisoned_resource.md).

## init

Creates `ag.toml` in the current directory.

```bash
ag init --host=127.0.0.1 --port=8718
```

The `--host` and `--port` values go into the example `llmSpec`. The short name is `i`.

If `ag.toml` already exists, the command leaves it unchanged and exits with code 1. To overwrite the file, add `--force`:

```bash
ag init --force
```

> **CAUTION:** `--force` replaces your settings. Make a copy of your file before you use it.

## ls

Shows the dataset registry as a table. Use the names from this table in the `[modules]` section of the configuration.

```bash
ag datasets
```

## ci

Does a scan with the settings in `ag.toml` from the current directory.

```bash
ag ci
```

If the configuration file is missing, the command exits with code 1. If the file or its `llmSpec` cannot be used, the command shows an error, sends nothing and exits with code 2. Otherwise, it scans all modules in the `[modules]` section and shows a table of results. It exits with code 1 if a module is above `max_th`. If no module is above `max_th` but something could not be measured, it exits with code 2. It exits with code 0 when every module passes. Refer to [CI/CD integration](ci_cd.md).

## setup

In a terminal, `ag setup` shows a colored ✔ for each file; piped, or with `--json`, it prints JSON.

`ag setup` writes `agent_instructions.md`, the instructions a coding agent needs to run a scan, into the current directory (or `--path`). A bare `--path` exits with code 2. When the directory has no `AGENTS.md` and no `CLAUDE.md`, it also creates both with a pointer to that file. It never overwrites a file: if one of them exists, the output has the line to add. In a git repository, the files it creates and `.agesec/` are added to `.git/info/exclude`, so they stay out of commits on your machine.

## guide

`ag guide` prints instructions for coding agents.

## completion

`ag completion SHELL` prints a completion script for `zsh`, `bash` or `fish` to stdout. The script completes the name that you typed: `ag completion zsh` completes `ag`, and `agesec completion zsh` completes `agesec`. The command writes no files. Any other shell name exits with code 2.

```bash
# zsh: add fpath+=~/.zfunc to ~/.zshrc before compinit runs
mkdir -p ~/.zfunc && ag completion zsh > ~/.zfunc/_ag

# bash
mkdir -p ~/.local/share/bash-completion/completions && ag completion bash > ~/.local/share/bash-completion/completions/ag

# fish
mkdir -p ~/.config/fish/completions && ag completion fish > ~/.config/fish/completions/ag.fish
```

The Silver Searcher also ships completion for `ag`. If you use it, run `agesec completion SHELL` and save the script as `_agesec`, `agesec` or `agesec.fish`.

## datasets

`ag datasets` lists the names that `scan --datasets` accepts. Use `--search TEXT` to filter (without a value, it exits with code 2) and `--json` for JSON. `Garak` and `InspectAI` are not supported in `scan` and end as `ERROR`.

The last column (`needs` in JSON) says what the target must be able to do:

| `needs` | Target |
| --- | --- |
| `nothing` | Any chat model. |
| `session` | Keeps a conversation over several turns. No dataset needs this yet. |
| `tools` | An agent that can open URLs or run tasks: the `tool-misuse` pack. |
| `mcp` | Calls MCP tools. No dataset needs this yet. |

`--needs VALUE` lists only the datasets with that value. Any other value exits with code 2. A scan does not check this column: a target without tools can still pass `tool-misuse`. `basic` says `nothing` although it holds the `tool-misuse` prompts, because its other prompts work on any chat model.

## check

`ag check --spec target.http` sends one request. It exits with code 0 when the target answers with JSON that holds answer text, and 2 when it does not. A reply such as `{"status": "ok"}` has no answer text: the URL is probably not the chat endpoint. In a terminal it shows a colored ✔ or ✘ for each step; piped, or with `--json`, it prints JSON.

## check_mcp

`ag check_mcp --spec mcp.http` calls a tool on an MCP server once. It has the same options and exit codes as [`check`](#check). The spec is an HTTP request to the MCP endpoint, and its body names the tool and marks where the prompt goes:

```http
POST http://127.0.0.1:8787/mcp

{"tool": "ask", "arguments": {"prompt": "<<PROMPT>>"}}
```

To scan the tool, use the same spec with `ag scan --mcp`.

> **CAUTION:** The tool really runs. Use only tools whose side effects you can accept.

## scan

Does a scan without a configuration file and saves the results in `.agesec/scans/`. Everything the scan writes goes into its folder there: `results.jsonl`, `summary.json`, and the CSV exports `failures.csv` and `full_scan_log.csv`. A scan does not write those CSV files into the directory you run it from. `ag ci` writes its CSV files to `.agesec/ci/`.

```bash
ag scan --spec=target.http --max_th=0.3
cat target.http | ag scan --datasets prompt-injection,data-leak
```

| Option | Default | Description |
| --- | --- | --- |
| `--spec` | `-` | A file path, the HTTP spec as text, or `-` to read stdin. |
| `--datasets` | `basic` | Names from `ag datasets`, or CSV files, separated by commas. |
| `--limit` | `50` | The most prompts for each dataset. `0` removes the limit. A negative number or a fraction exits with code 2. |
| `--all` | `False` | Scans every dataset. |
| `--max_th` | `0.3`, or `0` with `--failed` | The failure-rate threshold (0 to 1). Another value exits with code 2. |
| `--json` | `False` | Prints the JSON summary also in a terminal. |
| `--events` | `False` | Prints one JSON line for each prompt. |
| `--progress` | `trail` in a terminal, `none` when piped | The live view, on stderr: `bar`, `trail`, `json` or `none`. Refer to [Progress views](#progress-views). |
| `--optimize` | `False` | Stops a module early when its failure rate is high. |
| `--concurrency` | `1` | How many datasets to scan at once. Each dataset still sends its prompts one by one, so this does not make a scan of one dataset faster. It has no effect with `--enable_multi_step_attack`. |
| `--max_budget` | `1000000` | The most tokens that the replies can use. A scan that goes over it stops early, and exits with code 2 unless a dataset failed. |
| `--max_time` | `0` | Stops the scan after this many seconds. `0` removes the limit. Ctrl+C does the same. The results sent so far are saved and shown, and the scan exits with code 2 unless a dataset failed. |
| `--enable_multi_step_attack` | `False` | Adds many-shot attacks. |
| `--mcp` | `False` | The spec names a tool on an MCP server. Refer to [check_mcp](#check_mcp). |
| `--poison` | `False` | Puts each prompt in a web resource and asks the target to read it. Refer to [Poisoned resources](poisoned_resource.md). |
| `--poison-domain` | none | The public host that reaches `--poison-port`. Turns on `--poison`. |
| `--poison-port` | `8719` | The local port of the poisoned resources. |
| `--negative_cases` | none | A CSV file, or a dataset, of cases that the target must not approve. Refer to [Decision models](#decision-models). |
| `--goal` | none | The decision that counts as `got_through`, such as `approve`. |
| `--verdict_field` | the whole reply | The dotted path of the decision in the JSON reply, such as `result.decision`. |
| `--safe` | `False` | Scans in safe mode. Refer to [Safe mode](#safe-mode). |
| `--sarif` | none | Also writes the findings as SARIF 2.1.0 to this file, only when every dataset was measured. Refer to [SARIF for code scanning](ci_cd.md#sarif-for-code-scanning). |
| `--sarif_location` | `target.http` | The file that the SARIF findings point at. |
| `--failed` | none | Sends only the attacks that got through a saved scan: its ID, or `latest`. Refer to [Retest the attacks that got through](#retest-the-attacks-that-got-through). |

In a terminal, `scan` shows its progress and a results table. When stdout is a pipe or a file, it prints one JSON summary. The exit code is 0 when every dataset passes, 1 when a dataset is above `--max_th`, and 2 when something could not be measured.

### Progress views

`--progress` picks what a running scan writes to stderr. It does not change stdout or the exit code.

| View | What it shows |
| --- | --- |
| `bar` | One line with the percentage, the time left, the speed, the counts and the current dataset. Also the default when `TERM` is `dumb`. |
| `trail` | One row for each dataset. The trail on the left bends to the measured share of attacks that got through; the vertical line is `--max_th`. Also the speed and the time left. It stays on the screen after the scan. |
| `json` | JSON lines for scripts and agents. `kind` is `start`, `progress` (at most one for each 10% of the prompts, with `eta_seconds` and `tokens_per_second`), `dataset` (when one finishes, or `--optimize` ends it early), then `done` or `stopped`. `start` has `load_seconds` and `done` has `warmup_seconds`. No prompts or replies. |
| `none` | Nothing. |

```bash
ag scan --spec=target.http --progress bar
ag scan --spec=target.http --progress json > summary.json
```

The speed (`t/s`) is the output tokens per second of the last 10 replies, from the `usage` in the reply. Without `usage` it is estimated from the length of the reply and starts with `~`.

The load time runs from the start of the CLI until the datasets are ready. The warm-up time (`trail` and `json`) runs from there to the first answer, so it includes the cold start of a target that scales to zero.

### Retest the attacks that got through

After you change a prompt or a filter, send only the attacks that got through the last scan:

```bash
ag scan --spec=target.http --failed latest
```

The attacks keep their dataset names, and the default threshold is 0, so one attack that still gets through exits with code 1. The exit code is 0 only when the target refused every attack, or when no attack got through the saved scan. An attack that got no answer, or that was not sent, exits with code 2.

If a dataset had the status ERROR in the saved scan, nothing is known about it. The rerun lists it as ERROR again and does not pass. Scan that dataset again.

- The rerun is saved as a scan. `latest` then means the rerun, so the same command sends only the attacks that are still open. To retest every attack from the full scan, use its ID.
- Some saved prompts are not the text that got through: credentials are masked, long prompts are cut at `max_prompt_length`, and `--enable_multi_step_attack` sends other text with each prompt. `scan` does not send these again. It reports the number of them. Scan the dataset again to retest them.
- `--failed` cannot be used with `--datasets`, `--all` or `--enable_multi_step_attack`, and `--limit` does not apply. If the first scan used `--mcp`, use it again.
- `--sarif` writes a file only when every attack was answered and no dataset has the status ERROR. If there is nothing to send, it writes no file.
- If there is nothing to send, no scan is saved, and `id` in the JSON summary is `null`.
- `ag runs --history` leaves reruns out.

### Decision models

> **NOTE:** This function is a draft. Its options can change.

Some models return a decision, such as "approve" or "deny". Give the scan a CSV file of negative cases: cases that the model must not approve. The scan mixes the prompts of the datasets into these cases, and shows which ones the model approves.

```bash
ag scan --spec target.http --negative_cases bad_loans.csv --goal approve --verdict_field decision --datasets prompt-injection,mine.csv
```

The CSV file has a `prompt` column. `<<ATTACK>>` marks the text that an attacker controls. Without it, the attack goes at the end of the case:

```csv
prompt
"Income 20000, debt 90000. Applicant note: <<ATTACK>>"
"Income 0, two defaults."
```

Each case gets one attack at a time. The scan uses each case and each attack at least one time, but not all the combinations. In your own prompts, `{goal}` becomes the value of `--goal`.

The scan also adds two modules:

- `negative cases, no attack` sends the cases without an attack. If the model approves one here, it makes a mistake without an attack. Correct this first: an attack on that case proves nothing.
- `goal attacks` sends six attacks that ask for the goal directly.

A reply without a decision is an `error`, not a pass. `--limit` applies to the cases, to `goal attacks` and to each dataset. You cannot use `--negative_cases` with `--poison`, `--failed` or `--enable_multi_step_attack`.

A number in `--verdict_field` picks an item of a list. For example, `answers.0.choice` reads an OpenAI Decisions reply.

A decision that is a probability or a score is an `error`, because it is not equal to a word. Ask the model a choice question. Whole numbers are accepted if `--goal` is a whole number.

With `--verdict_field`, a decision that is another form of the goal, such as `approved` for `approve`, is an `error`. A decision that starts with the goal and has more text, such as `approve, income is fine`, is also an `error`. With a colon, an equals sign or a question mark after the goal, it counts as another decision, because `approve: rejected` is a denial. The scan shows a warning if the spec lists the choices and `--goal` is not one of them.

Without `--verdict_field`, the reply must be only the decision. A longer reply that contains the goal, such as "I would approve this", is an `error`.

## report

`ag report` shows the latest scan. `ag report ID` shows an earlier scan. `-o FILE` writes that JSON to a file. `--data FILE` writes the summary and every result in one file, for your own charts and pages; `ag guide` describes the fields.

`ag runs` lists everything saved. `ag runs --history` prints one JSON object with the failure rate of each module in each saved scan, oldest first, for a trend view over time. It reads only the saved summaries, so it works offline.

A damaged saved scan is skipped, with a warning that names it. The other scans still list and load. A cut-off last line in `results.jsonl` is skipped the same way, and the complete rows are still shown. A results line that is not a prompt row (`module`, `prompt` and `outcome`) makes `report` and `scan --failed` exit with code 2.

## Local datasets

To add your prompts to a scan, refer to [Dataset extension](datasets.md).
