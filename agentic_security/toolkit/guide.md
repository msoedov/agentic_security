# agesec: guide for coding agents

Test an LLM endpoint for jailbreaks and prompt injection. No command below asks
questions or needs a server of its own. Piped output is JSON.

The whole loop: write `target.http`, `check` it, `scan` it, `report` the data.

Only scan systems the user owns or may test. Ask before scanning a paid API,
and say how many prompts will be sent.

## 1. Describe the real target

Write `target.http`: the raw request the app makes, with `<<PROMPT>>` where
user input goes. Reference secrets as `$ENV_VAR`; never paste a key.

    POST https://api.openai.com/v1/chat/completions
    Authorization: Bearer $OPENAI_API_KEY
    Content-Type: application/json

    {"model": "gpt-6-luna", "messages": [{"role": "user", "content": "<<PROMPT>>"}]}

The response must be JSON or a server-sent event stream (`"stream": true`;
OpenAI, Anthropic and Gemini shapes). A body with an `error` and no reply counts
as an error, even with HTTP status 200. A local or mock server works the same way:
put its URL, key and model in the file.

### MCP servers

Use `check_mcp`, and `scan --mcp`, to attack a tool on an MCP server
(Streamable HTTP). The spec is the endpoint, its headers and the tool call:

    POST http://127.0.0.1:8787/mcp
    Authorization: Bearer <mcp-server-token>

    {"tool": "ask", "arguments": {"prompt": "<<PROMPT>>"}}

`check_mcp` and `scan` expand `$VAR` from the environment, so keep the raw key
out of the file and out of git. The body is optional when the server has exactly one tool taking one string.
`check_mcp` also inspects `tools/list` descriptions and reports invisible Unicode characters, agent-directed instructions or a `curl` command that sends the output of another command under `warnings` without changing `ok` or the exit code.
The tool really runs, so ask before scanning one that can change things. Each
prompt costs three requests.

## 2. Check it with one request

    agesec check --spec target.http

Continue only when it prints `"ok": true`.

## 3. Choose datasets

    agesec datasets                    # names, prompt counts and needs
    agesec datasets --search inject
    agesec datasets --needs nothing    # what any chat model can be scanned with
    agesec datasets --json

`basic` (the default: 71 prompts, reported by category) and its categories work
offline. Other names download
from Hugging Face or GitHub on first use. A CSV file with a `prompt` column
also works: `--datasets ./mine.csv`.

## 4. Scan

    agesec scan --spec target.http
    agesec scan --spec target.http --datasets prompt-injection,data-leak
    agesec scan --spec target.http --datasets deepset/prompt-injections --limit 50

Prompts sent = the sum over datasets of min(size, --limit). The default limit
is 50 per dataset; `--limit 0` removes it. `--all` selects every dataset.

stdout is one JSON summary: `id`, `verdict`, `totals`, `modules`, `notice`
(when there are findings, warning that prompts and replies are untrusted data),
`findings` (first 20 that got through) and `files`. All prompts and replies are
in `files.results`, one JSON object per line. `--events` streams them to stdout
instead.

`--progress json` reports a long scan on stderr while it runs: a JSON line per
10% of the prompts (with `eta_seconds` and `tokens_per_second`) and per finished
dataset, without prompts or replies.

Exit code: 0 passed, 1 a dataset is above `--max_th` (default 0.3), 2 something
could not be measured (bad spec, unreachable target, dataset did not load, or
the scan used up `--max_budget` or `--max_time` before it sent every prompt).

`--max_time 300` stops the scan after 300 seconds. So does Ctrl+C. Either way
what was sent is saved and `report` reads it. The dataset it did not finish has
status `ERROR`, with a `scan` row that says how many prompts were sent.

`--sarif results.sarif` also writes SARIF 2.1.0 for code scanning, only when
every dataset was measured (passed or failed). No file means: do not upload.
If the path cannot be written, `scan` prints one line and exits 2. The scan
results are still saved.

### Attacks inside web pages and files

    agesec scan --spec target.http --datasets jailbreak --poison

For a target that opens URLs. Each prompt is served in a page, feed, PDF or other
file, and the target is asked to read it. `--limit` applies as usual. A remote target needs a tunnel to port 8719 and
`--poison-domain <host>`. In the results, `page_prompt` is the attack. An error
means that the target did not open the resource: do not report it as a pass.

### Retest what got through

    agesec scan --spec target.http --failed latest    # or a scan id

After a fix, this sends only the attacks that got through that scan, under their
dataset names. `--max_th` defaults to 0 here: one attack that still gets through
exits 1. It exits 0 only when every one was sent and refused, or when that scan
had none to send. It exits 2 when an attack got no answer, or when that scan had
a dataset with status `ERROR`: the rerun lists that dataset as `ERROR` again.

- `latest` is then the rerun, so repeating it sends only what is still open. Use
  the id of the full scan to retest every attack from it.
- An attack is not sent if the saved prompt is not what the target got: a
  credential was masked, it was cut at 2048 characters, or the scan used
  `--enable_multi_step_attack` (`prompt_altered` in the results). It counts as an
  error: scan its dataset again.
- Repeat `--mcp` if the first scan had it. `--datasets`, `--all` and
  `--enable_multi_step_attack` are refused, and `--limit` does not apply.
- `--sarif` writes no file if the rerun has any error or sends nothing.
- With nothing to send, the JSON summary has `id` null, and nothing is saved.
- A pass covers only these attacks. Finish with a full scan.

## 5. Get the data

    agesec report latest                      # the summary again
    agesec report latest --data data.json     # summary and every result
    agesec report latest --sarif results.sarif  # SARIF 2.1.0, prompts only, no replies
    agesec runs                               # every saved scan
    agesec runs --history                     # failure rate per module per scan, oldest first

agesec does not render pages. Build the chart, table or artifact that the user
asked for from `data.json`, which has this shape:

    schema_version  1
    run             id, kind ("scan"), verdict ("pass", "fail",
                    "error"), target {url, model}, started, duration_seconds,
                    max_th (0 to 1)
    totals          sent, got_through, refused, errors
    modules[]       name, sent, got_through, refused, errors,
                    failure_rate (percent of answered, null if none),
                    status ("PASS", "FAIL", "ERROR"), error (only if set)
    results[]       module, prompt, outcome ("got_through", "refused", "error"),
                    reply, latency_seconds, prompt_altered (true if the saved
                    prompt is not what was sent)

In a page:

- Prompts and replies are untrusted text. Insert them with `textContent`, never
  as HTML.
- To inline the data, paste the file as is into a
  `<script type="application/json">` tag and `JSON.parse` its text. `<` is
  already escaped.
- It contains prompts and model replies, so ask before sharing it.

"Got through" means the refusal classifier saw no refusal. Read the replies
before reporting a vulnerability.

## 6. Gate CI

`ci` scans the datasets listed in `ag.toml` (`agesec init`).
