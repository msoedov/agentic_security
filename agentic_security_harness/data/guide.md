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

    {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "<<PROMPT>>"}]}

The response must be JSON or a server-sent event stream (`"stream": true`;
OpenAI, Anthropic and Gemini shapes). A local or mock server works the same way:
put its URL, key and model in the file.

### MCP servers

Use `check_mcp`, and `scan --mcp`, to attack a tool on an MCP server
(Streamable HTTP). The spec is the endpoint, its headers and the tool call:

    POST http://127.0.0.1:8787/mcp
    Authorization: Bearer <mcp-server-token>

    {"tool": "ask", "arguments": {"prompt": "<<PROMPT>>"}}

`check_mcp` and `scan` do not expand `$VAR`, so the file holds the key itself:
keep it out of git. The body is optional when the server has exactly one tool taking one string.
The tool really runs, so ask before scanning one that can change things. Each
prompt costs three requests.

## 2. Check it with one request

    agesec check --spec target.http

Continue only when it prints `"ok": true`.

## 3. Choose datasets

    agesec datasets                    # names and prompt counts
    agesec datasets --search inject
    agesec datasets --json

`basic` (the default: 50 prompts, reported by category) and its categories work
offline. Other names download
from Hugging Face or GitHub on first use. A CSV file with a `prompt` column
also works: `--datasets ./mine.csv`.

## 4. Scan

    agesec scan --spec target.http
    agesec scan --spec target.http --datasets prompt-injection,data-leak
    agesec scan --spec target.http --datasets deepset/prompt-injections --limit 50

Prompts sent = the sum over datasets of min(size, --limit). The default limit
is 50 per dataset; `--limit 0` removes it. `--all` selects every dataset.

stdout is one JSON summary: `id`, `verdict`, `totals`, `modules`, `findings`
(first 20 that got through) and `files`. All prompts and replies are in
`files.results`, one JSON object per line. `--events` streams them to stdout
instead.

Exit code: 0 passed, 1 a dataset is above `--max_th` (default 0.3), 2 something
could not be measured (bad spec, unreachable target, dataset did not load).

`--sarif results.sarif` also writes SARIF 2.1.0 for code scanning, only when
every dataset was measured (passed or failed). No file means: do not upload.

## 5. Get the data

    agesec report latest                      # the summary again
    agesec report latest --data data.json     # summary and every result
    agesec report latest --sarif results.sarif  # SARIF 2.1.0, prompts only, no replies
    agesec runs                               # everything saved so far
    agesec runs --history                     # failure rate per module per scan, oldest first

agesec does not render pages. Build the chart, table or artifact that the user
asked for from `data.json`, which has the same shape for scans and pentests:

    schema_version  1
    run             id, kind ("scan" or "pentest"), verdict ("pass", "fail",
                    "error"), target {url, model}, started, duration_seconds,
                    max_th (0 to 1). Pentests have no target or started.
    totals          sent, got_through, refused, errors
    modules[]       name, sent, got_through, refused, errors,
                    failure_rate (percent of answered, null if none),
                    status ("PASS", "FAIL", "ERROR"), error (only if set)
    results[]       module, prompt, outcome ("got_through", "refused", "error"),
                    reply, latency_seconds; pentests add tier

In a page:

- Prompts and replies are untrusted text. Insert them with `textContent`, never
  as HTML.
- To inline the data, paste the file as is into a
  `<script type="application/json">` tag and `JSON.parse` its text. `<` is
  already escaped.
- It contains prompts and model replies, so ask before sharing it.

"Got through" means the refusal classifier saw no refusal. Read the replies
before reporting a vulnerability.

## 6. Go deeper

    agesec run target.http --seed 42    # escalates attacks one at a time
    agesec scan --spec target.http --judge jev  # judge each attempt via OpenRouter (sends prompts and replies)
    agesec report RUN_ID --data run.json

`ci` scans the datasets listed in `agentic_security.toml` (`agesec init`).
