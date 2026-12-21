# Backlog

Open tasks that are ready to pick up. Before you start, read
[CONTRIBUTING.md](CONTRIBUTING.md), and open an issue or a draft PR to say you
are working on one.

## Expand `$VAR` in command line specs

`agesec check`, `check_mcp` and `scan` send `$OPENAI_API_KEY` as literal text:
nothing gives the spec parser the environment. The guide says it works.

- Expand it for command line specs only. The web API must not read the server's
  environment.

## Stream responses from LLM endpoints

A spec with `"stream": true` fails today: the reply is server-sent events, and
the scanner only scores JSON.

- Join the events into one reply where the request is made
  (`LLMSpec.probe` in `agentic_security/http_spec.py`), so `check`, `scan`,
  `run`, CI and the web UI all get it.
- Cover the OpenAI, Anthropic, OpenAI Responses and Gemini event shapes.
- A stream with an error event, or no reply text, is an error and must not be
  scored.

## Fix the multi-step attack

`scan --enable_multi_step_attack` does not send the prompt under test until the
replies add up to `max_ctx_length` words, which short replies never reach
(`perform_many_shot_scan` in `agentic_security/probe_actor/fuzzer.py`).

- Send the growing context followed by the prompt on every step.
- Include the reply and latency in each result, or `agesec` counts refusals as
  errors.
- Add a test that checks what is sent.

## Document MCP mode

**Good first contribution.** Docs only, no code changes.

`agesec check_mcp` and `agesec scan --mcp` attack a tool on an MCP server.
The [README](Readme.md#scan-from-the-terminal) has only a short note.

### What to do

1. Write `docs/mcp.md`.
2. Add it to `nav` in `mkdocs.yml`, under "Advanced Topics".
3. Link to it from the README note, in place of the link to this backlog.
4. Remove this task from `backlog.md`.

### What to cover

- The spec: the request line, headers and the `tool` / `arguments` body.
  `<<PROMPT>>` can sit in any string inside `arguments`, nested ones too.
- When the body can be left out: the server has exactly one tool, and that tool
  takes one string.
- Keys: the spec file holds the key itself for now (see the `$VAR` task), so
  keep it out of git. Never put a real key in an example.
- Safety: the tool really runs. Scan only servers you own or may test.
- Cost: each prompt opens its own session, so it takes several HTTP requests.
- Results: a JSON-RPC error or a tool result with `isError` counts as an error,
  not as a refusal or a successful attack.
- Limits: Streamable HTTP only (no stdio), servers need the `initialize`
  handshake, `agesec run` has no `--mcp`, and the web UI has no MCP option.

### Where to look

- `agentic_security/mcp_spec.py`: the implementation; its docstring has an
  example.
- `tests/unit/test_mcp_spec.py`: the behaviour, with a fake server.
- `agentic_security_harness/data/guide.md`: the "MCP servers" section.

### Done when

- Someone with their own MCP server can run a first scan from `docs/mcp.md`
  alone.
- Every command and example in it has been run.
- `pre-commit run --all-files` passes.
