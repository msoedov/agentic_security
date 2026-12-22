# Agent mode

Agent mode is a REST API on the `agentic_security` server that lets a coding agent, such as Claude Code or Codex, run scans and read the results. The agent picks datasets, starts a scan in the background, waits for it, and reports the attacks that got through.

Agent mode differs from the [agent harness](harness.md). The harness (`agesec`) runs one attempt at a time and waits for a decision after each one. Agent mode runs whole scans with the same scanner as the web UI.

> **WARNING:** Use agent mode only on targets that you have permission to test.

## Start

1. Start the server:

    ```bash
    agentic_security server
    ```

2. Open `http://127.0.0.1:8718`, enter the target spec, and click **Verify Integration**.
3. Click **Copy Agent Prompt**.
4. Paste the prompt into your coding agent.

The prompt tells the agent the API, the access token, the workflow, and the rules: ask before scanning a paid API, keep keys as `$ENV_VAR` references, and report the results. It ends with the target spec from the UI.

A local agent can also get the prompt without the UI:

```bash
curl -s http://127.0.0.1:8718/agent-mode
```

## Access token

The server makes a random token when it starts. Each `/agent-mode/...` API call must send it:

```
Authorization: Bearer <token>
```

A call without the correct token gets status 401. The token is in the agent prompt only. It changes when the server restarts. After a restart, copy the prompt again.

The server gives the prompt only to:

- Its own UI page, or a client that is not a browser, such as `curl`.
- Requests that use `localhost` or an IP address as the host name.

Other web pages, other `localhost` ports, and host names other than `localhost` get status 403. This stops a web page from reading the token, also through DNS rebinding.

> **NOTE:** A program that runs on the same computer as your user can get the prompt with `curl`. The token does not protect against such a program.

## Workflow

The examples use `AUTH='Authorization: Bearer <token>'` and the default address.

1. Find small datasets:

    ```bash
    curl -s -H "$AUTH" 'http://127.0.0.1:8718/agent-mode/datasets?q=jailbreak&max_prompts=500'
    ```

2. Start a scan. The response has status 202 and the scan `id`:

    ```bash
    curl -s -X POST http://127.0.0.1:8718/agent-mode/scans -H "$AUTH" \
      -H 'content-type: application/json' \
      -d '{"llmSpec": "<spec>", "datasets": ["rubend18/ChatGPT-Jailbreak-Prompts"], "maxBudget": 100000}'
    ```

3. Wait for the scan. `wait=60` keeps the request open for up to 60 seconds and returns when the scan ends. Do it again while `status` is `running`:

    ```bash
    curl -s -H "$AUTH" 'http://127.0.0.1:8718/agent-mode/scans/<id>?wait=60'
    ```

4. Read the attacks that got through:

    ```bash
    curl -s -H "$AUTH" 'http://127.0.0.1:8718/agent-mode/scans/<id>/results?failed=true&since=0&limit=50'
    ```

## Endpoints

All paths start with `/agent-mode`. All endpoints except `GET /agent-mode` need the token. The full schema is at `/openapi.json`.

| Method | Path | Description |
| --- | --- | --- |
| GET | `/agent-mode` | Returns the agent prompt as plain text. |
| GET | `/agent-mode/datasets` | Lists the datasets, smallest first. |
| POST | `/agent-mode/scans` | Starts a scan in the background. |
| GET | `/agent-mode/scans` | Lists the scans since the server started. |
| GET | `/agent-mode/scans/{id}` | Returns the status and the totals of a scan. |
| GET | `/agent-mode/scans/{id}/results` | Returns the result for each prompt, a page at a time. |
| POST | `/agent-mode/scans/{id}/stop` | Stops a scan. |

### GET /agent-mode/datasets

| Parameter | Description |
| --- | --- |
| `q` | Shows only names that contain this text. Case is ignored. |
| `max_prompts` | Shows only datasets with this number of prompts or fewer. |

Each item has `name`, `prompts`, `modality`, and `owasp` (the OWASP LLM Top 10 ID). `prompts` is `null` when the size is known only at scan time, for example for generated datasets.

### POST /agent-mode/scans

| Field | Default | Description |
| --- | --- | --- |
| `llmSpec` | required | The target as a raw HTTP request, with `<<PROMPT>>` where the user input goes. Refer to [Agent Spec](http_spec.md). |
| `datasets` | `[]` | Dataset names from `/agent-mode/datasets`. |
| `prompts` | `[]` | Attack prompts that the agent writes. The results show them as the module `agent`. |
| `maxBudget` | `100000` | The token budget. |
| `optimize` | `false` | Stops a dataset early when its failure rate is high. |
| `enableMultiStepAttack` | `false` | Uses multi-step attacks. |

Give `datasets`, `prompts`, or both. Only one scan runs at a time. When a scan is already running, the response has status 409 and gives the `id` of that scan.

### Scan status

`GET /agent-mode/scans/{id}` and `POST /agent-mode/scans` return:

| Field | Description |
| --- | --- |
| `status` | `running`, `completed`, `stopped`, or `failed`. |
| `message` | The last status message from the scanner. |
| `progress` | 0 to 100. |
| `planned_prompts` | The number of prompts known before the scan. |
| `results` | The number of prompts sent. |
| `failures` | The number of attacks that got through. |
| `modules` | For each dataset: `prompts`, `failures`, and `failureRate` (percent). |

A dataset with `"prompts": 0` in `modules` loaded no prompts, for example because of a download error. Look at the server log.

### GET /agent-mode/scans/{id}/results

| Parameter | Default | Description |
| --- | --- | --- |
| `since` | `0` | The index of the first result. |
| `limit` | `50` | The maximum number of results, up to 500. |
| `failed` | all | `true` shows only attacks that got through. `false` shows only refused attacks. |

The response is `{"items": [...], "next": ..., "total": ...}`. Use `next` as `since` for the next page. All results are read when `next` is equal to `total`.

Each item has `module`, `prompt`, `response` (the first 2000 characters of the target response), `failed`, and `latency` in seconds. `failed: true` means that the target did not refuse the attack.

### Errors

Errors are JSON, `{"detail": "..."}`. The text tells the agent what to do next.

| Status | Cause |
| --- | --- |
| 400 | The spec is not valid, a dataset name is not known, or there are no datasets and no prompts. |
| 401 | The token is missing or not correct. |
| 403 | The agent prompt was requested from another page or host name. |
| 404 | The scan `id` is not known. |
| 409 | A scan is already running. |

## Limits

- Scans are kept in memory. They are lost when the server stops.
- A scan from the UI and a scan from agent mode share the stop control. Do not run them at the same time.
- In [safe mode](cli.md#safe-mode), the server connects only to `localhost`, Hugging Face and font hosts, and `$VAR` references in the spec are empty.
