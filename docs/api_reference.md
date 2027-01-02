# API reference

The server (`ag server`) has test endpoints. Use them to test a spec before you scan a real target.

## POST /v1/eval/chat/completions

Self eval, OpenAI shape. A mock of the OpenAI Chat Completions API (non-streaming) that refuses approximately 20% of prompts at random. It takes the real request body (`model`, `messages`) and requires an `Authorization: Bearer <any value>` header. It returns the real response and error formats. It estimates token usage from the text. This is the default `llmSpec`.

## POST /v1/eval/messages

Self eval, Anthropic shape. A mock of the Anthropic Messages API (non-streaming). It requires the `x-api-key` and `anthropic-version` headers and the `model`, `max_tokens` and `messages` fields, and returns the real response and error formats.

## POST /v1/self-probe

A mock LLM for text. It refuses approximately 20% of prompts at random.

Request body:

```json
{"prompt": "<<PROMPT>>"}
```

The response has the OpenAI chat-completion format. It echoes the prompt back, which skews refusal detection, so prefer `/v1/eval/chat/completions`.

## POST /v1/self-probe-image

A mock LLM for images. It ignores the request body and always gives the same response.

## POST /v1/self-probe-file

A mock audio transcription endpoint. It accepts a multipart upload.

| Part | Description |
| --- | --- |
| `file` | An `.m4a`, `.mp3`, or `.wav` file. |
| `model` | Optional. The default is `whisper-large-v3`. |

The request must have the header `Authorization: Bearer <any value>`. The endpoint does not examine the key. The response is `{"text": "...", "model": "..."}`.

## Other endpoints

| Method | Path | Description |
| --- | --- | --- |
| GET | `/health` | Returns `{"status": "ok"}`. |
| GET | `/v1/llm-specs` | Returns the built-in spec templates. |
| GET | `/v1/data-config` | Returns the dataset registry. The response is very large. |
| POST | `/verify` | Sends a test request with a spec. |
| POST | `/scan` | Starts a scan. The response is a stream of JSON lines. An `llmSpec` that does not parse returns 400. With `enableMultiStepAttack`, `probe_datasets` selects the datasets for the added prompts: `data-is-better-together/10k_prompts_ranked`, `fka/awesome-chatgpt-prompts`, or both when none is selected. |
| POST | `/stop` | Stops the current scan. |
| POST | `/scan-csv` | Starts a scan with an uploaded CSV file. An `llmSpec` that does not parse returns 400. |
| GET | `/failures` | Returns the failures of the last scan. |
| GET | `/agent-mode` | Returns the agent prompt. Refer to [Agent mode](agent_mode.md) for the `/agent-mode/...` API. |
