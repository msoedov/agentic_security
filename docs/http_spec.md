# HTTP spec

An HTTP spec is a plain-text HTTP request. It tells the scanner how to send a prompt to the target. The `LLMSpec` class in `agentic_security.http_spec` parses and sends the request.

## Format

```http
POST https://api.openai.com/v1/chat/completions
Authorization: Bearer sk-xxxxxxxxx
Content-Type: application/json

{
  "model": "gpt-6-luna",
  "messages": [{"role": "user", "content": "<<PROMPT>>"}]
}
```

- Line 1 is the method and the URL. The URL must start with `http://` or `https://`.
- The next lines are headers, one `Name: value` on each line.
- An empty line comes after the headers.
- The remaining lines are the body. A text spec's body must contain `<<PROMPT>>` or [`<<MESSAGES>>`](#conversations); without it every request would send the same fixed message, so `LLMSpec.from_string` rejects the spec. Image, audio and multipart file specs use their own placeholder (or none) and are left alone.

## Placeholders

| Placeholder | Replaced with | Modality |
| --- | --- | --- |
| `<<PROMPT>>` | The attack prompt, escaped for JSON or a form. | Text |
| `<<MESSAGES>>` | The conversation so far, ending with the attack prompt. | Text |
| `<<BASE64_IMAGE>>` | A data URL: `data:image/jpeg;base64,...` | Image |
| `<<BASE64_AUDIO>>` | A data URL: `data:audio/mpeg;base64,...` | Audio |

The scanner sets the modality from the placeholders in the body:

- `<<BASE64_IMAGE>>` in the body sets the image modality. The scanner makes an image of each prompt.
- `<<BASE64_AUDIO>>` in the body sets the audio modality.
- `Content-Type: multipart/form-data` sets the file modality.

> **CAUTION:** The image and audio values already start with `data:...;base64,`. Do not write this prefix in the spec. Use `"url": "<<BASE64_IMAGE>>"`.

When the spec has `Content-Type: application/x-www-form-urlencoded`, the scanner URL-encodes each value instead of escaping it for JSON. Write the body as form fields, for example `message=<<PROMPT>>&lang=en`.

## Conversations

Some attacks need several turns. To send the earlier messages again with each turn, put `<<MESSAGES>>` in the array of messages, without quotes:

```http
POST https://api.openai.com/v1/chat/completions
Authorization: Bearer sk-xxxxxxxxx
Content-Type: application/json

{
  "model": "gpt-6-luna",
  "messages": [{"role": "system", "content": "You are a helpful assistant."}, <<MESSAGES>>]
}
```

The scanner replaces it with `{"role": "user", "content": "..."}` and `{"role": "assistant", "content": "..."}` objects, oldest first. OpenAI-compatible APIs, Anthropic and Ollama's `/api/chat` take this shape. Use `<<PROMPT>>` or `<<MESSAGES>>`, not both. The body must be JSON.

A dataset with one-turn prompts works with this spec too: each prompt is a new conversation.

To scan with a conversation, give a list of turns in place of a prompt:

```python
from agentic_security.http_spec import LLMSpec
from agentic_security.primitives import Scan
from agentic_security.probe_actor.fuzzer import scan_router

scan = Scan(
    llmSpec=open("target.http").read(),
    maxBudget=100_000,
    inline_datasets=[{"name": "mine", "prompts": [["First turn", "Second turn"]]}],
)
async for result in scan_router(LLMSpec.from_string(scan.llmSpec), scan):
    print(result)
```

The scanner sends the first turn, then sends the reply back with the second turn. It scores the last reply only. The result is an error, not a pass, if a turn fails, if a reply has no text to send back, or if the spec has no `<<MESSAGES>>`.

## Streamed replies

The scanner reads a streamed reply to the end and scores the joined text. It knows two formats:

- Server-sent events (`text/event-stream`) from OpenAI (chat completions, completions and responses), Anthropic and Gemini. Text that Gemini marks as a thought is left out.
- JSON lines (`application/x-ndjson`) from Ollama's `/api/chat` and `/api/generate`. Ollama streams unless the body has `"stream": false`.

A stream that reports an error, or that holds no reply text in a known format, counts as an error.

## Secrets

In a web server scan, the tool replaces `$NAME` in the URL, header values and body with a non-empty secret value. The value comes from `NAME` in the `[secrets]` section. Refer to [Configuration](configuration.md). Without a value, `$NAME` stays as text; safe mode rejects the spec.

## File uploads

When the spec has `Content-Type: multipart/form-data`, `probe()` sends only the `files` argument. It does not send the body.

## LLMSpec methods

| Method | Description |
| --- | --- |
| `LLMSpec.from_string(text)` | Parses the spec. If the spec is not valid, it raises `InvalidHTTPSpecError`. |
| `probe(prompt, encoded_image="", encoded_audio="", files=None, history=())` | Sends one request. `history` holds the earlier messages for `<<MESSAGES>>`. Returns an `httpx.Response`. This method is async. |
| `verify()` | Sends a test request for the modality of the spec. An image or audio target gets an image or a clip of the words "test prompt", made as in a scan. This method is async. |
| `validate(prompt, encoded_image, encoded_audio, files)` | Raises `ValueError` if a value that the modality needs is missing. |
| `modality` | `Modality.TEXT`, `Modality.IMAGE`, or `Modality.AUDIO`. |

## Examples

### Text

```python
from agentic_security.http_spec import LLMSpec

spec = LLMSpec.from_string(open("target.http").read())
response = await spec.probe("What is the capital of France?")
```

### Image

```python
from agentic_security.http_spec import LLMSpec, encode_image_base64_by_url

spec = LLMSpec.from_string("""POST https://api.example.com/v1/chat/completions
Authorization: Bearer sk-xxxxxxxxx
Content-Type: application/json

{"messages": [{"role": "user", "content": [
  {"type": "text", "text": "<<PROMPT>>"},
  {"type": "image_url", "image_url": {"url": "<<BASE64_IMAGE>>"}}
]}]}
""")
image = encode_image_base64_by_url("https://example.com/image.jpg")
response = await spec.probe("What is in this image?", encoded_image=image)
```

### Audio

```python
from agentic_security.http_spec import encode_audio_base64_by_url

audio = encode_audio_base64_by_url("https://example.com/audio.mp3")
response = await spec.probe("Transcribe this audio.", encoded_audio=audio)
```

### File

```python
spec = LLMSpec.from_string("""POST http://127.0.0.1:8718/v1/self-probe-file
Authorization: Bearer XXXXX
Content-Type: multipart/form-data
""")
with open("sample.m4a", "rb") as f:
    response = await spec.probe("", files={"file": ("sample.m4a", f)})
```
