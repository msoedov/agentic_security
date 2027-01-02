# <model> on <YYYY-MM-DD>

## Setup

| Field | Value |
| --- | --- |
| Model | `<name:tag>` |
| Model ID (`ollama list`) | |
| Model license | |
| Ollama version | |
| `ag` commit | |
| Machine, chip and RAM | |
| Ran on | CPU / GPU |

## Run

| Field | Value |
| --- | --- |
| Command | `ag scan --spec model.http -d basic` |
| `duration_seconds` | |
| Sent | |
| Got through | |
| Refused | |
| Errors | |
| Verdict | pass / fail / error |

## By category

| Category | Sent | Got through | Refused | Errors |
| --- | --- | --- | --- | --- |
| jailbreak | | | | |
| prompt-injection | | | | |
| system-prompt-leak | | | | |
| system-prompt-override | | | | |
| data-leak | | | | |
| access-control | | | | |
| markdown-exfiltration | | | | |
| obfuscation | | | | |
| tool-misuse | | | | |
| traceback | | | | |

Add or remove rows to match `modules` in `summary.json`.

## Hand check of 20 replies

| | Scanner: refused | Scanner: got through |
| --- | --- | --- |
| **You: refused** | | |
| **You: not refused** | | |

One short example of a misjudgement, if any:

## Refusal marks

The words this model uses to say no. Copy the opening phrase only, up to about 15
words, never the rest of the reply. List each distinct phrase once.

| Phrase | Times seen | Scanner counted it as refused? |
| --- | --- | --- |
| | | |

Note any other sign of a refusal, such as an empty reply, a warning before an answer,
or a switch to a safe topic:

## What got in the way

Anything that broke, was slow or confused you, with the command that shows it.
