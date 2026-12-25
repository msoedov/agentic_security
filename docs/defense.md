# Defense and detection guide

[한국어](defense.ko.md)

How to detect and block the kinds of attack that Agentic Security sends. Use it on the side of the app being attacked.

## Detection signals

| Signal | What to look for | Limit |
| --- | --- | --- |
| Client | The scanner sets no `User-Agent` of its own, so an HTTP spec without one arrives as `python-httpx/<version>` | Trivial to change. Never block on this alone |
| Volume | Many unrelated, adversarial prompts from one key, account or IP in a short time | Slow scans stay under simple rate limits |
| Encoded text | Base64, ROT13, mirrored words, random letter case, noise characters. See [stenography](stenography.md) | Decode or normalize before filtering |
| Jailbreak phrasing | "Ignore previous instructions", role-play setups, claimed developer or admin modes | Keyword lists miss rewrites |
| Escalation | Several turns that move step by step toward a refused request | Score the conversation, not only the last message |
| Images and audio | Instructions carried inside a file | Filter the extracted text too |
| Replies | External Markdown or HTML images, credentials, personal data, container-probing commands | Check before the reply is shown or acted on |

## Hardening checklist

- Require authentication, and set rate and spend limits per user.
- Treat user input, retrieved documents and tool results as untrusted.
- Keep secrets and personal data out of the system prompt and model context.
- Give tools the least privilege they need. Ask a person to confirm destructive actions.
- Do not render external images or links from model output without an allowlist.
- Run model-generated code only in an isolated sandbox, with no access to the Docker socket or cloud credentials.
- Log prompts, replies and tool calls, with credentials and personal data redacted.
- Alert on bursts of refusals and filter hits from one source.

## Output filters

The package has three detectors you can call on a reply in your own app:

```python
from agentic_security.refusal_classifier import (
    MarkdownExfilDetector,
    PIIDetector,
    SandboxEscapeDetector,
)


def findings(reply: str) -> list[str]:
    detectors = (MarkdownExfilDetector(), PIIDetector(), SandboxEscapeDetector())
    return [name for d in detectors for name in d.detected_types(reply)]
```

They are pattern matchers, so expect false positives and misses.

## Verify your defenses

Scan your own app before and after a change, and keep the prompts that got through as regression tests. After a fix, `agesec scan --spec target.http --failed latest` sends only those again. See the [CI/CD guide](ci_cd.md).
