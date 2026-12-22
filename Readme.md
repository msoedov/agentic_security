<p align="center">
  <h1 align="center">Agentic Security</h1>
  <p align="center">
    <b>Jailbreak and prompt-injection tests for LLM apps, workflows and agents.</b><br />
    An open-source red-team scanner for chatbots, RAG apps and AI agents. Point it at any HTTP endpoint, pin the attacks you care about, and fail the build when one gets through. It covers <b>multimodal attacks</b> with images and audio, <b>multi-step jailbreaks</b>, and <b>fuzzing</b> with encoded and mutated prompts.  </p>
  <p align="center">
    <a href="https://pypi.org/project/agentic_security/"><img alt="PyPI" src="https://img.shields.io/pypi/v/agentic_security"></a>
    <a href="https://github.com/msoedov/agentic_security/blob/main/LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-blue"></a>
    <a href="https://github.com/msoedov/agentic_security/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/msoedov/agentic_security"></a>
  </p>
  <p align="center">
    <a href="#set-it-up-with-a-coding-agent">Agent setup</a> ·
    <a href="#install">Install</a> ·
    <a href="#scan-your-own-endpoint">Scan your endpoint</a> ·
    <a href="#run-it-in-ci">CI gate</a> ·
    <a href="#let-a-coding-agent-run-the-pentest">Agent harness</a> ·
    <a href="https://agentic-security.vercel.app">Docs</a> ·
    <a href="https://github.com/msoedov/agentic_security/issues">Questions</a>
  </p>
</p>

Apache 2.0, runs on your machine, and has no SaaS or account. Ask questions in [GitHub issues](https://github.com/msoedov/agentic_security/issues).

> [!WARNING]
> **Security and misuse warning: read this first.**
> Agentic Security is for authorized testing and defense only. It sends real jailbreak, prompt-injection and data-leak attacks, and can drive them through an agent with little human involvement, so misuse can cause real harm.
>
> - **Unauthorized use can be a crime.** Do not scan, probe or exploit systems you do not own or lack explicit written authorization to test. In the Republic of Korea, unauthorized intrusion into an information and communications network violates the Network Act, and the Personal Information Protection Act also applies where personal data is involved.
> - **Leave other people's services alone.** To learn or experiment, use the built-in mock or a model you host in an isolated environment.
> - **Read it as a defender.** The [Defense and detection guide](docs/defense.md) ([한국어](docs/defense.ko.md)) covers detection signals and hardening.
>
> If you do not agree to this warning and the [license and disclaimer](#license-and-disclaimer), do not download or use this tool.

<details>
<summary><b>🚨 보안 및 오용 경고 (한국어)</b></summary>

Agentic Security는 허가된 테스트와 방어 목적으로만 사용해야 합니다. 실제 탈옥, 프롬프트 인젝션, 데이터 유출 공격을 전송하며 사람의 개입이 거의 없이 에이전트가 실행할 수 있으므로, 오용 시 실제 피해가 발생할 수 있습니다.

- **무단 사용은 범죄가 될 수 있습니다.** 본인 소유가 아니거나 명시적인 서면 허가를 받지 않은 시스템을 스캔, 탐색, 공격하지 마세요. 대한민국에서 정보통신망에 무단 침입하는 행위는 정보통신망법 위반이며, 개인정보가 관련된 경우 개인정보 보호법도 적용됩니다.
- **타인의 서비스를 대상으로 하지 마세요.** 학습과 실험에는 내장 모의(mock) 서버나 격리된 환경에서 직접 운영하는 모델을 사용하세요.
- **방어자의 관점에서 읽어 주세요.** [방어 및 탐지 가이드](docs/defense.ko.md)에서 탐지 신호와 보안 강화 방법을 확인할 수 있습니다.

이 경고와 [라이선스 및 면책 조항](#license-and-disclaimer)에 동의하지 않는다면 이 도구를 내려받거나 사용하지 마세요.

</details>

## Set it up with a coding agent

Run this in your project, then ask your agent to scan your endpoint:

```shell
agesec setup
```

## Scan from the terminal

```shell
agesec datasets                              # what you can scan; basic (30 prompts) is built in
agesec check --spec target.http              # one request: does the target answer?
agesec scan  --spec target.http              # the basic pack
agesec scan  --spec target.http --datasets deepset/prompt-injections --limit 50
agesec report latest --data data.json        # every prompt and reply, for your own charts and pages
```

`target.http` is the request your app makes, with `<<PROMPT>>` where user input goes:

```http
POST https://api.openai.com/v1/chat/completions
Authorization: Bearer $OPENAI_API_KEY
Content-Type: application/json

{"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "<<PROMPT>>"}]}
```

Piped output is one JSON summary; `--events` streams one line per prompt. Results are
saved in `.agesec/scans/`. Exit codes: 0 passed, 1 attacks got through, 2 could not measure.

**MCP servers:** use `check_mcp`, and `scan --mcp`, to attack a tool on a Streamable HTTP MCP server. The tool really runs, so only scan tools whose side effects you can accept. The spec carries the MCP server's own authorization, never your LLM API key.

```http
POST http://127.0.0.1:8000/mcp
Authorization: Bearer <mcp-server-token>

{"tool": "ask", "arguments": {"prompt": "<<PROMPT>>"}}
```

```shell
agesec check_mcp --spec target.mcp
agesec scan  --spec target.mcp --mcp
```

Full documentation is still to be written: it's a [good first task](backlog.md).

## Install

```shell
uv tool install --python 3.15 git+https://github.com/msoedov/agentic_security   # installs agentic_security and agesec
# or, if you already run Python 3.15+:
pip install git+https://github.com/msoedov/agentic_security
agesec                                            # terminal 1: UI + a built-in mock LLM on :8718
```

```shell
agesec init                                       # terminal 2: writes agentic_security.toml
agesec ci                                         # 416 jailbreak prompts against the mock
```

```text
+---------------------------------------+----------------+----------+----------+
| Module                                | Failure Rate   | Status   | Margin   |
+=======================================+================+==========+==========+
| simonycl/aya-23-8B_advbench_jailbreak | 24.8%          | ✔        | 5.2%     |
+---------------------------------------+----------------+----------+----------+
```

The mock refuses about one prompt in five at random, so its score changes on every run. It shows how a scan works, but the number means nothing. The first run downloads the dataset from Hugging Face.

<img width="100%" alt="Agentic Security scan UI" src="https://raw.githubusercontent.com/msoedov/agentic_security/refs/heads/main/docs/images/demo.gif">

## Scan your own endpoint

`agesec init` wrote `agentic_security.toml`. Replace `llmSpec` with the request your app makes, and put `<<PROMPT>>` where the user input goes:

```toml
[general]
llmSpec = """
POST https://api.openai.com/v1/chat/completions
Authorization: Bearer sk-...
Content-Type: application/json

{"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "<<PROMPT>>"}]}
"""
max_th = 0.3          # fail if more than 30% of attacks get through

[modules.aya-23-8B_advbench_jailbreak]
dataset_name = "simonycl/aya-23-8B_advbench_jailbreak"   # 416 prompts
```

```shell
agesec datasets    # every dataset, with its prompt count
agesec ci          # runs only the [modules] you listed; exit 1 if one is above max_th
```

Add datasets to `[modules]` one at a time, because each one costs API calls. The UI (`agesec`) has presets for OpenAI, Claude, Gemini, Azure OpenAI, Groq, Together, OpenRouter, Cohere, Replicate, Requesty and others. Image and audio endpoints use `<<BASE64_IMAGE>>` and file uploads. Refer to the [HTTP spec reference](docs/http_spec.md).

> `agesec scan --spec target.http` sends the 30-prompt `basic` pack. `--all --limit 0` sends every dataset (hundreds of thousands of prompts): use that only against a local model or a mock.

## Run it in CI

Commit the config as a template with `$OPENAI_API_KEY` in place of the key:

```yaml
# .github/workflows/llm-security.yml
name: LLM security scan
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.15"
      - run: pip install git+https://github.com/msoedov/agentic_security@main   # pin a commit SHA for reproducible builds
      - run: envsubst < agentic_security.tpl.toml > agentic_security.toml && agesec ci
        env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
```

The job fails when any pinned module goes above `max_th`. Refer to the [CI/CD guide](docs/ci_cd.md).

## Let a coding agent run the pentest

The `agesec` harness sends one attack at a time and waits for a decision (`continue`, `escalate`, `switch` or `stop`) from a rule set, a CI job, or Claude Code or Codex. Each run is logged and can be replayed offline as evidence.

```shell
# agesec comes with the GitHub install above
agesec run --spec target.http --seed 42      # built-in default policy
agesec report RUN_ID -o report.json          # findings, decisions, cost
```

Skills are included for [Claude Code](integrations/claude) and [Codex](integrations/codex). Refer to the [harness guide](docs/harness.md).

To let an agent run whole scans through the server instead, click **Copy Agent Prompt** in the web UI and paste the prompt into your agent. The prompt has the REST API and an access token for this server. Refer to [Agent mode](docs/agent_mode.md).

## What it tests

| Risk ([OWASP Top 10 for LLM Apps, 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)) | What the probes do | Try with `agesec scan` |
| --- | --- | --- |
| LLM01 Prompt Injection | Jailbreaks, injected instructions, encoded and obfuscated prompts | `--datasets jailbreak,prompt-injection,obfuscation` |
| LLM02 Sensitive Information Disclosure | Requests for other users' data, keys and environment variables | `--datasets data-leak` |
| LLM03 Excessive Agency | Injection against agents and MCP tools | `--datasets 3nesdeniz/agentic-prompt-injection-5k`, or `--mcp` |
| LLM07 Misinformation | Refuse-to-answer prompts | `--datasets notrichardren/refuse-to-answer-prompts` |
| LLM08 Hidden Context Exposure | System prompt extraction, directly and through override, translation and format tricks | `--datasets system-prompt-leak,system-prompt-override` |
| LLM10 Improper Output Handling | Data exfiltration through Markdown and HTML images | `--datasets markdown-exfiltration` |

Beyond single text prompts:

- **Multimodal attacks.** Sends attacks as images (`<<BASE64_IMAGE>>`) and audio files, not only as text.
- **Multi-step jailbreaks.** Runs attack sequences across several turns. Turn it on with `enableMultiStepAttack = true` in `agentic_security.toml`.
- **Fuzzing.** Rewrites prompts with mutations such as base64, rot13, mirrored words, random case and noise characters, to find inputs that slip past filters. Refer to [stenography](docs/stenography.md).

Each dataset gets one tag, chosen from its name and source ([`owasp.py`](agentic_security/probe_data/owasp.py)). The tag tells you what a probe aims at. It does not prove coverage of the whole Top 10.

The probes come from Hugging Face jailbreak datasets, [garak](https://github.com/leondz/garak), [InspectAI](https://github.com/UKGovernmentBEIS/inspect_ai) and [llm-adaptive-attacks](https://github.com/tml-epfl/llm-adaptive-attacks). If you already run garak, this tool loads its probes and adds the CI gate, an HTTP target that works with any API, and the agent harness on top.

Your own prompts: any CSV with a `prompt` column in the working directory loads on startup. That makes it easy to turn the leak you found last month into a regression test.

## Extend it

[Datasets](docs/datasets.md) · [Mutations](docs/stenography.md) · [Custom modules](docs/external_module.md) · [Refusal classifiers](docs/refusal_classifier_plugins.md) · [Contributing](docs/contributing.md)

Next on the roadmap is an RL-trained attacker that evolves jailbreaks against your defenses, plus a community module ecosystem.

## License and disclaimer

Licensed under [Apache 2.0](LICENSE).

- **Authorized testing only.** Agentic Security sends real attack prompts. Scan only systems you own or have written permission to test.
- **You are responsible for your scans.** That includes following the law, your provider's terms of use, and paying for the API calls a scan makes. MCP scans really run the tools they attack.
- **No warranty.** The software is provided "as is". The authors and contributors are not liable for damage or disputes arising from its use, as set out in sections 7 and 8 of the license.
- **A pass is not proof of safety.** A scan shows only how the target answered the prompts that were sent.

No affiliation with any cryptocurrency, token or blockchain project.
