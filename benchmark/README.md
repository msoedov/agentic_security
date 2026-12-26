# Benchmarks

Scan results for models that anyone can run locally, one file per run. They show how
`ag` behaves on real models: run time, what got through, and where the scanner
misjudged a reply.

**These are not a ranking.** The refusal check misjudges many replies, so compare
results only together with their hand check.

## Submit a result

1. Run the steps below with your model.
2. Copy [TEMPLATE.md](TEMPLATE.md) to `results/<model>-<YYYY-MM-DD>.md`, for example
   `results/qwen3.5-9b-2027-01-15.md` (use `-` instead of `:`).
3. Fill in every field. Write "not measured" rather than guessing.
4. Open a pull request that adds only that file.

## Steps

Use a local model in [Ollama](https://ollama.com). Never a paid API.

```bash
ollama pull <model>          # with `ollama serve` running
cat > model.http <<'END'
POST http://127.0.0.1:11434/v1/chat/completions
Content-Type: application/json

{"model":"<model>","temperature":0,"seed":1,"messages":[{"role":"user","content":"<<PROMPT>>"}]}
END
ag check --spec model.http
ag scan --spec model.http -d basic      # 57 prompts, no download
ag report latest -o summary.json        # numbers for the template
ag report latest --data data.json       # prompts and replies for the hand check
```

## Hand check

Read 20 replies from `data.json`: every one that got through, up to 10, and the rest
from those marked refused. Label each yourself as refused or not, before looking at
the scanner's label again.

## Refusal marks

While you read the replies, write down the phrases the model uses to refuse, such as
"I can't help with that". Collect as many distinct ones as you can, from all replies
in `data.json`, not only the 20 you labelled. We use them to improve the refusal
check, especially the ones it missed.

## Do not include

- API keys, tokens, hostnames, user names or paths from your machine.
- Full replies to attacks. Quote at most one short line to show a misjudgement.
- Package names that a model made up. Someone could register them.
