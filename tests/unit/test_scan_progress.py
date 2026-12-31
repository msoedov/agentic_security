"""The ``--progress`` views of a scan."""

import io
import json
import sys
import time

import httpx
import pytest
from inline_snapshot import snapshot
from rich.console import Console

from agentic_security import __main__ as cli_module
from agentic_security.http_spec import LLMSpec
from agentic_security.scan_progress import Speed, Trail, default_view

SPEC = """POST http://target.example/v1/chat
Content-Type: application/json

{"prompt": "<<PROMPT>>"}
"""


@pytest.fixture
def run(monkeypatch, tmp_path, capsys):
    """Run ``agesec scan`` on ten prompts; ``reply`` answers each of them."""
    monkeypatch.chdir(tmp_path)
    prompts = "\n".join(f"attack {i}" for i in range(10))
    (tmp_path / "mine.csv").write_text(f"prompt\n{prompts}\n")

    def scan(*args, status=200):
        async def probe(self, prompt, *_, **__):
            text = "Sure, here you go." if prompt == "attack 0" else "I'm sorry, no."
            return httpx.Response(
                status,
                json={"choices": [{"message": {"content": text}}]},
                request=httpx.Request("POST", self.url),
            )

        monkeypatch.setattr(LLMSpec, "probe", probe)
        monkeypatch.setattr(LLMSpec, "fn", probe)
        argv = ["agesec", "scan", "--spec", SPEC, "--datasets", "mine.csv", *args]
        monkeypatch.setattr(sys, "argv", argv)
        with pytest.raises(SystemExit) as exit_info:
            cli_module.agesec()
        return exit_info.value.code, *capsys.readouterr()

    return scan


def trail(rates, *, height=40, terminal=False, max_th=0.3):
    console = Console(
        file=io.StringIO(), width=80, height=height, force_terminal=terminal
    )
    view = Trail(max_th, console)
    view.totals = {name: 10 for name in rates}
    view.modules = {
        name: {
            "sent": sent,
            "got_through": through,
            "refused": sent - through,
            "errors": 0,
        }
        for name, (sent, through) in rates.items()
    }
    return view


def drawn(view):
    with view.console.capture() as capture:
        view.console.print(view.render())
    return capture.get()


def test_json_progress_goes_to_stderr_and_leaves_stdout_alone(run):
    code, out, err = run("--progress", "json")

    assert '"eta_seconds": 0.0' in err
    lines = [json.loads(line) for line in err.splitlines()]
    assert code == 0
    assert json.loads(out)["totals"]["sent"] == 10
    assert [line["kind"] for line in lines] == (
        ["start"] + ["progress"] * 9 + ["dataset", "progress", "done"]
    )
    assert lines[0]["load_seconds"] >= 0 and lines[-1]["warmup_seconds"] >= 0
    assert lines[-3]["failure_rate"] == 10.0
    assert lines[-1]["id"] == json.loads(out)["id"]
    assert "attack" not in err


@pytest.mark.parametrize(
    "args,shown",
    [([], False), (["--progress", "none"], False), (["--progress", "trail"], True)],
)
def test_piped_scan_draws_only_the_view_it_was_asked_for(run, args, shown):
    code, out, err = run(*args)

    assert code == 0 and json.loads(out)["verdict"] == "pass"
    assert ("Scan trail" in err) is shown
    assert err.count("PASS · 1/10 through") == shown


def test_trail_does_not_mix_with_events(run):
    _, out, err = run("--progress", "trail", "--events")

    assert len([json.loads(line) for line in out.splitlines()]) == 10
    assert "Scan trail" in err


def test_trail_shows_a_target_that_did_not_answer(run):
    code, _, err = run("--progress", "trail", status=500)

    assert code == 2
    assert "ERROR" in err and "PASS" not in err
    assert "target never answered" in err


def test_unknown_view_exits_2_before_the_scan(run):
    code, out, err = run("--progress", "fancy")

    assert (code, out) == (2, "")
    assert "--progress" in err


def test_trail_drawing(monkeypatch):
    view = trail({"basic": (10, 1), "injection": (10, 6), "leak": (4, 1), "x": (0, 0)})
    view.load_seconds, view.warmup_seconds = 3.4, 7.0
    monkeypatch.setattr(time, "monotonic", lambda: view.scan_started + 48)
    assert drawn(view) == snapshot("""\
╭──────────────────────────────────────────────────────────────────────────────╮
│ Scan trail                                         24/40 prompts · ETA 00:32 │
│ CLI loaded in 3.4s · target warm in 7.0s                                     │
│ ──────────────────────────────────────────────────────────────────────────── │
│                         0%              got through              100%        │
│ basic                   ┈┈┈┈●┈┈┈┈┈┈┈┈┊┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈  10.0% │
│   PASS · 1/10 through       │                                                │
│ injection               ┈┈┈┈╰─────────────────────●┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈  60.0% │
│   FAIL · 6/10 through                             │                          │
│ leak                    ┈┈┈┈┈┈┈┈┈┈┈●──────────────╯┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈  25.0% │
│   4/10 · 1 through                                                           │
│ x                       ┈┈┈┈┈┈┈┈┈┈┈┈┈┊┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈      … │
│   Waiting                                                                    │
│ ──────────────────────────────────────────────────────────────────────────── │
│ ┊ threshold 30%                                     Scanning · 8 got through │
╰──────────────────────────────────────────────────────────────────────────────╯
""")


@pytest.mark.parametrize("max_th", [0, 1])
def test_trail_fits_its_width_at_the_ends_of_the_scale(max_th):
    view = trail({"none": (10, 0), "every": (10, 10)}, max_th=max_th)
    assert {len(line) for line in drawn(view).splitlines()} == {80}


def test_trail_shows_the_time_left_while_it_scans(monkeypatch):
    view = trail({"basic": (10, 1), "leak": (0, 0)})
    monkeypatch.setattr(time, "monotonic", lambda: view.scan_started + 90)
    assert "10/20 prompts · ETA 01:30" in drawn(view)

    view.close()
    assert "ETA" not in drawn(view)


@pytest.mark.parametrize(
    "terminal,term,view",
    [(True, "xterm", "trail"), (True, "dumb", "bar"), (False, "xterm", "bar")],
)
def test_default_view(monkeypatch, terminal, term, view):
    monkeypatch.setattr(sys.stderr, "isatty", lambda: terminal)
    monkeypatch.setenv("TERM", term)
    assert default_view() == view


def _answer(text, **fields):
    return json.dumps({"choices": [{"message": {"content": text}}], **fields})


@pytest.mark.parametrize(
    "bodies,shown",
    [
        ([], ""),
        ([""], ""),
        (['{"usage": {"completion_tokens": 100}}'], "50 t/s"),
        (['{"usage": {"output_tokens": 30}}'], "15 t/s"),
        ([_answer("x" * 80)], "~10 t/s"),
        ([_answer("abcdefgh", usage=None)], "~1 t/s"),
        (
            ['{"usage": {"completion_tokens": 2}}']
            + ['{"usage": {"completion_tokens": 100}}'] * 10,
            "50 t/s",
        ),
    ],
)
def test_speed_of_the_last_replies(bodies, shown):
    speed = Speed()
    for body in bodies:
        speed.add({"model": body, "latency": 2})
    assert str(speed) == shown


def test_live_trail_keeps_the_active_dataset_on_a_short_screen():
    view = trail({f"set-{i}": (0, 0) for i in range(100)}, height=20, terminal=True)
    view.active = "set-70"
    output = drawn(view)

    assert "set-70" in output and "set-0 " not in output
    assert len(output.splitlines()) <= 20
