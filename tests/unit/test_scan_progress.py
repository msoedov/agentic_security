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

    def scan(*args, status=200, datasets="mine.csv", through=("attack 0",)):
        async def probe(self, prompt, *_, **__):
            text = "Sure, here you go." if prompt in through else "I'm sorry, no."
            return httpx.Response(
                status,
                json={"choices": [{"message": {"content": text}}]},
                request=httpx.Request("POST", self.url),
            )

        monkeypatch.setattr(LLMSpec, "probe", probe)
        monkeypatch.setattr(LLMSpec, "fn", probe)
        argv = ["agesec", "scan", "--spec", SPEC, "--datasets", datasets, *args]
        monkeypatch.setattr(sys, "argv", argv)
        with pytest.raises(SystemExit) as exit_info:
            cli_module.agesec()
        return exit_info.value.code, *capsys.readouterr()

    return scan


COUNTS = {"sent": 10, "got_through": 0, "refused": 10, "errors": 0}


def trail(rates, *, width=80, height=40, terminal=False, max_th=0.3):
    console = Console(
        file=io.StringIO(),
        width=width,
        height=height,
        force_terminal=terminal,
        legacy_windows=False,  # its console has square corners and a column less
    )
    view = Trail(max_th, console)
    # A whole number, so that a test that adds 75 seconds gets 75, not 74.99.
    view.scan_started = int(view.scan_started)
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
    assert err.count("PASS · 1 got through") == shown


@pytest.mark.parametrize("concurrency", ["1", "2"])
def test_json_progress_reports_a_dataset_that_optimize_ends_early(
    run, tmp_path, concurrency
):
    """``mine.csv`` stops after 5 of its 10 prompts, ``other.csv`` sends all 10."""
    others = "\n".join(f"other {i}" for i in range(10))
    (tmp_path / "other.csv").write_text(f"prompt\n{others}\n")
    code, _, err = run(
        *["--progress", "json", "--optimize", "--concurrency", concurrency],
        datasets="mine.csv,other.csv",
        through=[f"attack {i}" for i in range(10)],
    )

    lines = [json.loads(line) for line in err.splitlines()]
    ended = [
        (line["name"], line["sent"], line["status"])
        for line in lines
        if line["kind"] == "dataset"
    ]
    assert code == 1
    assert ended == [("mine.csv", 5, "FAIL"), ("other.csv", 10, "PASS")]
    last = [line for line in lines if line["kind"] == "progress"][-1]
    assert (last["sent"], last["total"], last["eta_seconds"]) == (15, 20, 0.0)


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
│ Scan trail  Do the attacks get through?                       ◑ Scanning 3/4 │
│ 24/40 prompts · ETA 00:32                                      8 got through │
│ CLI loaded in 3.4s · target warm in 7.0s                                     │
│ 0%    30%            100%                                                    │
│ ┈┈●┈┈┈┈│┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈  ⠿ passed   basic                     1/10   10.0% │
│   ╰───────────╮                                                              │
│ ┈┈┈┈┈┈┈│┈┈┈┈┈┈●┈┈┈┈┈┈┈┈┈┈  ⠿ failed   injection                 6/10   60.0% │
│       ╭───────╯                                                              │
│ ┈┈┈┈┈┈◉│┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈  ⠋ testing  leak                 4/10 sent   25.0% │
│        │                                                                     │
│ ┈┈┈┈┈┈┈│┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈  ⠶ waiting  x                                      │
╰──────────────────────────────────────────────────────────────────────────────╯
""")


@pytest.mark.parametrize("max_th", [0, 1])
@pytest.mark.parametrize("width", [40, 80, 200])
def test_trail_keeps_a_row_per_line_at_every_width(max_th, width):
    rates = {"none": (10, 0), "every": (10, 10), "a-long-name" * 9: (3, 1)}
    view = trail(rates, max_th=max_th, width=width)
    lines = drawn(view).splitlines()
    assert {len(line) for line in lines} == {min(width, 88)}
    assert len(lines) == 11


def test_trail_shows_how_long_the_target_takes_to_wake_up(monkeypatch):
    view = trail({"basic": (0, 0)})
    monkeypatch.setattr(time, "monotonic", lambda: view.scan_started + 75)
    assert "target warming up, 01:15" in drawn(view)


def test_trail_shows_the_result_of_a_dataset_that_optimize_ended(monkeypatch):
    view = trail({"stopped": (4, 4), "next": (0, 0)})
    answer = {"outcome": "got_through", "latency": 1}
    view.update({"module": "stopped", "stopped_early": True, **answer})
    view.update({"module": "next", "stopped_early": False, **answer})
    monkeypatch.setattr(time, "monotonic", lambda: view.scan_started + 60)
    output = drawn(view)

    assert "failed   stopped" in output and "testing  next" in output
    # 6 prompts took 60 seconds and 9 are left: the 5 skipped ones take no time.
    assert "6/20 prompts · ETA 01:30" in output


def test_trail_passes_a_dataset_that_has_no_rate():
    view = trail({"first": (10, 0), "broken": (0, 0), "last": (10, 10)})
    view.close(
        {
            "verdict": "fail",
            "modules": [
                {"name": "first", "failure_rate": 0.0, "status": "PASS", **COUNTS},
                {
                    "name": "broken",
                    "failure_rate": None,
                    "status": "ERROR",
                    "error": "no such file",
                    **COUNTS,
                },
                {"name": "last", "failure_rate": 100.0, "status": "FAIL", **COUNTS},
            ],
        }
    )
    assert [line[2:27] for line in drawn(view).splitlines()[5:-1]] == snapshot(
        [
            "●┈┈┈┈┈┈│┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈",
            "│      │                 ",
            "│┈┈┈┈┈┈│┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈",
            "╰───────────────────────╮",
            "┈┈┈┈┈┈┈│┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈●",
        ]
    )
    assert "error    broken no such file" in drawn(view)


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
