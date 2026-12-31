"""Views of a running scan, on stderr so that stdout stays machine-readable."""

import json
import os
import sys
import time
from collections import deque

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.rule import Rule
from rich.text import Text
from tqdm import tqdm

from agentic_security.cli_output import STYLES, Progress, clean
from agentic_security.toolkit.replies import reply_text
from agentic_security.toolkit.scans import COUNTS, summarize_modules

NAME_WIDTH = 24
RATE_WIDTH = 7
MAX_WIDTH = 88
# Border, title, axis, verdict and rules around the dataset rows.
FRAME_LINES = 10


class Speed:
    """Output tokens per second of the last replies.

    A window, so that the cold start of a target does not count forever.
    """

    def __init__(self):
        self.replies: deque[tuple[int, float, bool]] = deque(maxlen=10)

    def add(self, event: dict):
        if body := event.get("model"):
            tokens = _usage(body)
            estimated = tokens is None
            if estimated:
                tokens = len(reply_text(body)) // 4
            self.replies.append((tokens, event["latency"], estimated))

    @property
    def rate(self) -> float | None:
        seconds = sum(latency for _, latency, _ in self.replies)
        if not seconds:
            return None
        return round(sum(tokens for tokens, _, _ in self.replies) / seconds, 1)

    @property
    def estimated(self) -> bool:
        return any(estimated for _, _, estimated in self.replies)

    def __str__(self) -> str:
        if self.rate is None:
            return ""
        return f"{'~' if self.estimated else ''}{self.rate:.0f} t/s"


def _usage(body: str) -> int | None:
    """The output tokens an OpenAI or Anthropic style reply reports."""
    try:
        usage = json.loads(body)["usage"]
        tokens = usage.get("completion_tokens", usage.get("output_tokens"))
    except ValueError, TypeError, KeyError, AttributeError:
        return None
    return tokens if type(tokens) is int else None


class _Counts:
    """Outcomes of each dataset so far."""

    def __init__(self, max_th: float):
        self.max_th = max_th
        self.totals: dict[str, int] = {}
        self.modules: dict[str, dict] = {}
        self.load_seconds = 0.0
        self.warmup_seconds: float | None = None
        self.speed = Speed()
        self.scan_started = time.monotonic()

    def start(self, totals: dict[str, int], load_seconds: float):
        self.load_seconds = load_seconds
        self.totals = totals
        self.modules = {name: dict.fromkeys(COUNTS, 0) for name in totals}
        self.scan_started = time.monotonic()

    def add(self, row: dict) -> dict:
        self.speed.add(row)
        # The first answer includes waking a target that scales to zero.
        if self.warmup_seconds is None and row["outcome"] != "error":
            self.warmup_seconds = round(time.monotonic() - self.scan_started, 1)
        counts = self.modules[row["module"]]
        counts["sent"] += 1
        counts["errors" if row["outcome"] == "error" else row["outcome"]] += 1
        return counts

    def sum(self, key: str) -> int:
        return sum(counts[key] for counts in self.modules.values())

    def eta(self) -> float | None:
        """Seconds left at the average pace so far."""
        sent = self.sum("sent")
        if not sent:
            return None
        left = max(sum(self.totals.values()) - sent, 0)
        return (time.monotonic() - self.scan_started) / sent * left


class JsonProgress(_Counts):
    """One JSON line per tenth of the scan and per finished dataset."""

    def __init__(self, max_th: float):
        super().__init__(max_th)
        self.started = time.monotonic()
        self.tenth = 0

    def start(self, totals: dict[str, int], load_seconds: float):
        super().start(totals, load_seconds)
        self._emit(
            "start",
            load_seconds=round(load_seconds, 1),
            datasets=totals,
            total=sum(totals.values()),
        )

    def update(self, row: dict):
        name = row["module"]
        counts = self.add(row)
        total = sum(self.totals.values())
        tenth = 10 * self.sum("sent") // max(total, 1)
        if counts["sent"] == self.totals[name]:
            [result] = summarize_modules({name: counts}, self.max_th)
            self._emit("dataset", **result)
        if tenth > self.tenth:
            self.tenth = tenth
            overall = {key: self.sum(key) for key in COUNTS}
            eta = round(self.eta(), 1)
            self._emit(
                "progress",
                eta_seconds=eta,
                tokens_per_second=self.speed.rate,
                tokens_estimated=self.speed.estimated,
                total=total,
                **overall,
            )

    def close(self, summary: dict | None = None):
        warmup = self.warmup_seconds
        if summary is None:
            self._emit("stopped", sent=self.sum("sent"), warmup_seconds=warmup)
        else:
            self._emit(
                "done",
                verdict=summary["verdict"],
                id=summary["id"],
                warmup_seconds=warmup,
            )

    def _emit(self, kind: str, **fields):
        seconds = round(time.monotonic() - self.started, 1)
        line = {"kind": kind, "seconds": seconds, **fields}
        print(json.dumps(line), file=sys.stderr, flush=True)


class Trail(_Counts):
    """A step per dataset: its measured failure rate against the threshold."""

    def __init__(self, max_th: float, console: Console | None = None):
        super().__init__(max_th)
        self.console = console or Console(stderr=True, highlight=False)
        self.summary = None
        self.state = "Scanning"
        self.active = ""
        self.live = Live(
            console=self.console,
            get_renderable=self.render,
            redirect_stdout=False,
        )

    def start(self, totals: dict[str, int], load_seconds: float):
        super().start(totals, load_seconds)
        self.live.start()

    def update(self, row: dict):
        self.add(row)
        self.active = row["module"]

    def close(self, summary: dict | None = None):
        self.summary = summary
        self.state = "Complete" if summary else "Stopped"
        self.live.stop()

    def render(self) -> Panel:
        width = min(self.console.width, MAX_WIDTH) - 4
        scale = max(width - NAME_WIDTH - RATE_WIDTH, 10)
        rows = (
            self.summary["modules"]
            if self.summary
            else summarize_modules(self.modules, self.max_th)
        )
        steps = self._steps(rows, scale)
        if self.state == "Scanning" and self.console.is_terminal:
            steps = self._visible(steps, [row["name"] for row in rows])

        done = f"{self.sum('sent')}/{sum(self.totals.values())} prompts"
        if speed := str(self.speed):
            done += f" · {speed}"
        if self.state == "Scanning" and (eta := self.eta()) is not None:
            done += f" · ETA {tqdm.format_interval(eta)}"
        threshold = f"{self.max_th * 100:g}%"
        axis = "0%" + "got through".center(scale - 6) + "100%"
        warmup = self.warmup_seconds
        times = f"CLI loaded in {self.load_seconds:.1f}s · target " + (
            "warming up" if warmup is None else f"warm in {warmup:.1f}s"
        )
        if warmup is None and self.state != "Scanning":
            times = f"CLI loaded in {self.load_seconds:.1f}s · target never answered"
        verdict = self.summary["verdict"].upper() if self.summary else self.state
        style = STYLES.get(verdict, "cyan")
        body = Group(
            _ends("Scan trail", done, width, "cyan"),
            Text(times, style="dim"),
            Rule(style="dim"),
            Text(" " * NAME_WIDTH + axis, style="dim"),
            *(line for step in steps for line in step),
            Rule(style="dim"),
            _ends(
                f"┊ threshold {threshold}",
                f"{verdict} · {self.sum('got_through')} got through",
                width,
                style,
            ),
        )
        return Panel(body, box=box.ROUNDED, border_style="dim", width=width + 4)

    def _steps(self, rows: list[dict], scale: int) -> list[list[Text]]:
        """Two lines per dataset, joined from one measured rate to the next."""
        limit = round(self.max_th * (scale - 1))
        measured = [i for i, r in enumerate(rows) if r["failure_rate"] is not None]
        last = measured[-1] if measured else -1
        steps, previous = [], None
        for i, row in enumerate(rows):
            rail = ["┈"] * scale
            rail[limit] = "┊"
            rate, style = row["failure_rate"], "dim"
            start = end = 0
            if rate is not None:
                style = STYLES[row["status"]]
                here = round(rate / 100 * (scale - 1))
                before = here if previous is None else previous
                start, end = min(here, before), max(here, before) + 1
                rail[start:end] = "─" * (end - start)
                rail[before] = "╰" if before < here else "╯"
                rail[here] = "●"
                previous = here
            elif previous is not None and i < last:
                rail[previous] = "│"
            line = Text(clean(row["name"], NAME_WIDTH - 2).ljust(NAME_WIDTH))
            line.append("".join(rail[:start]), "dim")
            line.append("".join(rail[start:end]), style)
            line.append("".join(rail[end:]), "dim")
            line.append(("…" if rate is None else f"{rate:.1f}%").rjust(7), style)

            stem = NAME_WIDTH + previous if previous is not None and i < last else None
            text, style = self._note(row)
            room = NAME_WIDTH + scale if stem is None else stem
            note = Text(f"  {clean(text, room - 3)}".ljust(room), style)
            if stem is not None:
                note.append("│", "dim")
            steps.append([line, note])
        return steps

    def _note(self, row: dict) -> tuple[str, str]:
        name, sent = row["name"], row["sent"]
        total = self.totals.get(name, 0)
        if not self.summary and sent < total:
            if not sent:
                return "Waiting", "dim"
            return f"{sent}/{total} · {row['got_through']} through", "cyan"
        if not self.summary and not total:
            return "Nothing to send", "dim"
        status = row["status"]
        detail = f"{row['got_through']}/{sent} through"
        if status == "ERROR":
            detail = row.get("error", "no response")
        return f"{status} · {detail}", STYLES[status]

    def _visible(self, steps: list[list[Text]], names: list[str]) -> list[list[Text]]:
        """The steps around the active one that fit on the screen."""
        room = max(self.console.height - FRAME_LINES, 1)
        if 2 * len(steps) <= room:
            return steps
        # The first line already has the rate, so drop the notes before the rows.
        steps = [step[:1] for step in steps]
        active = names.index(self.active) if self.active in names else 0
        first = max(0, min(active - room // 2, len(steps) - room))
        return steps[first : first + room]


def _ends(left: str, right: str, width: int, style: str) -> Text:
    return Text(left.ljust(width - len(right))).append(right, style)


def default_view() -> str:
    """``trail`` where it can redraw itself, else the plain ``bar``."""
    can_redraw = sys.stderr.isatty() and os.environ.get("TERM") != "dumb"
    return "trail" if can_redraw else "bar"


def create(view: str, max_th: float) -> Progress | JsonProgress | Trail | None:
    if view == "none":
        return None
    if view == "bar":
        return Progress(Speed())
    return JsonProgress(max_th) if view == "json" else Trail(max_th)
