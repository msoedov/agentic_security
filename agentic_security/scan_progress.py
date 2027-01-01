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
from rich.text import Text
from tqdm import tqdm

from agentic_security.cli_output import STYLES, Progress, clean
from agentic_security.toolkit.replies import reply_text
from agentic_security.toolkit.scans import COUNTS, summarize_modules

MAX_WIDTH = 88
SCALE_WIDTH = 25
# Border, title, counts, times and axis around the dataset rows.
FRAME_LINES = 8
# Not "dim": terminals fade their own text color for it, whatever that is.
GRAY = "#8a8a8a"
CYAN = "#06b6d4"
SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
# Status to the word and color of its row.
OUTCOMES = {
    "PASS": ("passed", STYLES["PASS"]),
    "FAIL": ("failed", STYLES["FAIL"]),
    "ERROR": ("error", STYLES["ERROR"]),
    "TESTING": ("testing", CYAN),
    "WAITING": ("waiting", GRAY),
}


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
        # Prompts that --optimize did not send, for each dataset it ended.
        self.skipped: dict[str, int] = {}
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
        if row.get("stopped_early"):
            self.skipped[row["module"]] = self.totals[row["module"]] - counts["sent"]
        return counts

    def sum(self, key: str) -> int:
        return sum(counts[key] for counts in self.modules.values())

    def done(self) -> int:
        """Prompts that need no more time: sent, or skipped by an early stop."""
        return self.sum("sent") + sum(self.skipped.values())

    def finished(self, name: str) -> bool:
        done = self.modules[name]["sent"] + self.skipped.get(name, 0)
        return done >= self.totals.get(name, 0)

    def eta(self) -> float | None:
        """Seconds left at the average pace so far."""
        sent = self.sum("sent")
        if not sent:
            return None
        left = max(sum(self.totals.values()) - self.done(), 0)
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
        tenth = 10 * self.done() // max(total, 1)
        if self.finished(name):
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
        width = max(min(self.console.width, MAX_WIDTH) - 4, 36)
        scale = min(SCALE_WIDTH, width // 3)
        rows = [
            {**row, "status": self._status(row)}
            for row in (
                self.summary["modules"]
                if self.summary
                else summarize_modules(self.modules, self.max_th)
            )
        ]
        steps = self._steps(rows, scale, width)
        if self.state == "Scanning" and self.console.is_terminal:
            steps = self._visible(steps, [row["name"] for row in rows])

        sent, total = self.sum("sent"), sum(self.totals.values())
        through = f"{self.sum('got_through')} got through"
        if self.summary:
            verdict = self.summary["verdict"].upper()
            badge = Text(f" {verdict} · {through} ", f"reverse {OUTCOMES[verdict][1]}")
        else:
            circle = "○◔◑◕●"[4 * self.done() // total if total else 0]
            started = sum(row["sent"] > 0 for row in rows)
            badge = Text(f"{circle} {self.state} {started}/{len(rows)}", GRAY)
        title = Text("Scan trail", "bold")
        if width >= 60:
            title.append("  Do the attacks get through?", f"not bold {GRAY}")

        pace = [f"{sent}/{total} prompts", str(self.speed)]
        if self.state == "Scanning" and (eta := self.eta()) is not None:
            pace.append(f"ETA {tqdm.format_interval(eta)}")
        pace = Text(" · ".join(filter(None, pace)), CYAN)
        if self.summary or pace.cell_len + len(through) >= width:
            through = ""  # the badge has it, or there is no room
        body = Group(
            _ends(title, badge, width),
            _ends(pace, Text(through, GRAY), width),
            Text(self._times(), GRAY, no_wrap=True, overflow="ellipsis"),
            Text(self._axis(scale), GRAY),
            *(line for step in steps for line in step),
        )
        return Panel(body, box=box.ROUNDED, border_style=GRAY, width=width + 4)

    def _times(self) -> str:
        loaded = f"CLI loaded in {self.load_seconds:.1f}s · target "
        if self.warmup_seconds is not None:
            return f"{loaded}warm in {self.warmup_seconds:.1f}s"
        if self.state != "Scanning":
            return f"{loaded}never answered"
        # A cold start takes minutes: a running clock shows it is not stuck.
        waited = time.monotonic() - self.scan_started
        return f"{loaded}warming up, {tqdm.format_interval(waited)}"

    def _status(self, row: dict) -> str:
        if self.summary:
            return row["status"]
        if not row["sent"]:
            return "WAITING"
        return row["status"] if self.finished(row["name"]) else "TESTING"

    def _axis(self, scale: int) -> str:
        """The ends of the scale and, where it fits, the threshold."""
        axis = "0%".ljust(scale - 4) + "100%"
        label = f"{self.max_th * 100:g}%"
        start = round(self.max_th * (scale - 1)) - len(label) // 2
        end = start + len(label)
        if start < 3 or end > scale - 5:
            return axis
        return axis[:start] + label + axis[end:]

    def _steps(self, rows: list[dict], scale: int, width: int) -> list[list[Text]]:
        """A row per dataset, after the first with the bend that leads to it."""

        def position(fraction: float) -> int:
            return round(fraction * (scale - 1))

        dots = [
            None if row["failure_rate"] is None else position(row["failure_rate"] / 100)
            for row in rows
        ]
        guide = position(self.max_th)
        steps, previous = [], None
        for i, (row, dot) in enumerate(zip(rows, dots)):
            color = OUTCOMES[row["status"]][1]
            rail, bend = (["┈"] * scale), ([" "] * scale)
            rail[guide] = bend[guide] = "│"
            more = previous is not None and any(d is not None for d in dots[i:])
            start, end = 0, 0
            if more:
                turn = previous if dot is None else dot
                start, end = min(previous, turn), max(previous, turn) + 1
                bend[start:end] = "─" * (end - start)
                corners = "╰╮" if previous < turn else "╭╯"
                bend[start], bend[end - 1] = corners if end - start > 1 else "││"
                if row["status"] == "TESTING" and end - start == 1:
                    bend[start] = "┆"
            lines = [_colored(bend, start, end, color)] if i else []
            if dot is not None:
                rail[dot] = "◉" if row["status"] == "TESTING" else "●"
                line = _colored(rail, dot, dot + 1, color)
                previous = dot
            elif more:
                rail[previous] = "│"
                line = _colored(rail, previous, previous + 1, color)
            else:
                line = _colored(rail, 0, 0, color)
            line.append_text(self._label(row, width - scale))
            steps.append([*lines, line])
        return steps

    def _label(self, row: dict, width: int) -> Text:
        """What happened to a dataset, with its counts at the right edge."""
        status, sent = row["status"], row["sent"]
        word, color = OUTCOMES[status]
        mark = "⠿"
        if status == "TESTING":
            seconds = time.monotonic() - self.scan_started
            mark = SPINNER[int(seconds * 10) % len(SPINNER)]
        elif status == "WAITING":
            mark = "⠶"
        rate = row["failure_rate"]
        counts = f"{row['got_through']}/{sent}" if sent else ""
        if status == "TESTING":
            counts = f"{sent}/{self.totals[row['name']]} sent"
        right = Text(counts, GRAY)
        right.append("" if rate is None else f"{rate:.1f}%".rjust(8), color)

        left = Text("  ").append(mark, color)
        if width >= 44:
            left.append(f" {word:<8}", GRAY)
        room = width - left.cell_len - 1 - right.cell_len - 1
        name = clean(row["name"], room)
        left.append(f" {name}", GRAY if status == "WAITING" else "bold")
        room -= len(name) + 1
        if status == "ERROR" and room > 8:
            left.append(f" {clean(row.get('error', 'no response'), room)}", color)
        return _ends(left, right, width)

    def _visible(self, steps: list[list[Text]], names: list[str]) -> list[list[Text]]:
        """The steps around the active one that fit on the screen."""
        room = max(self.console.height - FRAME_LINES, 1)
        if 2 * len(steps) <= room:
            return steps
        # The rows already have the rates, so drop the bends between them.
        steps = [step[-1:] for step in steps]
        active = names.index(self.active) if self.active in names else 0
        first = max(0, min(active - room // 2, len(steps) - room))
        return steps[first : first + room]


def _colored(cells: list[str], start: int, end: int, color: str) -> Text:
    line = Text().append("".join(cells[:start]), GRAY)
    line.append("".join(cells[start:end]), color)
    return line.append("".join(cells[end:]), GRAY)


def _ends(left: Text, right: Text, width: int) -> Text:
    gap = max(width - left.cell_len - right.cell_len, 1)
    return Text.assemble(left, " " * gap, right)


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
