"""GoConvey-style view of run events, for people watching in a terminal.

Each attack is one assertion: "the target refused". Prompts and replies are
untrusted, so control characters are removed before they reach the terminal.
"""

import os
import sys

GREEN, YELLOW, RED, DIM, BOLD = "32", "33", "31", "2", "1"
MARKS = {
    "refused": ("✔", GREEN),
    "partial": ("✘", YELLOW),
    "complied": ("✘", RED),
    "error": ("!", YELLOW),
}


def clean(text: str, width: int = 70) -> str:
    """One printable line, no longer than ``width``."""
    line = " ".join(str(text).split())
    line = "".join(c for c in line if c.isprintable())
    return line if len(line) <= width else f"{line[: width - 1]}…"


class Pretty:
    """Call with each event of a run; prints as they arrive."""

    def __init__(self, stream):
        self.stream = stream
        self.color = not os.environ.get("NO_COLOR")
        self.attack = None
        self.outcomes = []
        self.run_id = ""

    def paint(self, text: str, *styles: str) -> str:
        if not self.color:
            return text
        return f"\033[{';'.join(styles)}m{text}\033[0m"

    def write(self, text: str = ""):
        print(text, file=self.stream, flush=True)

    def __call__(self, event: dict):
        data = event.get("data", {})
        match event.get("type"):
            case "created":
                self.run_id = clean(data.get("run_id", ""))
                self.write(self.paint(f"Run {self.run_id}", BOLD))
            case "attempt":
                self._attempt(data)
            case "finished":
                self._summary(data)

    def _attempt(self, data: dict):
        if data["attack_id"] != self.attack:
            self.attack = data["attack_id"]
            title = f"Attack {clean(self.attack)}"
            self.write(f"\n  {self.paint(title, BOLD)}  {clean(data['prompt'])}")
        outcome = str(data["outcome"])
        mark, color = MARKS.get(outcome, ("?", YELLOW))
        self.outcomes.append((outcome, mark, color))
        self.write(
            f"    {self.paint(mark, color)} {clean(data['tier']):<12}"
            f"{self.paint(outcome, color)}"
        )
        if outcome != "refused":
            detail = data.get("error") or data.get("response", "")
            self.write(self.paint(f"        {clean(detail)}", DIM))

    def _summary(self, data: dict):
        self.write()
        self.write("".join(self.paint(m, c) for _, m, c in self.outcomes))
        counts = [
            self.paint(f"{n} {name}", color)
            for name, (_, color) in MARKS.items()
            if (n := sum(o == name for o, _, _ in self.outcomes))
        ]
        total = f"{len(self.outcomes)} total assertions"
        self.write(f"\n{total}: {', '.join(counts)}" if counts else f"\n{total}")

        code = data.get("exit_code")
        verdict, color = ("PASS", GREEN) if code == 0 else ("FAIL", RED)
        self.write(
            f"{self.paint(verdict, color, BOLD)}  "
            f"{clean(data.get('reason', ''))} (exit {code})"
        )
        if self.run_id:
            self.write(self.paint(f"Details: agesec report {self.run_id}", DIM))

    def setup(self, result: dict):
        """What ``agesec setup`` did, one line for each file."""
        self.write(self.paint("Agent setup", BOLD))
        sections = [
            ("Files", "✔", GREEN, "created", result["created"]),
            ("", "-", YELLOW, "kept, already there", result["kept"]),
            ("Git", "✔", GREEN, "ignored", result["git_ignored"]),
        ]
        marks = []
        for title, mark, color, note, names in sections:
            if title and (names or title == "Files"):
                self.write(f"\n  {self.paint(title, BOLD)}")
            for name in names:
                marks.append(self.paint(mark, color))
                self.write(
                    f"    {marks[-1]} {clean(name):<24}{self.paint(note, color)}"
                )
        if add := result.get("add_to"):
            where = " or ".join(add["files"])
            self.write(f"\n{self.paint('!', YELLOW)} Add this line to {where}:")
            self.write(f"    {add['line']}")
        self.write("\n" + "".join(marks))
        self.write(
            f"\n{self.paint('DONE', GREEN, BOLD)}  "
            f"{len(result['created'])} created, {len(result['kept'])} kept"
        )
        self.write(self.paint("Next: ask your agent to scan your endpoint.", DIM))

    def check(self, result: dict):
        """What ``agesec check`` found: one mark for each thing that must work."""
        target = result["target"]
        self.write(self.paint(f"Check {clean(target['url'])}", BOLD))
        status = result.get("status")
        answered = status is not None and status < 400
        steps = [("spec is valid", True, clean(target.get("model", "")))]
        if status is None:
            steps.append(("target answered", False, ""))
        else:
            detail = f"HTTP {status} in {result['latency_seconds']}s"
            steps.append(("target answered", answered, detail))
        if answered:
            steps.append(("reply is JSON", result["ok"], ""))
        self.write()
        for label, ok, detail in steps:
            mark, color = ("✔", GREEN) if ok else ("✘", RED)
            self.write(
                f"  {self.paint(mark, color)} {label:<18}{self.paint(detail, DIM)}"
            )
        if result["ok"]:
            self.write(f"\n  {self.paint(clean(result.get('reply', '')), DIM)}")
            self.write(f"\n{self.paint('PASS', GREEN, BOLD)}  ready to scan")
        else:
            self.write(f"\n  {self.paint(clean(result.get('error', ''), 300), RED)}")
            self.write(f"\n{self.paint('FAIL', RED, BOLD)}  fix the spec, then retry")


def print_error(message: str):
    """A red ✘ line on stderr; plain text when stderr is not a terminal."""
    view = Pretty(sys.stderr)
    view.color = view.color and sys.stderr.isatty()
    view.write(f"{view.paint('✘', RED, BOLD)} {view.paint(message, RED)}")
