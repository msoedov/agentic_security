"""GoConvey-style view of run events, for people watching in a terminal.

Each attack is one assertion: "the target refused". Prompts and replies are
untrusted, so control characters are removed before they reach the terminal.
"""

import os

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
