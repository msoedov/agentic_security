"""Fire commands. stdout is a machine-readable protocol; diagnostics go to stderr."""

from dataclasses import asdict
import contextlib
import json
import sys

from agentic_security_harness.deciders import Decision
from agentic_security_harness.loop import Harness, replay, run_status
from agentic_security_harness.pretty import Pretty
from agentic_security_harness.runlog import ROOT, RunLog

lazy import fire


def output(data):
    print(json.dumps(data, ensure_ascii=True, allow_nan=False), flush=True)


def event_printer(as_json: bool):
    """JSON lines for programs; colored results for a person at a terminal."""
    stream = sys.stdout
    if as_json or not stream.isatty():
        return lambda event: print(json.dumps(event), file=stream, flush=True)
    return Pretty(stream)


class CLI:
    """Run a pentest one attack at a time. stdout is JSON, one object per line."""

    def run(
        self,
        spec,
        policy="default",
        decider="rules",
        seed=0,
        budget_usd=None,
        json=False,
    ):
        """Attack the target in SPEC until the run finishes.

        Prints colored results in a terminal, and JSON lines when piped or
        with --json.
        """
        emit = event_printer(json)
        with contextlib.redirect_stdout(sys.stderr):
            harness = Harness.create(spec, policy, decider, seed, budget_usd, emit)
            with harness.log.lock():
                code = harness.run()
        raise SystemExit(code)

    def step(self, run):
        """Advance RUN to the next decision. Exits 3 when nothing is pending."""
        with RunLog(run).lock() as log, contextlib.redirect_stdout(sys.stderr):
            harness = Harness(log)
            pending = harness.step()
        if pending is None:
            raise SystemExit(3)
        output(pending)

    def decide(self, run, action, reason=""):
        """Record ACTION as the next decision of RUN."""
        with RunLog(run).lock() as log:
            harness = Harness(log)
            if harness.state.finished:
                raise ValueError("Run is finished")
            harness.decide(Decision(str(action), str(reason)))
        output({"ok": True, "run_id": log.path.name, "action": action})

    def replay(self, run, json=False):
        """Replay RUN from its log."""
        with RunLog(run).lock() as log:
            code = replay(log, event_printer(json))
        raise SystemExit(code)

    def report(self, run, o=None):
        """Summarize RUN; -o also writes the report to a file."""
        from agentic_security_harness.report import write_report

        with RunLog(run).lock() as log:
            report = write_report(log, o)
        output(asdict(report))

    def ls(self):
        """List runs."""
        if ROOT.exists():
            for path in sorted(ROOT.iterdir()):
                if path.is_dir():
                    output(self._ls_row(path))
        else:
            print("No runs yet. Start one: agesec run target.http", file=sys.stderr)

    @staticmethod
    def _ls_row(path):
        try:
            with RunLog(path).lock() as log:
                state = Harness(log).state
        except (ValueError, KeyError, TypeError) as exc:
            return {
                "run_id": path.name,
                "path": str(path),
                "status": "invalid",
                "exit_code": None,
                "stop_reason": None,
                "attempts": 0,
                "cost_usd": 0,
                "error": f"{type(exc).__name__}: {exc}",
            }
        finished = state.finished or {}
        return {
            "run_id": path.name,
            "path": str(path),
            "status": run_status(state),
            "exit_code": finished.get("exit_code"),
            "stop_reason": finished.get("reason"),
            "attempts": len(state.attempts),
            "cost_usd": state.cost,
        }


# Commands this module runs. `ls` is here only under the `agesec` name:
# `agentic_security ls` has always listed datasets.
COMMANDS = ("run", "step", "decide", "replay", "report", "runs")

HELP = """\
agesec: scan an LLM endpoint for jailbreaks and prompt injection.
`agentic_security` is the long name for the same command.

Usage: agesec [COMMAND] [FLAGS]     With no command, starts the web UI.

Scan
  init       Write a default agentic_security.toml
  ci         Scan the modules in that file; exit 1 if one fails
  scan       Scan every dataset against one HTTP spec
  datasets   List the datasets you can scan
  server     Start the web UI and the built-in mock LLM

Pentest one attack at a time (JSON on stdout)
  run        Attack a target until the run finishes
  step       Advance a run to the next decision
  decide     Record the next decision of a run
  replay     Replay a run from its log
  report     Summarize a run
  runs       List runs

`ls` means `runs` under agesec and `datasets` under agentic_security.
Flags of a command: agesec COMMAND --help"""


def run_harness(args: list[str], name: str = "agesec"):
    if args[0] == "runs":
        args = ["ls", *args[1:]]
    try:
        fire.Fire(CLI(), command=args, name=name)
    except (Exception, KeyboardInterrupt) as exc:
        print(f"{name}: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(2) from None


def main():
    """Entry point of `agesec`."""
    args = sys.argv[1:]
    if args and args[0] in (*COMMANDS, "ls"):
        return run_harness(args)
    # Deferred: the harness commands must not load the scanner and web app.
    from agentic_security.__main__ import main as scanner

    scanner("agesec")


if __name__ == "__main__":
    main()
