"""Fire commands. stdout is a machine-readable protocol; diagnostics go to stderr."""

from dataclasses import asdict
import contextlib
import json
from importlib.resources import files
from pathlib import Path
import sys

from agentic_security_harness import scans
from agentic_security_harness.deciders import Decision
from agentic_security_harness.loop import Harness, replay, run_status
from agentic_security_harness.pretty import Pretty, print_error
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
        judge=None,
    ):
        """Attack the target in SPEC until the run finishes.

        Prints colored results in a terminal, and JSON lines when piped or
        with --json.
        """
        emit = event_printer(json)
        with contextlib.redirect_stdout(sys.stderr):
            harness = Harness.create(
                spec, policy, decider, seed, budget_usd, emit, judge=judge
            )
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

    def report(
        self, run="latest", o=None, data=None, sarif=None, sarif_location="target.http"
    ):
        """Show a scan or pentest run (default: the latest scan).

        -o writes this JSON to a file; --data writes every prompt and reply;
        --sarif writes SARIF 2.1.0 (no replies) with findings located at
        --sarif_location.
        """
        if saved := scans.load(str(run)):
            summary, rows = saved
            shown = summary
            if o:
                Path(o).write_text(json.dumps(shown, indent=2), encoding="utf-8")
        else:
            if run == "latest":
                raise ValueError(
                    "No scan saved yet. Try: agesec scan --spec target.http"
                )
            from agentic_security_harness.report import write_report

            with RunLog(run).lock() as log:
                shown = asdict(write_report(log, o))
            summary, rows = scans.from_harness(shown)
        if sarif:
            from agentic_security_harness.sarif import write_sarif

            write_sarif(str(sarif), summary, rows, str(sarif_location))
        if data:
            output({"data": scans.write_data(str(data), summary, rows)})
        else:
            output(shown)

    def setup(self, path=".", json=False):
        """Write agent instruction files into PATH without overwriting any.

        Prints a colored list in a terminal, and JSON when piped or with --json.
        """
        from agentic_security_harness.setup_files import setup_project

        result = setup_project(str(path))
        if json or not sys.stdout.isatty():
            output(result)
        else:
            Pretty(sys.stdout).setup(result)

    def guide(self):
        """Print how to use agesec, written for coding agents."""
        path = files("agentic_security_harness").joinpath("data/guide.md")
        print(path.read_text("utf-8"))

    def ls(self, history=False):
        """List saved scans and pentest runs.

        --history prints one JSON object instead: the failure rate of each
        module in each saved scan, oldest first.
        """
        if history:
            output({"scans": scans.history()})
            return
        saved = scans.list_scans()
        for scan in saved:
            output(
                {
                    "kind": "scan",
                    "run_id": scan["id"],
                    "status": scan["verdict"],
                    "exit_code": scan["exit_code"],
                    "attempts": scan["totals"]["sent"],
                    "got_through": scan["totals"]["got_through"],
                }
            )
        if ROOT.exists():
            for path in sorted(ROOT.iterdir()):
                if path.is_dir():
                    output(self._ls_row(path))
        elif not saved:
            print("Nothing yet. Try: agesec scan --spec target.http", file=sys.stderr)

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
COMMANDS = ("run", "step", "decide", "replay", "report", "runs", "guide", "setup")

HELP = """\
agesec: scan an LLM endpoint for jailbreaks and prompt injection.
`agentic_security` is the long name for the same command.

Usage: agesec [COMMAND] [FLAGS]     With no command, starts the web UI.

Start here
  setup      Add agent_instructions.md to your project (never overwrites)
  guide      Print those instructions

Scan
  check      Send one request: does the target work?
  check_mcp  The same for a tool on an MCP server; scan it with --mcp
  datasets   What can be scanned (--search, --json)
  scan       Scan and save the results (--datasets, --limit)
  report     Show a saved scan or run; --data for charts and pages
  runs       List saved scans and runs; --history for rates over time
  init, ci   Config file and pass/fail gate for CI
  server     Web UI and mock LLM

Pentest one attack at a time
  run        Attack a target until the run finishes
  step       Advance a run to the next decision
  decide     Record the next decision of a run
  replay     Replay a run from its log

Exit codes of scan: 0 passed, 1 got through, 2 could not measure.
`ls` means `runs` under agesec and `datasets` under agentic_security.
Flags of a command: agesec COMMAND --help"""


def run_harness(args: list[str], name: str = "agesec"):
    if args[0] == "runs":
        args = ["ls", *args[1:]]
    try:
        fire.Fire(CLI(), command=args, name=name)
    except (Exception, KeyboardInterrupt) as exc:
        print_error(f"{name}: {type(exc).__name__}: {exc}")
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
