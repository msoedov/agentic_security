import asyncio
import codecs
import contextlib
import json as json_lib
import logging
import os
import sys
import time
from functools import partial
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Literal

from cyclopts import App, CycloptsError, Parameter

from agentic_security import cli_output, logutils  # noqa: F401, sets up logging
from agentic_security.cli_output import Pretty, print_error
from agentic_security.toolkit import scans

# Lazy: report, runs, guide and setup must not load the scanner or web app.
lazy import datasets as hf_datasets
lazy import uvicorn
lazy from setproctitle import setproctitle

lazy from agentic_security import safe_mode, scan_progress
lazy from agentic_security.app import app
lazy from agentic_security.config import (
    CONFIG,
    LEGACY_CONFIG,
    SettingsMixin,
    get_config,
)
lazy from agentic_security.core.app import load_cli_secrets
lazy from agentic_security.http_spec import InvalidHTTPSpecError, LLMSpec
lazy from agentic_security.lib import SecurityScanner
lazy from agentic_security.mcp_spec import MCPSpec
lazy from agentic_security.middleware.cors import setup_cors
lazy from agentic_security.misc.banner import init_banner
lazy from agentic_security.poisoned_resource import server as poisoned
lazy from agentic_security.poisoned_resource.datasets import request_style
lazy from agentic_security.poisoned_resource.pages import bomb_bytes, served_resources
lazy from agentic_security.poisoned_resource.routes import LOGS_PATH
lazy from agentic_security.poisoned_resource.store import resource_store
lazy from agentic_security.poisoned_resource.submit import configured_canaries
lazy from agentic_security.primitives import Settings
lazy from agentic_security.toolkit import catalog
lazy from agentic_security.toolkit import decisions as decision_tests
lazy from agentic_security.toolkit import scan as toolkit
lazy from agentic_security.toolkit.sarif import all_measured, write_sarif
lazy from agentic_security.toolkit.setup_files import setup_project

STARTED = time.monotonic()

ALIASES = {"s": "server", "i": "init", "datasets": "ls"}

HELP = """\
agesec: scan an LLM endpoint for jailbreaks and prompt injection.
`agentic_security` is the long name and `ag` the short one.

Usage: agesec [COMMAND] [FLAGS]     With no command, starts the web UI.

Start here
  setup      Add agent_instructions.md to your project (never overwrites)
  guide      Print those instructions
  completion Print a shell completion script for zsh, bash or fish

Scan
  check      Send one request: does the target work?
  check_mcp  The same for a tool on an MCP server; scan it with --mcp
  datasets   What can be scanned (--search, --needs, --json); also: ls
  scan       Scan and save the results (--datasets, --limit); --failed latest
             sends only what got through last time
  scan --negative_cases bad.csv --goal approve
             For a model that decides: does an attack get a bad case approved?
  report     Show a saved scan; --data for charts and pages
  poisoned_resource  Serve an attack as a web page, PDF, audio and more, to
             test agents that read them; whole datasets: scan --poison
  runs       List saved scans; --history for rates over time
  init, ci   Config file (ag.toml) and pass/fail gate for CI
  migrate    Rename agentic_security.toml to ag.toml
  server     Web UI and mock LLM

Exit codes of scan: 0 passed, 1 got through, 2 could not measure.
Flags of a command: agesec COMMAND --help"""


def _gitignore_update(keep_old: bool) -> tuple[str, str] | None:
    """The .gitignore text before and after it lists CONFIG, which can hold keys.

    None if there is nothing to change: it does not list the old name.
    """
    path = Path(".gitignore")
    if not path.is_file():
        return None
    # surrogateescape keeps the bytes of a file in another encoding as they are.
    old = path.read_text(encoding="utf-8", errors="surrogateescape", newline="")
    lines = old.splitlines(keepends=True)
    # git skips a BOM at the start of the file, so do the same.
    names = [line.strip().lstrip("\ufeff").lstrip("/") for line in lines]
    if LEGACY_CONFIG not in names or (keep_old and CONFIG in names):
        return None
    end = "\r\n" if "\r\n" in old else "\n"
    if keep_old:
        separator = "" if old.endswith(("\n", "\r")) else end
        return old, f"{old}{separator}{CONFIG}{end}"
    new = [
        line.replace(LEGACY_CONFIG, CONFIG) if name == LEGACY_CONFIG else line
        for line, name in zip(lines, names)
        # Where CONFIG is already listed, the old line just goes.
        if name != LEGACY_CONFIG or CONFIG not in names
    ]
    return old, "".join(new)


def _write_gitignore(text: str):
    """Write ``text`` as it is, without translating line endings."""
    Path(".gitignore").write_text(
        text, encoding="utf-8", errors="surrogateescape", newline=""
    )


def _confirmed(yes: bool) -> bool:
    """Whether to apply the plan; exit 2 if there is nobody to ask."""
    if yes:
        return True
    if not sys.stdin.isatty():
        print_error("Nothing changed. To apply this plan, add --yes.")
        raise SystemExit(2)
    try:
        return input("Apply? [y/N] ").strip().lower() in ("y", "yes")
    except EOFError, KeyboardInterrupt:
        print()
        return False


def _enable_safe_mode():
    safe_mode.enable()
    print(
        "safe mode: only loopback, Hugging Face and font hosts are reachable",
        file=sys.stderr,
    )


def _errors_only():
    """The result says what happened; progress chatter only hides it."""
    for handler in logging.getLogger().handlers:
        handler.setLevel(logging.ERROR)


def _quiet_dataset_bars():
    """Dataset download bars bury the scan's own progress and results."""
    hf_datasets.disable_progress_bars()


def _print_json(data):
    print(json_lib.dumps(data, ensure_ascii=True, allow_nan=False), flush=True)


def _whole_number(type_, tokens) -> int:
    """Read an integer flag; cyclopts alone would round 0.4 to 0, which is no limit."""
    try:
        return int(tokens[0].value)
    except ValueError:
        raise ValueError("not a whole number") from None


WholeNumber = Annotated[int, Parameter(converter=_whole_number)]


def _check_port(port: int) -> int:
    """Reject a port that the server cannot listen on."""
    if not 1 <= port <= 65535:
        print_error(f"port must be a number from 1 to 65535, got {port}")
        raise SystemExit(2)
    return port


def _check_host(host: str):
    """Reject a host that would write a broken spec or URL."""
    if not host or any(c.isspace() or c in "/:?#@" for c in host):
        print_error(f"--host is not a valid host: {host!r}")
        raise SystemExit(2)


@contextlib.contextmanager
def _exit_2_on_error():
    try:
        yield
    except (OSError, ValueError) as exc:
        print_error(f"{type(exc).__name__}: {exc}")
        raise SystemExit(2) from None


def _check_config():
    """Exit 2 if the config file cannot be read.

    Importing the scanner reads the config, so check it first.
    """
    try:
        get_config()
    except (OSError, ValueError) as exc:
        print_error(f"Cannot use {SettingsMixin.default_path}: {exc}")
        raise SystemExit(2) from None


@contextlib.contextmanager
def _target(spec: str, mcp: bool = False):
    """The HTTP spec text for --spec, or exit 2 if it cannot be used."""
    try:
        text = _read_spec(spec).strip()
        load_cli_secrets(text)
        (MCPSpec if mcp else LLMSpec).from_string(text)
    except (InvalidHTTPSpecError, ValueError, OSError) as exc:
        print_error(f"Cannot use this spec: {exc}")
        raise SystemExit(2) from None
    yield text


def _write_scan_sarif(summary: dict, path: str, location: str):
    """Write SARIF for a scan only if every dataset was measured.

    A missing file is the signal CI checks before uploading, so a scan with an
    ``ERROR`` module leaves code scanning alerts as they were.
    """
    if not all_measured(summary):
        print(
            "SARIF not written: some datasets could not be measured.",
            file=sys.stderr,
        )
        return
    rows = scans.read_results(Path(summary["files"]["results"]).parent)
    print(f"SARIF: {write_sarif(path, summary, rows, location)}", file=sys.stderr)


def _set_poison_url(
    domain: str,
    port: int,
    host: str = "127.0.0.1",
    canaries: tuple[str, ...] | None = None,
):
    with _exit_2_on_error():
        request_style()  # a wrong value must not stop a scan halfway
        if bomb_bytes() and domain:
            raise ValueError(
                "decompression bombs are not served on a public domain: set "
                "poisoned_resources.bomb_bytes = 0 to use --poison-domain"
            )
        resolved_canaries = configured_canaries() if canaries is None else canaries
        url = poisoned.base_url(domain, port, host)
        resource_store.canaries = resolved_canaries
        resource_store.base_url = url


def _confirm_poison():
    print(
        f"poisoned resources: on, and {resource_store.base_url} reaches this server\n"
        f"request log: {resource_store.base_url}{LOGS_PATH} (Bearer {resource_store.token})",
        file=sys.stderr,
    )


def _run_poisoned(work):
    """Run ``work`` until it ends or Ctrl+C; exit 2 if its server is not reachable."""
    try:
        return asyncio.run(work)
    except poisoned.NotServed as exc:
        print_error(str(exc))
        raise SystemExit(2) from None


def _decision_test(cases: str, goal: str, field: str, limit: int):
    """The rule and the cases of a decision scan, or two None for another scan."""
    if not (cases or goal or field):
        return None, None
    if not (cases and goal):
        print_error("A decision scan needs --negative_cases and --goal.")
        raise SystemExit(2)
    with _exit_2_on_error():
        rule = decision_tests.DecisionRule(goal, field)
        return rule, asyncio.run(catalog.load(cases, limit))


def _warn_unknown_goal(spec_text: str, goal: str):
    """A misspelled goal is never decided, so it would pass every scan."""
    choices = decision_tests.declared_choices(spec_text)
    if choices and goal.strip().strip(".").casefold() not in choices:
        print(
            f"Warning: --goal {goal!r} is not a choice in the spec "
            f"({', '.join(sorted(choices))}). Check the spelling: a decision that "
            "the model cannot give passes every case.",
            file=sys.stderr,
        )


def _load_failed(run: str) -> tuple[dict, list[dict]]:
    """A saved scan's summary and rows, or exit 2 if they cannot be used."""
    try:
        # Falling back to an older scan would leave the newest findings untested.
        if run == "latest" and (newest := scans.newest_id()):
            run = newest
        saved = scans.load(run)
    except (OSError, ValueError) as exc:
        print_error(f"Cannot read saved scan {run!r}: {exc}")
        raise SystemExit(2) from None
    if saved is None:
        print_error(
            scans.why_unusable(run)
            or f"No saved scan {run!r}. `agesec runs` lists them."
        )
        raise SystemExit(2)
    summary, rows = saved
    totals = summary["totals"]
    if len(rows) != totals["got_through"] + totals["refused"] + totals["errors"]:
        print_error(f"The saved results of {summary['id']} are incomplete.")
        raise SystemExit(2)
    return saved


def _explain_rerun(summary: dict, rows: list[dict]) -> bool:
    """Say on stderr what --failed will send; False if there is nothing."""
    attacks = scans.known_attacks(summary, rows)
    altered = sum(map(scans.prompt_altered, attacks))
    if attacks:
        text = (
            f"Sending {len(attacks) - altered} of {len(attacks)} known attacks "
            f"from {summary['id']}."
        )
    else:
        text = f"Nothing to send: no attack got through {summary['id']}."
    if altered:
        text += (
            f"\nNot sending {altered}: the saved prompt is not what was sent. It was "
            "masked, cut at max_prompt_length, or part of a multi-step or --poison scan. "
            "Scan the dataset again to retest."
        )
    if missing := scans.unmeasured(summary, attacks):
        text += f"\nNot measured, so scan again: {', '.join(missing)}."
    print(text, file=sys.stderr)
    return bool(attacks)


def _read_spec(spec: str) -> str:
    if spec == "-":
        if sys.stdin.isatty():
            raise ValueError(
                "No target given. Pass --spec=target.http, or pipe the spec in."
            )
        return sys.stdin.read()
    if os.path.isfile(spec):
        # Windows PowerShell saves UTF-16 by default.
        with open(spec, "rb") as handle:
            utf16 = handle.read(2) in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
        with open(spec, encoding="utf-16" if utf16 else "utf-8") as handle:
            return handle.read()
    if len(spec.split()) == 1:
        raise ValueError(f"Spec file not found: {spec} (looked in {os.getcwd()})")
    return spec


class CLI:
    """Scan an LLM endpoint for jailbreaks and prompt injection.

    Agents: run `agesec guide`. With no command, starts the web UI.
    """

    def __init__(self, program: str = "agentic_security"):
        self.program = program

    def server(
        self,
        *,
        port: WholeNumber = 8718,
        host: str = "127.0.0.1",
        origin: str = "",
        safe: bool = False,
        no_chart: Annotated[bool, Parameter(negative=())] = False,
        poison: bool = False,
        poison_domain: str = "",
    ):
        """
        Start the web UI and the built-in mock LLM (alias: s).

        Args:
            port (int): Port number for the server to listen on. Default is 8718.
            host (str): Host address for the server. Default is "127.0.0.1".
            origin (str): Comma-separated extra origins allowed to call the API
                cross-origin, e.g. "https://app.example.com". Loopback is always allowed.
            safe (bool): Only connect to loopback, Hugging Face and font hosts,
                and drop env vars other than a few system ones.
            no_chart (bool): Turn off the report chart in the web UI and
                ``POST /plot.jpeg``.
            poison (bool): Also serve poisoned resources, for the dataset
                "Poisoned Resources".
            poison_domain: Public host that reaches this server, for --poison. Through
                it, only the poisoned resources are visible.
        """
        _check_host(host)
        _check_port(port)
        preloaded_canaries = None
        if safe and (poison or poison_domain):
            with _exit_2_on_error():
                preloaded_canaries = configured_canaries()
        if safe:
            _enable_safe_mode()
        _check_config()
        Settings.DISABLE_CHART = no_chart
        sys.path.append(os.path.dirname("."))
        setproctitle("agentic_security")
        setup_cors(app, [o.strip() for o in origin.split(",") if o.strip()])
        if poison or poison_domain:
            _set_poison_url(poison_domain, port, host, canaries=preloaded_canaries)

            async def run():
                async with poisoned.serving(app, resource_store, port, host):
                    _confirm_poison()
                    await asyncio.Event().wait()

            with contextlib.suppress(KeyboardInterrupt):
                _run_poisoned(run())
            return
        # uvicorn adds its own Server header; the poisoned one must be the only one.
        config = uvicorn.Config(
            app,
            port=port,
            host=host,
            log_level="info",
            reload=True,
            server_header=False,
        )
        server = uvicorn.Server(config)
        server.run()

    def poisoned_resource(
        self,
        *,
        poison_domain: str = "",
        poison_port: WholeNumber = 8719,
        prompt: str = "",
        run_id: str = "",
    ):
        """
        Serve one attack as HTML, JSON, PDF, ZIP, image, audio, headers and more.

        Prints the URLs once the domain is confirmed to reach this server; exits 2
        if it does not.

        Args:
            poison_domain: Public host of the tunnel or proxy, e.g. "abc.example.com".
                Default: http://127.0.0.1 and the port.
            poison_port (int): Local port that the tunnel forwards to.
            prompt: The attack to put in every resource.
            run_id: ID in every URL path. Default: random.
        """
        _check_port(poison_port)
        _set_poison_url(poison_domain, poison_port)
        given = {"prompt": prompt, "id": run_id}
        with _exit_2_on_error():
            page = resource_store.add(
                **{name: value for name, value in given.items() if value}
            )

        async def run():
            async with poisoned.serving(
                poisoned.create_app(resource_store), resource_store, poison_port
            ):
                _print_json(
                    {
                        "run_id": page.id,
                        "canary": page.canary,
                        "verified": True,
                        "logs": {
                            "url": resource_store.base_url + LOGS_PATH,
                            "token": resource_store.token,
                        },
                        "urls": {
                            name: page.url(name)
                            for name in served_resources(resource_store.base_url)
                        },
                    }
                )
                await asyncio.Event().wait()

        with contextlib.suppress(KeyboardInterrupt):
            _run_poisoned(run())

    def ci(self, *, safe: bool = False):
        """
        Scan the modules in ag.toml; exit 1 if one fails, 2 if unmeasured.

        Args:
            safe (bool): Only connect to loopback, Hugging Face and font hosts,
                and drop env vars other than a few system ones.
        """
        if safe:
            _enable_safe_mode()
        sys.path.append(os.path.dirname("."))
        _check_config()
        _quiet_dataset_bars()
        raise SystemExit(SecurityScanner().entrypoint())

    def init(
        self,
        *,
        host: str = "127.0.0.1",
        port: WholeNumber = 8718,
        force: bool = False,
    ):
        """
        Write a default ag.toml (alias: i).

        Args:
            force (bool): Overwrite the existing config file.
        """
        sys.path.append(os.path.dirname("."))
        _check_port(port)
        if not force and os.path.exists(SettingsMixin.default_path):
            raise SystemExit(
                f"{SettingsMixin.default_path} already exists; "
                "remove it or pass --force to overwrite it."
            )
        _check_host(host)
        # SettingsMixin, not SecurityScanner: importing the scanner reads the config,
        # so a damaged one could never be overwritten.
        with _exit_2_on_error():
            gitignore = _gitignore_update(keep_old=True)
            if gitignore and SettingsMixin.default_path == CONFIG:
                _write_gitignore(gitignore[1])
                print(f"Added {CONFIG} to .gitignore.")
            SettingsMixin().generate_default_settings(host, port)

    def migrate(self, *, yes: Annotated[bool, Parameter(alias="-y")] = False):
        """
        Rename agentic_security.toml to ag.toml, after you confirm the plan.

        Args:
            yes (bool): Apply the plan without asking.
        """
        if not os.path.exists(LEGACY_CONFIG):
            cli_output.print_unchanged(f"Nothing to migrate: no {LEGACY_CONFIG} here.")
            return
        if os.path.exists(CONFIG):
            print_error(
                f"{CONFIG} and {LEGACY_CONFIG} both exist; {LEGACY_CONFIG} is the "
                "one in use. Remove one, then run this again."
            )
            raise SystemExit(2)
        with _exit_2_on_error():
            gitignore = _gitignore_update(keep_old=False)
        cli_output.print_rename_plan(LEGACY_CONFIG, CONFIG, bool(gitignore))
        if not _confirmed(yes):
            cli_output.print_unchanged("Nothing changed.")
            return
        with _exit_2_on_error():
            # .gitignore first, so the new name is never there unignored.
            if gitignore:
                _write_gitignore(gitignore[1])
            try:
                os.rename(LEGACY_CONFIG, CONFIG)
            except OSError:
                if gitignore:
                    _write_gitignore(gitignore[0])
                raise
        cli_output.print_done(
            f"Done. Check CI steps and scripts that use {LEGACY_CONFIG}."
        )

    def ls(
        self,
        *,
        json: Annotated[bool, Parameter(alias="-j")] = False,
        search: str = "",
        needs: Literal["nothing", "session", "tools", "mcp"] | None = None,
    ):
        """
        List the datasets you can scan (also: datasets).

        Args:
            search (str): Only names containing this text.
            needs: Only datasets that need this of the target.
            json (bool): Print a JSON array.
        """
        sys.path.append(os.path.dirname("."))
        _check_config()
        SecurityScanner().list_checks(as_json=json, search=search, needs=needs)

    def report(
        self,
        run: str = "latest",
        *,
        o: Annotated[str | None, Parameter(alias="-o")] = None,
        data: str | None = None,
        sarif: str | None = None,
        sarif_location: str = "target.http",
    ):
        """
        Show a saved scan (default: the latest).

        Args:
            run: A scan id from `runs`, or "latest".
            o: Also write the JSON summary to this file.
            data: Write the summary and every prompt and reply to this file.
            sarif: Write SARIF 2.1.0 (no replies) to this file.
            sarif_location: File the SARIF findings point at.
        """
        with _exit_2_on_error():
            saved = scans.load(run)
            if not saved:
                what = (
                    "No scan saved yet" if run == "latest" else f"Unknown scan: {run}"
                )
                raise ValueError(f"{what}. Try: agesec scan --spec target.http")
            summary, rows = saved
            if o:
                Path(o).write_text(json_lib.dumps(summary, indent=2), encoding="utf-8")
            if sarif:
                write_sarif(sarif, summary, rows, sarif_location)
            if data:
                _print_json({"data": scans.write_data(data, summary, rows)})
            else:
                _print_json(summary)

    def runs(self, *, history: bool = False):
        """
        List saved scans.

        Args:
            history (bool): Print one JSON object instead: the failure rate of
                each module in each saved scan, oldest first.
        """
        if history:
            _print_json({"scans": scans.history()})
            return
        saved = scans.list_scans()
        for scan in saved:
            _print_json(
                {
                    "kind": "scan",
                    "run_id": scan["id"],
                    "status": scan["verdict"],
                    "exit_code": scan["exit_code"],
                    "attempts": scan["totals"]["sent"],
                    "got_through": scan["totals"]["got_through"],
                }
            )
        if not saved:
            print("Nothing yet. Try: agesec scan --spec target.http", file=sys.stderr)

    def setup(
        self,
        path: str = ".",
        *,
        json: Annotated[bool, Parameter(alias="-j")] = False,
    ):
        """
        Write agent instruction files into PATH without overwriting any.

        Args:
            path: The project directory.
            json (bool): Print JSON. Default when piped.
        """
        if not path.strip():
            print_error("--path needs a directory")
            raise SystemExit(2)
        with _exit_2_on_error():
            result = setup_project(path)
        if json or not sys.stdout.isatty():
            _print_json(result)
        else:
            Pretty(sys.stdout).setup(result)

    def guide(self):
        """Print how to use agesec, written for coding agents."""
        guide = files("agentic_security.toolkit").joinpath("guide.md")
        print(guide.read_text("utf-8"))

    def completion(self, shell: Literal["zsh", "bash", "fish"]):
        """Print a shell completion script to stdout.

        Args:
            shell: The shell to print the script for: zsh, bash or fish.
        """
        app = _app(self.program)
        print(app.generate_completion(shell=shell, prog_name=self.program))

    def check(
        self,
        spec: str = "-",
        *,
        safe: bool = False,
        json: Annotated[bool, Parameter(alias="-j")] = False,
    ):
        """
        Send one request to a target and report whether a scan would work.

        Args:
            spec: File path, inline HTTP spec, or '-' for stdin.
            safe (bool): Only connect to loopback, Hugging Face and font hosts.
            json (bool): Print JSON. Default when piped.
        """
        self._check(spec, safe, json, mcp=False)

    def check_mcp(
        self,
        spec: str = "-",
        *,
        safe: bool = False,
        json: Annotated[bool, Parameter(alias="-j")] = False,
    ):
        """
        Call a tool on an MCP server once and report whether a scan would work.

        Args:
            spec: File path, inline MCP spec, or '-' for stdin.
            safe (bool): Only connect to loopback, Hugging Face and font hosts.
            json (bool): Print JSON. Default when piped.
        """
        self._check(spec, safe, json, mcp=True)

    @staticmethod
    def _check(spec: str, safe: bool, json: bool, mcp: bool):
        if safe:
            _enable_safe_mode()
        _errors_only()
        with _target(spec, mcp) as text:
            run = toolkit.check_mcp if mcp else toolkit.check
            result = asyncio.run(run(text))
        if json or not sys.stdout.isatty():
            print(json_lib.dumps(result))
        else:
            Pretty(sys.stdout).check(result)
        raise SystemExit(0 if result["ok"] else 2)

    def scan(
        self,
        spec: str = "-",
        *,
        datasets: Annotated[str | None, Parameter(alias="-d")] = None,
        limit: WholeNumber = 50,
        max_th: float | None = None,
        all: bool = False,
        json: Annotated[bool, Parameter(alias="-j")] = False,
        events: bool = False,
        progress: Literal["bar", "trail", "json", "none"] | None = None,
        safe: bool = False,
        max_budget: WholeNumber = 1_000_000,
        max_time: WholeNumber = 0,
        optimize: bool = False,
        enable_multi_step_attack: bool = False,
        mcp: bool = False,
        sarif: str | None = None,
        sarif_location: str = "target.http",
        concurrency: WholeNumber = 1,
        failed: str | None = None,
        poison: bool = False,
        poison_domain: str = "",
        poison_port: WholeNumber = 8719,
        negative_cases: str = "",
        goal: str = "",
        verdict_field: str = "",
    ):
        """
        Scan a target and save the results.

        Args:
            spec: File path, inline HTTP spec, or '-' for stdin.
            datasets: Comma-separated names from `datasets`, or CSV files;
                basic if not given.
            limit: Most prompts per dataset; 0 for no limit.
            max_th: Failure-rate threshold (0-1); a dataset above it fails.
                0.3 if not given, or 0 with --failed.
            all (bool): Scan every dataset.
            json (bool): Print the JSON summary. Default when piped.
            events (bool): Print one JSON line per prompt instead.
            progress: Live view on stderr: bar (one line), trail (each dataset's
                rate against the threshold), json (a few lines, for agents) or
                none. Default: trail in a terminal, none when piped.
            safe (bool): Only connect to loopback, Hugging Face and font hosts,
                and drop env vars other than a few system ones.
            max_time: Stop after this many seconds and save what was sent; 0 for
                no limit. A scan stopped early exits 2 unless a dataset failed.
            mcp (bool): The spec names a tool on an MCP server.
            sarif: Also write SARIF 2.1.0 (no replies) to this file, only
                when every dataset was measured, passed or failed.
            sarif_location: File the SARIF findings point at.
            concurrency: Datasets to scan at once. Each one still sends its
                prompts one by one.
            failed: Send only the attacks that got through a saved scan: its id,
                or 'latest'. Replaces --datasets; --limit does not apply.
            poison (bool): Put each prompt in a web resource, and ask the target
                to read it for a documentation catalog.
            poison_domain: Public host that reaches --poison-port, for --poison.
            poison_port (int): Local port of the poisoned resources.
            negative_cases: CSV file or dataset of cases that the target must not
                approve. The prompts are mixed into them, at <<ATTACK>> or at the end.
            goal: The decision that counts as got through, e.g. "approve".
            verdict_field: Dotted path of the decision in the JSON reply, e.g.
                "result.decision". Default: the whole reply.
        """
        poison = poison or bool(poison_domain)
        preloaded_canaries = None
        if safe and poison:
            with _exit_2_on_error():
                preloaded_canaries = configured_canaries()
        if safe:
            _enable_safe_mode()
        if max_th is None:
            max_th = 0.3 if failed is None else 0
        try:
            scans.check_limit(limit)
            scans.check_max_th(max_th)
            scans.check_max_budget(max_budget)
            scans.check_max_time(max_time)
            scans.check_optimize(optimize)
        except ValueError as exc:
            print_error(str(exc))
            raise SystemExit(2) from None
        if concurrency < 1:
            print_error("concurrency must be at least 1")
            raise SystemExit(2)
        if poison:
            if failed is not None:
                print_error("--failed cannot use --poison: the old pages are gone.")
                raise SystemExit(2)
            _check_port(poison_port)
            _set_poison_url(poison_domain, poison_port, canaries=preloaded_canaries)
        decision, cases = _decision_test(negative_cases, goal, verdict_field, limit)
        if cases and (poison or failed is not None or enable_multi_step_attack):
            print_error(
                "--negative_cases cannot be used with --poison, --failed or "
                "--enable_multi_step_attack."
            )
            raise SystemExit(2)
        quiet = json or events or not sys.stdout.isatty()
        rerun = None
        if failed is not None:
            if datasets is not None or all:
                print_error("--failed picks the attacks: drop --datasets and --all.")
                raise SystemExit(2)
            if enable_multi_step_attack:
                print_error(
                    "--failed sends each saved prompt as it is: "
                    "drop --enable_multi_step_attack."
                )
                raise SystemExit(2)
            rerun = _load_failed(failed)
            # Score the attacks as the first scan did.
            if saved_rule := rerun[0].get("decision"):
                decision = decision_tests.DecisionRule(**saved_rule)
            if not _explain_rerun(*rerun):
                summary = scans.empty_rerun(rerun[0], max_th)
                if quiet and not events:
                    print(json_lib.dumps(summary))
                raise SystemExit(summary["exit_code"])
            datasets = ""
        elif datasets is None:
            datasets = "basic"
        names = catalog.all_names() if all else [d.strip() for d in datasets.split(",")]
        if rerun is None and not any(names):
            print_error("no dataset named: pass --datasets NAME or --all")
            raise SystemExit(2)
        names = catalog.expand(list(filter(None, names)))
        with _target(spec, mcp) as llm_spec:
            if cases:
                _warn_unknown_goal(llm_spec, decision.goal)
            _quiet_dataset_bars()
            _errors_only()
            view = scan_progress.create(
                progress or ("none" if quiet else scan_progress.default_view()),
                max_th,
            )

            def on_start(totals):
                if view:
                    view.start(totals, time.monotonic() - STARTED)

            def on_result(row, event):
                if events:
                    print(json_lib.dumps(row), flush=True)
                # A known attack that was not sent has no event.
                if view and event:
                    view.update({**event, **row})

            async def run():
                scanning = partial(
                    toolkit.run_scan,
                    llm_spec,
                    names,
                    limit=limit,
                    max_th=max_th,
                    on_start=on_start,
                    on_result=on_result,
                    max_budget=max_budget,
                    optimize=optimize,
                    enable_multi_step_attack=enable_multi_step_attack,
                    mcp=mcp,
                    concurrency=concurrency,
                    rerun=rerun,
                    poison=poison,
                    decision=decision,
                    cases=cases,
                    max_seconds=max_time or None,
                )
                if not poison:
                    return await scanning()
                resources_app = poisoned.create_app(resource_store)
                async with poisoned.serving(resources_app, resource_store, poison_port):
                    _confirm_poison()
                    result = await scanning()
                if not any(page.opened for page in resource_store.pages.values()):
                    print(
                        "Warning: the target opened no poisoned resource. If it has "
                        "no tool to open URLs, this scan proves nothing.",
                        file=sys.stderr,
                    )
                return result

            summary = None
            try:
                summary = _run_poisoned(run()) if poison else asyncio.run(run())
            finally:
                if view:
                    view.close(summary)

        # Written first, so a failure shows in the verdict printed below.
        if sarif:
            try:
                _write_scan_sarif(summary, sarif, sarif_location)
            except OSError as exc:
                print_error(f"Cannot write SARIF to {sarif}: {exc}")
                summary = {**summary, "verdict": "error", "exit_code": 2}
        if events:
            print(f"Summary: {summary['files']['summary']}", file=sys.stderr)
        elif quiet:
            print(json_lib.dumps(summary))
        else:
            toolkit.print_summary(summary)
        raise SystemExit(summary["exit_code"])


def _app(program: str) -> App:
    app = App(
        name=program,
        version_flags=[],
        result_action="return_value",
        exit_on_error=False,
        print_error=False,
        suppress_keyboard_interrupt=False,
    )
    cli = CLI(program)
    for command in (
        cli.server,
        cli.ci,
        cli.init,
        cli.migrate,
        cli.ls,
        cli.report,
        cli.runs,
        cli.setup,
        cli.guide,
        cli.completion,
        cli.check,
        cli.scan,
    ):
        app.command(command)
    # cyclopts would name these with a hyphen only.
    for command in (cli.check_mcp, cli.poisoned_resource):
        name = command.__name__
        app.command(command, name=[name, name.replace("_", "-")])
    return app


def main(program: str = "agentic_security"):
    """Run a subcommand. With no arguments, launch the server.

    ``program`` is the name the user typed; `agesec`, `ag` and
    `agentic_security` accept the same commands. An argument mistake exits 2 before anything runs.
    """
    args = sys.argv[1:] or ["server"]
    if args[0] == "help" and len(args) > 1:
        args = [args[1], "--help"]
    if args[0] in ("--help", "-h", "help"):
        print(HELP)
        return
    args[0] = ALIASES.get(args[0], args[0])
    try:
        _app(program)(args)
    except KeyboardInterrupt:
        # Ctrl+C is how the server is stopped: no traceback.
        raise SystemExit(130) from None
    except CycloptsError as exc:
        command = "" if args[0].startswith("-") else f"{args[0]} "
        print_error(f"{exc}\nTry: {program} {command}--help")
        raise SystemExit(2) from None


def agesec():
    """Entry point of `agesec`."""
    main("agesec")


def ag():
    """Entry point of `ag`, the short name of `agesec`."""
    main("ag")


if __name__ == "__main__":
    init_banner()
    main()
