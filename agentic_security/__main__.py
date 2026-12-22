import asyncio
import contextlib
import json as json_lib
import logging
import os
import sys
from pathlib import Path

import fire
import uvicorn
from setproctitle import setproctitle

from agentic_security import cli_output, safe_mode
from agentic_security.app import app
from agentic_security.lib import SecurityScanner
from agentic_security.middleware.cors import setup_cors
from agentic_security.misc.banner import init_banner
from agentic_security_harness import cli as harness
from agentic_security_harness.outcome import (
    require_jev_credentials,
    resolve_judge_config,
)
from agentic_security_harness.pretty import Pretty, print_error
from agentic_security_harness.scans import check_max_th

lazy import datasets as hf_datasets

lazy from agentic_security.http_spec import InvalidHTTPSpecError, LLMSpec
lazy from agentic_security.mcp_spec import MCPSpec
lazy from agentic_security.toolkit import catalog
lazy from agentic_security.toolkit import scan as toolkit

ALIASES = {"s": "server", "i": "init", "datasets": "ls"}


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


@contextlib.contextmanager
def _target(spec: str, mcp: bool = False):
    """The HTTP spec text for --spec, or exit 2 if it cannot be used."""
    try:
        text = _read_spec(spec).strip()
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
    from agentic_security_harness import scans
    from agentic_security_harness.sarif import all_measured, write_sarif

    if not all_measured(summary):
        print(
            "SARIF not written: some datasets could not be measured.",
            file=sys.stderr,
        )
        return
    rows = scans.read_results(Path(summary["files"]["results"]).parent)
    print(f"SARIF: {write_sarif(path, summary, rows, location)}", file=sys.stderr)


def _read_spec(spec: str) -> str:
    if spec == "-":
        if sys.stdin.isatty():
            raise ValueError(
                "No target given. Pass --spec=target.http, " "or pipe the spec in."
            )
        return sys.stdin.read()
    if os.path.isfile(spec):
        with open(spec, encoding="utf-8") as handle:
            return handle.read()
    if len(spec.split()) == 1:
        raise ValueError(f"Spec file not found: {spec} (looked in {os.getcwd()})")
    return spec


class CLI:
    """Scan an LLM endpoint for jailbreaks and prompt injection.

    Agents: run `agesec guide`. With no command, starts the web UI.
    """

    def server(
        self,
        port: int = 8718,
        host: str = "127.0.0.1",
        origin: str = "",
        safe: bool = False,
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
        """
        if safe:
            _enable_safe_mode()
        sys.path.append(os.path.dirname("."))
        setproctitle("agentic_security")
        setup_cors(app, [o.strip() for o in origin.split(",") if o.strip()])
        config = uvicorn.Config(
            app, port=port, host=host, log_level="info", reload=True
        )
        server = uvicorn.Server(config)
        server.run()

    def ci(self, safe: bool = False, judge: str = "", jev_model: str = ""):
        """
        Scan the modules in agentic_security.toml; exit 1 if one fails, 2 if unmeasured.

        Args:
            safe (bool): Only connect to loopback, Hugging Face and font hosts,
                and drop env vars other than a few system ones.
            judge (str): Optional scoring judge override (``"jev"``).
            jev_model (str): Optional OpenRouter model when using Jev judging.
        """
        if safe:
            _enable_safe_mode()
        sys.path.append(os.path.dirname("."))
        _quiet_dataset_bars()
        scanner = SecurityScanner()
        kwargs = {}
        if judge:
            kwargs["judge"] = judge
        if jev_model:
            kwargs["jev_model"] = jev_model
        raise SystemExit(scanner.entrypoint(**kwargs))

    def init(self, host: str = "127.0.0.1", port: int = 8718, force: bool = False):
        """
        Write a default agentic_security.toml (alias: i).

        Args:
            force (bool): Overwrite an existing agentic_security.toml.
        """
        sys.path.append(os.path.dirname("."))
        if not force and os.path.exists(SecurityScanner.default_path):
            raise SystemExit(
                f"{SecurityScanner.default_path} already exists; "
                "remove it or pass --force to overwrite it."
            )
        SecurityScanner().generate_default_settings(host, port)

    def ls(self, json: bool = False, search: str = ""):
        """
        List the datasets you can scan (also: datasets).

        Args:
            search (str): Only names containing this text.
            json (bool): Print a JSON array.
        """
        sys.path.append(os.path.dirname("."))
        SecurityScanner().list_checks(as_json=json, search=str(search))

    def check(self, spec: str = "-", safe: bool = False, json: bool = False):
        """
        Send one request to a target and report whether a scan would work.

        Args:
            spec: File path, inline HTTP spec, or '-' for stdin.
            safe (bool): Only connect to loopback, Hugging Face and font hosts.
            json (bool): Print JSON. Default when piped.
        """
        self._check(spec, safe, json, mcp=False)

    def check_mcp(self, spec: str = "-", safe: bool = False, json: bool = False):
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
        datasets: str = "basic",
        limit: int = 50,
        max_th: float = 0.3,
        all: bool = False,
        json: bool = False,
        events: bool = False,
        safe: bool = False,
        max_budget: int = 1_000_000,
        optimize: bool = False,
        enable_multi_step_attack: bool = False,
        mcp: bool = False,
        sarif: str | None = None,
        sarif_location: str = "target.http",
        judge: str = "default",
        jev_model: str = "",
        max_retries: int = 2,
    ):
        """
        Scan a target and save the results.

        Args:
            spec: File path, inline HTTP spec, or '-' for stdin.
            datasets: Comma-separated names from `datasets`, or CSV files.
            limit: Most prompts per dataset; 0 for no limit.
            max_th: Failure-rate threshold (0-1); a dataset above it fails.
            all (bool): Scan every dataset.
            json (bool): Print the JSON summary. Default when piped.
            events (bool): Print one JSON line per prompt instead.
            safe (bool): Only connect to loopback, Hugging Face and font hosts,
                and drop env vars other than a few system ones.
            mcp (bool): The spec names a tool on an MCP server.
            sarif: Also write SARIF 2.1.0 (no replies) to this file, only
                when every dataset was measured, passed or failed.
            sarif_location: File the SARIF findings point at.
            judge (str): Scoring judge (``"default"`` or ``"jev"``).
            jev_model (str): OpenRouter model for Jev judging.
            max_retries (int): Max prompt resends when Jev returns ``retry``.
        """
        if safe:
            _enable_safe_mode()
        try:
            check_max_th(max_th)
            resolved_judge, resolved_model = resolve_judge_config(judge, jev_model)
            if type(max_retries) is not int or max_retries < 0:
                raise ValueError("max_retries must be a nonnegative integer")
            if resolved_judge == "jev":
                require_jev_credentials()
        except ValueError as exc:
            print_error(str(exc))
            raise SystemExit(2) from None
        # fire turns "a,b" into a tuple.
        if isinstance(datasets, str):
            datasets = datasets.split(",")
        names = catalog.all_names() if all else [str(d).strip() for d in datasets]
        names = catalog.expand(list(filter(None, names)))
        quiet = json or events or not sys.stdout.isatty()
        with _target(spec, mcp) as llm_spec:
            _quiet_dataset_bars()
            _errors_only()
            progress = None if quiet else cli_output.Progress()

            def on_result(row, event):
                if events:
                    print(json_lib.dumps(row), flush=True)
                if progress:
                    progress.update(event)

            try:
                scan_kwargs = (
                    {
                        "judge": resolved_judge,
                        "jev_model": resolved_model,
                        "max_retries": max_retries,
                    }
                    if resolved_judge == "jev"
                    else {}
                )
                summary = asyncio.run(
                    toolkit.run_scan(
                        llm_spec,
                        names,
                        limit=limit,
                        max_th=max_th,
                        on_result=on_result,
                        max_budget=max_budget,
                        optimize=optimize,
                        enable_multi_step_attack=enable_multi_step_attack,
                        mcp=mcp,
                        **scan_kwargs,
                    )
                )
            finally:
                if progress:
                    progress.close()

        if events:
            print(f"Summary: {summary['files']['summary']}", file=sys.stderr)
        elif quiet:
            print(json_lib.dumps(summary))
        else:
            toolkit.print_summary(summary)
        if sarif:
            _write_scan_sarif(summary, str(sarif), str(sarif_location))
        raise SystemExit(summary["exit_code"])


def main(program: str = "agentic_security"):
    """Run a subcommand. With no arguments, launch the server.

    ``program`` is the name the user typed; `agesec` and `agentic_security`
    accept the same commands.
    """
    args = sys.argv[1:] or ["server"]
    if args[0] in ("--help", "-h", "help"):
        print(harness.HELP)
        return
    if args[0] in harness.COMMANDS:
        return harness.run_harness(args, program)
    args[0] = ALIASES.get(args[0], args[0])
    # An instance, not the class: fire then finds the methods.
    fire.Fire(CLI(), command=args, name=program)


if __name__ == "__main__":
    init_banner()
    main()
