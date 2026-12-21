import os
import sys

import fire
import uvicorn
from setproctitle import setproctitle

from agentic_security import safe_mode
from agentic_security.app import app
from agentic_security.lib import SecurityScanner
from agentic_security.middleware.cors import setup_cors
from agentic_security.misc.banner import init_banner
from agentic_security_harness import cli as harness

ALIASES = {"s": "server", "i": "init", "datasets": "ls"}


def _enable_safe_mode():
    safe_mode.enable()
    print(
        "safe mode: only loopback, Hugging Face and font hosts are reachable",
        file=sys.stderr,
    )


def _quiet_dataset_bars():
    """Dataset download bars bury the scan's own progress and results."""
    import datasets

    datasets.disable_progress_bars()


def _read_spec(spec: str) -> str:
    if spec == "-":
        if sys.stdin.isatty():
            raise SystemExit(
                "No target given. Pass --spec=target.http, or pipe the spec in."
            )
        return sys.stdin.read()
    if os.path.isfile(spec):
        with open(spec, encoding="utf-8") as handle:
            return handle.read()
    if len(spec.split()) == 1:
        raise SystemExit(f"Spec file not found: {spec}")
    return spec


class CLI:
    """Scan an LLM endpoint for jailbreaks and prompt injection.

    Start with `init`, then `ci`. With no command, starts the web UI.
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

    def ci(self, safe: bool = False):
        """
        Scan the modules in agentic_security.toml; exit 1 if one fails.

        Args:
            safe (bool): Only connect to loopback, Hugging Face and font hosts,
                and drop env vars other than a few system ones.
        """
        if safe:
            _enable_safe_mode()
        sys.path.append(os.path.dirname("."))
        _quiet_dataset_bars()
        raise SystemExit(SecurityScanner().entrypoint())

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

    def ls(self):
        """
        List the datasets you can scan.
        """
        sys.path.append(os.path.dirname("."))
        SecurityScanner().list_checks()

    def scan(
        self,
        spec: str = "-",
        max_budget: int = 1_000_000,
        max_th: float = 0.3,
        optimize: bool = False,
        enable_multi_step_attack: bool = False,
        safe: bool = False,
        json: bool = False,
    ):
        """
        Scan every dataset against one HTTP spec, without a config file.

        Args:
            spec: File path, inline HTTP spec text, or '-' to read from stdin.
            max_budget: Maximum probe budget for the scan.
            max_th: Failure-rate threshold (0-1); modules above it fail the run.
            json (bool): Print one JSON line per result. This is the default
                when stdout is not a terminal.
            safe (bool): Only connect to loopback, Hugging Face and font hosts,
                and drop env vars other than a few system ones.
        """
        if safe:
            _enable_safe_mode()
        llm_spec = _read_spec(spec)
        _quiet_dataset_bars()

        exit_code = SecurityScanner.scan_cli(
            llm_spec.strip(),
            max_budget=max_budget,
            max_th=max_th,
            optimize=optimize,
            enable_multi_step_attack=enable_multi_step_attack,
            json_lines=json or not sys.stdout.isatty(),
        )
        raise SystemExit(exit_code)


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
