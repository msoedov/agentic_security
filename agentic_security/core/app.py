import os
import re
from asyncio import Event, Queue
from collections.abc import Iterator
from contextlib import contextmanager
from typing import TypedDict

from fastapi import FastAPI

from agentic_security.config import get_config
from agentic_security.http_spec import LLMSpec

# Same $NAME form the spec parser substitutes.
_SECRET_PLACEHOLDER = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")


class CurrentRun(TypedDict):
    id: int | None
    spec: LLMSpec | None


tools_inbox: Queue = Queue()
_running_scans: set[Event] = set()
current_run: CurrentRun = {"spec": None, "id": None}
_secrets: dict[str, str] = {}


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI()
    return app


def get_tools_inbox() -> Queue:
    """Get the global tools inbox queue."""
    return tools_inbox


def stop_running_scans() -> int:
    """Tell every running scan to stop, and return how many there are."""
    for stop_event in _running_scans:
        stop_event.set()
    return len(_running_scans)


@contextmanager
def scan_running(stop_event: Event | None = None) -> Iterator[Event]:
    """Count a scan as running while the block runs, and yield its stop event.

    Each scan has its own event. A scan clears the event it stops on, so with a
    shared one a stop would end only the first scan to see it, and a stop that
    arrives after a scan's last check would end the next scan.
    """
    stop_event = stop_event or Event()
    _running_scans.add(stop_event)
    try:
        yield stop_event
    finally:
        _running_scans.discard(stop_event)


def get_current_run() -> CurrentRun:
    """Get the current run id."""
    return current_run


def set_current_run(spec: LLMSpec) -> CurrentRun:
    """Set the current run metadata based on a spec instance."""
    current_run["id"] = hash(id(spec))
    current_run["spec"] = spec
    return current_run


def get_secrets() -> dict[str, str]:
    return _secrets


def set_secrets(secrets: dict[str, str]) -> dict[str, str]:
    # [secrets] comes from a config file the user edits, so it may not be a table.
    if isinstance(secrets, dict):
        _secrets.update(secrets)
    expand_secrets(_secrets)
    return _secrets


def expand_secrets(secrets: dict[str, str]) -> None:
    for key in secrets:
        val = secrets[key]
        # Only a string can name an environment variable; a number or a date
        # written without quotes in the config is left as it is.
        if isinstance(val, str) and val.startswith("$"):
            env_value = os.getenv(val.strip("$"))
            if env_value is not None:
                secrets[key] = env_value
            else:
                secrets[key] = ""


def load_cli_secrets(spec: str, configured: dict | None = None) -> None:
    """Fill the spec parser's secrets for a command-line check, scan or ci.

    The web API loads secrets from the request and must not read the server
    environment on its own. Command-line commands have no request, so ``$NAME``
    in the spec is taken from ``[secrets]`` when present, otherwise from the
    process environment.
    """
    secrets: dict[str, str] = {}
    if configured is None:
        configured = get_config().get_config_value("secrets", {}) or {}
    if isinstance(configured, dict):
        for key, value in configured.items():
            if isinstance(key, str) and isinstance(value, str) and value:
                secrets[key.strip("$")] = value
    for name in _SECRET_PLACEHOLDER.findall(spec or ""):
        if secrets.get(name):
            continue
        env_value = os.environ.get(name)
        if env_value:
            secrets[name] = env_value
    _secrets.clear()
    if secrets:
        set_secrets(secrets)
