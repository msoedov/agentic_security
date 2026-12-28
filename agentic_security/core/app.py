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
stop_event: Event = Event()
_running_scans = 0
current_run: CurrentRun = {"spec": None, "id": None}
_secrets: dict[str, str] = {}


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI()
    return app


def get_tools_inbox() -> Queue:
    """Get the global tools inbox queue."""
    return tools_inbox


def get_stop_event() -> Event:
    """Get the global stop event."""
    return stop_event


def is_scan_running() -> bool:
    """Whether a scan is streaming, so a stop has something to end."""
    return _running_scans > 0


@contextmanager
def scan_running() -> Iterator[None]:
    """Count a scan as running while the block runs.

    When the last running scan ends, a stop it did not consume (one that
    arrived after its last check) is cleared, so it cannot end the next scan
    before that scan sends anything.
    """
    global _running_scans
    _running_scans += 1
    try:
        yield
    finally:
        _running_scans -= 1
        if not _running_scans:
            stop_event.clear()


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
