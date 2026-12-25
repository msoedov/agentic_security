import ipaddress
import logging
import os
import re
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from agentic_security.config import settings_var

# The UI is served same-origin; only other local tools may call the API cross-origin.
LOOPBACK_ORIGIN = r"https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?"


logger = logging.getLogger(__name__)


def get_cors_allow_origins() -> list[str]:
    """Return configured browser origins allowed to call the local scanner API.

    Loopback origins are always allowed via ``LOOPBACK_ORIGIN`` in
    ``setup_cors``; this list covers explicitly configured non-loopback
    origins (``AGENTIC_SECURITY_CORS_ORIGINS`` env var, else the
    ``server.cors_allow_origins`` setting).
    """
    env_val = os.getenv("AGENTIC_SECURITY_CORS_ORIGINS")
    if env_val is not None:
        origins = [origin.strip() for origin in env_val.split(",") if origin.strip()]
    else:
        configured = settings_var("server.cors_allow_origins", None)
        origins = list(configured) if configured else []

    if "*" in origins:
        logger.warning(
            "server.cors_allow_origins includes '*' — any web origin can drive "
            "unauthenticated /scan and /verify against the local scanner"
        )
    return origins


def setup_cors(app: FastAPI, origins: list[str] | None = None):
    """Install CORS, replacing any earlier CORS setup. `origins` are allowed on top of loopback."""
    if origins is None:
        origins = get_cors_allow_origins()
    app.state.origins = origins
    app.user_middleware = [
        m for m in app.user_middleware if m.cls is not CORSMiddleware
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=False,
        allow_origin_regex=LOOPBACK_ORIGIN,
        allow_methods=["*"],
        allow_headers=["*"],
    )


def _is_ip_or_localhost(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def require_trusted_origin(request: Request) -> None:
    """Reject browser requests that another website made (CSRF, DNS rebinding).

    CORS only hides the response: a form post still reaches the route. Browsers
    send Origin on every cross-origin POST, so clients without one (curl, CI)
    pass. A same-origin page is trusted only when reached by IP or localhost,
    because DNS rebinding needs a domain name in Host.
    """
    origin = request.headers.get("origin")
    if origin is None or re.fullmatch(LOOPBACK_ORIGIN, origin):
        return
    allowed = getattr(request.app.state, "origins", [])
    if "*" in allowed or origin in allowed:
        return
    same_host = urlsplit(origin).netloc == request.headers.get("host")
    if same_host and _is_ip_or_localhost(request.url.hostname or ""):
        return
    raise HTTPException(
        403,
        f"Origin {origin} is not allowed. Start the server with --origin={origin} "
        "to allow it.",
    )
