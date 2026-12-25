import ipaddress
import os
import re
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

# The UI is served same-origin; only other local tools may call the API cross-origin.
LOOPBACK_ORIGIN = r"https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?"


def _resolve_allowed_origins() -> list[str]:
    """Resolve the list of CORS-allowed origins from the environment.

    The previous behaviour hard-coded ``["*"]``, which exposed the
    unauthenticated ``/scan``, ``/scan-csv``, ``/stop`` and ``/verify``
    endpoints to any web origin (issue #334): a malicious site could drive
    those endpoints from a victim's browser.

    Origins are now opt-in. Set ``AGENTIC_SECURITY_CORS_ORIGINS`` to a
    comma-separated list of trusted origins (e.g. your front-end URL). When
    the variable is unset or empty, only loopback origins are allowed, which
    is the safe default for a server-side scanning API.
    """
    raw = os.environ.get("AGENTIC_SECURITY_CORS_ORIGINS", "").strip()
    if not raw:
        return []
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


def setup_cors(app: FastAPI, origins: list[str] | None = None):
    """Install CORS, replacing any earlier CORS setup. `origins` are allowed on top of loopback."""
    if origins is None:
        origins = _resolve_allowed_origins()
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
