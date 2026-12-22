import ipaddress
import re
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

# The UI is served same-origin; only other local tools may call the API cross-origin.
LOOPBACK_ORIGIN = r"https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?"


def setup_cors(app: FastAPI, origins: list[str] | None = None):
    """Install CORS, replacing any earlier CORS setup. `origins` are allowed on top of loopback."""
    app.state.origins = origins or []
    app.user_middleware = [
        m for m in app.user_middleware if m.cls is not CORSMiddleware
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins or [],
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
