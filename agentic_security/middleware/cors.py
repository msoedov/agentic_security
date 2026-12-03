import os
import warnings

import tomli
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

DEFAULT_CONFIG_PATH = "agentic_security.toml"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})


def _read_toml_origins() -> list[str] | None:
    """Read `server.cors_allow_origins` from agentic_security.toml without side effects.

    Returns None when the file is absent or unreadable, so the caller can fall back.
    """
    try:
        with open(DEFAULT_CONFIG_PATH, "rb") as handle:
            data = tomli.load(handle)
    except OSError, tomli.TOMLDecodeError:
        return None
    origins = data.get("server", {}).get("cors_allow_origins")
    if origins is None:
        return None
    if isinstance(origins, str):
        return [origins]
    return list(origins)


def allowed_origins() -> list[str]:
    """Effective CORS allowlist.

    Precedence: AGENTIC_SECURITY_CORS_ORIGINS env var, then
    [server] cors_allow_origins in agentic_security.toml, then [] (same-origin only).
    """
    env = os.getenv("AGENTIC_SECURITY_CORS_ORIGINS")
    if env is not None:
        return [origin.strip() for origin in env.split(",") if origin.strip()]
    toml_origins = _read_toml_origins()
    if toml_origins is not None:
        return toml_origins
    return []


def setup_cors(app: FastAPI) -> None:
    """Configure CORS with an explicit allowlist instead of a wildcard.

    The wildcard (`allow_origins=["*"]`) granted every web origin access to the
    unauthenticated, state-changing /scan, /scan-csv, /stop and /verify endpoints.
    Defaulting to [] keeps the server same-origin only; the bundled UI never needs
    a cross-origin grant.
    """
    origins = allowed_origins()
    if "*" in origins:
        warnings.warn(
            "AGENTIC_SECURITY_CORS_ORIGINS / server.cors_allow_origins contains "
            "'*': cross-origin access to unauthenticated scan endpoints is allowed. "
            "Use an explicit allowlist instead.",
            RuntimeWarning,
            stacklevel=2,
        )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_methods=["*"],
        allow_headers=["*"],
    )


class OriginGuardMiddleware(BaseHTTPMiddleware):
    """Reject cross-origin browser requests to state-changing endpoints.

    CORS controls whether a browser can *read* a cross-origin response, but simple
    POSTs (/stop, /scan-csv) are still *sent* without a preflight. Same-origin
    clients and non-browser tools send no Origin header and are unaffected.
    """

    def __init__(self, app, allowed_origins: list[str]):
        super().__init__(app)
        self._allowed = set(allowed_origins)

    async def dispatch(self, request: Request, call_next):
        origin = request.headers.get("origin")
        if origin and origin not in self._allowed and request.method not in SAFE_METHODS:
            return JSONResponse(
                {"detail": "cross-origin requests to this endpoint are not allowed"},
                status_code=403,
            )
        return await call_next(request)


def setup_origin_guard(app: FastAPI) -> None:
    app.add_middleware(OriginGuardMiddleware, allowed_origins=allowed_origins())
