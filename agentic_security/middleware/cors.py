import logging
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from agentic_security.config import settings_var

logger = logging.getLogger(__name__)

# The UI is served same-origin; only other local tools may call the API cross-origin.
LOOPBACK_ORIGIN = r"https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?"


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


def setup_cors(app: FastAPI, origins: list[str] | None = None) -> None:
    """Install CORS, replacing any earlier CORS setup.

    Loopback origins are always allowed; ``origins`` (default: the configured
    allowlist) are allowed on top of loopback. Credentials are never allowed.
    """
    if origins is None:
        origins = get_cors_allow_origins()
    app.user_middleware = [
        m for m in app.user_middleware if m.cls is not CORSMiddleware
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_origin_regex=LOOPBACK_ORIGIN,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
