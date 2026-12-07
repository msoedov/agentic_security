from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# The UI is served same-origin; only other local tools may call the API cross-origin.
LOOPBACK_ORIGIN = r"https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?"


def setup_cors(app: FastAPI, origins: list[str] | None = None):
    """Install CORS, replacing any earlier CORS setup. `origins` are allowed on top of loopback."""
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
