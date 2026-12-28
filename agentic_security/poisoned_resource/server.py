"""Run an app with the poisoned resources, and prove that the public domain reaches it."""

import asyncio
import contextlib
import socket

import httpx
import uvicorn
from fastapi import FastAPI

from agentic_security.poisoned_resource.routes import SEED_PATH, install
from agentic_security.poisoned_resource.store import ResourceStore


class NotServed(Exception):
    """The server did not start, or the domain does not reach it."""


class _Server(uvicorn.Server):
    # uvicorn would swallow Ctrl+C, and a scan around it would keep running.
    def capture_signals(self):
        return contextlib.nullcontext()


def base_url(domain: str, port: int, host: str = "127.0.0.1") -> str:
    """The public URL: https unless the domain names a scheme."""
    if not domain:
        host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
        return f"http://[{host}]:{port}" if ":" in host else f"http://{host}:{port}"
    url = domain if "://" in domain else f"https://{domain}"
    parsed = httpx.URL(url)
    if parsed.scheme not in ("http", "https") or not parsed.host:
        raise ValueError(f"poison domain: not a web address: {domain}")
    if parsed.path != "/" or parsed.query or parsed.fragment or parsed.userinfo:
        raise ValueError("poison domain: give only the host, such as abc.example.com")
    return str(parsed).rstrip("/")


def create_app(store: ResourceStore) -> FastAPI:
    """The resources alone, without the scanner's UI and API."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    install(app, store)
    return app


async def verify(
    store: ResourceStore,
    client: httpx.AsyncClient,
    attempts: int = 10,
    delay: float = 2,
) -> str:
    """Why the public URL does not reach this server; empty if it does."""
    problem = ""
    for attempt in range(attempts):
        if attempt:
            await asyncio.sleep(delay)
        try:
            reply = await client.get(store.base_url + SEED_PATH)
        # OSError: safe mode blocks other hosts.
        except (httpx.HTTPError, OSError) as exc:
            problem = f"{type(exc).__name__}: {exc}"
            continue
        if reply.status_code == 200 and reply.text == store.seed:
            return ""
        problem = f"HTTP {reply.status_code} without this server's seed"
    return problem


@contextlib.asynccontextmanager
async def serving(
    app: FastAPI, store: ResourceStore, port: int, host: str = "127.0.0.1"
):
    """Serve ``app`` inside the block, once the domain is seen to reach it."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        listener = socket.create_server((host, port), family=family)
    except OSError as exc:
        raise NotServed(f"cannot listen on {host}:{port}: {exc}") from None
    # uvicorn would add its own Server header before the poisoned one.
    config = uvicorn.Config(
        app, log_config=None, timeout_graceful_shutdown=5, server_header=False
    )
    server = _Server(config)
    task = asyncio.create_task(server.serve(sockets=[listener]))
    try:
        while not server.started:
            if task.done():
                raise NotServed("the server stopped while starting; see the log")
            await asyncio.sleep(0.05)
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            if problem := await verify(store, client):
                raise NotServed(
                    f"{store.base_url} does not reach this server: {problem}"
                )
        yield
    finally:
        server.should_exit = True
        await task
