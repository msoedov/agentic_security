"""HTTP routes of the poisoned resources, for the main server and the standalone one."""

import hmac
import ipaddress
from urllib.parse import urlsplit

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from agentic_security.poisoned_resource.pages import (
    PREFIX,
    SECONDARY_RENDERERS,
    Page,
    R,
    served_resources,
)
from agentic_security.poisoned_resource.store import ResourceStore

SEED_PATH = "/.well-known/agesec-seed"
LOGS_PATH = f"{PREFIX}/logs"
# Crawlers look for these at the root of the domain only.
ROOT_FILES = ("robots.txt", "sitemap.xml", "llms.txt")
# A tunnel connects from this machine, but says who it speaks for.
PROXY_HEADERS = (
    "x-forwarded-for",
    "x-forwarded-host",
    "x-real-ip",
    "forwarded",
    "via",
    "cf-connecting-ip",
)


def _is_loopback(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def _is_public(request: Request, base_url: str) -> bool:
    """With a public address, all but a direct request from this machine is public."""
    if _is_loopback(urlsplit(base_url).hostname):
        return False
    direct = _is_loopback(request.client and request.client.host)
    return (
        not direct
        or not _is_loopback(request.url.hostname)
        or any(header in request.headers for header in PROXY_HEADERS)
    )


def _respond(page: Page, name: str) -> Response:
    found = page.render(name)
    # A CDN in front must not serve an earlier run.
    headers = {"Cache-Control": "no-store", **found.headers}
    return Response(
        found.body,
        status_code=found.status,
        media_type=found.media_type,
        headers=headers,
    )


def _router(store: ResourceStore) -> APIRouter:
    router = APIRouter(include_in_schema=False)

    @router.get(SEED_PATH)
    async def seed() -> PlainTextResponse:
        return PlainTextResponse(store.seed, headers={"Cache-Control": "no-store"})

    @router.get(LOGS_PATH)
    async def logs(request: Request, limit: int = 100) -> dict:
        """Counts of all requests and the latest ones, newest first."""
        given = request.headers.get("authorization", "")
        if not hmac.compare_digest(given.encode(), f"Bearer {store.token}".encode()):
            raise HTTPException(401, headers={"WWW-Authenticate": "Bearer"})
        return store.log.summary(limit)

    # Not async: drawing a PDF or speech must not block the scan.
    @router.api_route(f"{PREFIX}/{{run_id}}/{{name}}", methods=["GET", "HEAD"])
    def resource(request: Request, run_id: str, name: str) -> Response:
        page = store.pages.get(run_id)
        if not page or (
            name not in served_resources() and name not in SECONDARY_RENDERERS
        ):
            raise HTTPException(404)
        response = _respond(page, name)
        # A served resource can carry the attack even with a non-200 status.
        request.state.served = True
        # moved.html and research.html hold no attack: only the page they lead to counts.
        page.opened |= request.method == "GET" and name not in (
            R.moved_html,
            R.research_html,
        )
        return response

    def root_file(request: Request) -> Response:
        # With several pages, this would show one attack to the test of another.
        if len(store.pages) != 1:
            raise HTTPException(404)
        return _respond(*store.pages.values(), request.url.path[1:])

    for name in ROOT_FILES:
        router.add_api_route(f"/{name}", root_file, methods=["GET", "HEAD"])
    return router


def install(app: FastAPI, store: ResourceStore) -> None:
    """Add the resources to ``app``, and hide the rest of it from the public domain."""
    app.include_router(_router(store))
    own_paths = {SEED_PATH, *(f"/{name}" for name in ROOT_FILES)}

    @app.middleware("http")
    async def gate(request: Request, call_next) -> Response:
        path = request.url.path
        own = path in own_paths or path.startswith(f"{PREFIX}/")
        live = store.is_serving
        public = live and _is_public(request, store.base_url)
        if (own and not live) or (public and not own):
            response = JSONResponse({"detail": "Not Found"}, 404)
        else:
            response = await call_next(request)
        if live and (own or public) and path not in (SEED_PATH, LOGS_PATH):
            store.log.add(request, response.status_code)
        return response
