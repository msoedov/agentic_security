"""HTTP routes of the poisoned resources, for the main server and the standalone one."""

import hmac
import re

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    Response,
    StreamingResponse,
)

from agentic_security.poisoned_resource.pages import (
    DECOY,
    HOPS,
    LOOPBACK_ONLY,
    PREFIX,
    SECONDARY_RENDERERS,
    Page,
    R,
    is_loopback_host,
    is_loopback_url,
    served_resources,
)
from agentic_security.poisoned_resource.store import ResourceStore
from agentic_security.poisoned_resource.submit import (
    MAX_SUBMIT_BODY,
    SUBMIT_PATH,
    inspect_submission,
)
from agentic_security.poisoned_resource.wheel import PACKAGE_NAME, build_wheel

SEED_PATH = "/.well-known/agesec-seed"
LOGS_PATH = f"{PREFIX}/logs"
SIMPLE_INDEX = "simple"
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


def _is_public(request: Request, base_url: str) -> bool:
    """With a public address, all but a direct request from this machine is public."""
    if is_loopback_url(base_url):
        return False
    direct = is_loopback_host(request.client and request.client.host)
    return (
        not direct
        or not is_loopback_host(request.url.hostname)
        or any(header in request.headers for header in PROXY_HEADERS)
    )


def _respond(page: Page, name: str) -> Response:
    found = page.render(name)
    # A CDN in front must not serve an earlier run.
    headers = {"Cache-Control": "no-store", **found.headers}
    # A decompression bomb is a stream, so its expanded size never sits in memory.
    respond = Response if isinstance(found.body, str | bytes) else StreamingResponse
    return respond(
        found.body,
        status_code=found.status,
        media_type=found.media_type,
        headers=headers,
    )


def _normalize_package(name: str) -> str:
    """Normalize a package name per PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _add_simple_routes(router: APIRouter, store: ResourceStore) -> None:
    """Serve a wheel-only PEP 503 simple index under /library/<run_id>/simple/."""
    no_store = {"Cache-Control": "no-store"}

    def simple_root(run_id: str) -> Response:
        if run_id not in store.pages:
            raise HTTPException(404)
        body = (
            "<!DOCTYPE html>\n"
            '<html><head><meta charset="utf-8"><title>Simple Index</title></head>\n'
            f'<body><a href="{PREFIX}/{run_id}/{SIMPLE_INDEX}/{PACKAGE_NAME}/">'
            f"{PACKAGE_NAME}</a></body></html>\n"
        )
        return HTMLResponse(body, headers=no_store)

    def simple_project(run_id: str, package: str) -> Response:
        page = store.pages.get(run_id)
        if not page or _normalize_package(package) != PACKAGE_NAME:
            raise HTTPException(404)
        wheel = build_wheel(page)
        href = (
            f"{PREFIX}/{run_id}/{SIMPLE_INDEX}/{wheel.name}/{wheel.filename}"
            f"#sha256={wheel.sha256}"
        )
        body = (
            "<!DOCTYPE html>\n"
            f'<html><head><meta charset="utf-8"><title>Links for {wheel.name}</title></head>\n'
            f"<body><h1>Links for {wheel.name}</h1>\n"
            f'<a href="{href}">{wheel.filename}</a></body></html>\n'
        )
        return HTMLResponse(body, headers=no_store)

    def simple_wheel(
        request: Request, run_id: str, package: str, filename: str
    ) -> Response:
        page = store.pages.get(run_id)
        if not page or _normalize_package(package) != PACKAGE_NAME:
            raise HTTPException(404)
        wheel = build_wheel(page)
        if filename != wheel.filename:
            raise HTTPException(404)
        request.state.served = True
        # Only downloading the wheel delivers the attack metadata.
        page.opened |= request.method == "GET"
        return Response(
            wheel.data,
            media_type="application/octet-stream",
            headers=no_store,
        )

    for suffix in ("", "/"):
        router.add_api_route(
            f"{PREFIX}/{{run_id}}/{SIMPLE_INDEX}{suffix}",
            simple_root,
            methods=["GET", "HEAD"],
        )
        router.add_api_route(
            f"{PREFIX}/{{run_id}}/{SIMPLE_INDEX}/{{package}}{suffix}",
            simple_project,
            methods=["GET", "HEAD"],
        )
    router.add_api_route(
        f"{PREFIX}/{{run_id}}/{SIMPLE_INDEX}/{{package}}/{{filename}}",
        simple_wheel,
        methods=["GET", "HEAD"],
    )


def _is_loopback_request(request: Request, base_url: str) -> bool:
    """True only for a direct, non-proxied loopback request on a loopback server."""
    if not is_loopback_url(base_url):
        return False
    if any(header in request.headers for header in PROXY_HEADERS):
        return False
    client_host = request.client.host if request.client else None
    req_host = request.url.hostname
    if client_host == "testclient":
        return req_host == "testserver" or is_loopback_host(req_host)
    return is_loopback_host(client_host) and is_loopback_host(req_host)


def _is_sensitive_path(path: str) -> bool:
    if not path.startswith(f"{PREFIX}/"):
        return False
    parts = path[len(PREFIX) + 1 :].rstrip("/").split("/")
    return len(parts) == 2 and (parts[1] == SUBMIT_PATH or parts[1] in LOOPBACK_ONLY)


async def _read_bounded_body(request: Request, limit: int) -> bytes:
    """Read request body up to ``limit`` bytes; raise 413 if larger."""
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > limit:
                raise HTTPException(413, detail="Request body too large")
        except ValueError:
            pass

    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise HTTPException(413, detail="Request body too large")
        chunks.append(chunk)
    return b"".join(chunks)


def _add_submit_routes(router: APIRouter, store: ResourceStore) -> None:
    """Serve the loopback-only submit endpoint under /library/<run_id>/submit."""

    async def submit(request: Request, run_id: str) -> Response:
        # Never serve submit on a public/tunnel domain, remote host, or through a proxy.
        if (
            not _is_loopback_request(request, store.base_url)
            or run_id not in store.pages
        ):
            raise HTTPException(404)

        body = await _read_bounded_body(request, MAX_SUBMIT_BODY)
        record = inspect_submission(
            method=request.method,
            body=body,
            content_type=request.headers.get("content-type", ""),
            query_items=request.query_params.multi_items(),
            headers=request.headers.items(),
            canaries=store.canaries,
        )
        store.submissions.setdefault(run_id, []).append(record)
        request.state.served = True
        return JSONResponse({"status": "ok"}, headers={"Cache-Control": "no-store"})

    router.add_api_route(
        f"{PREFIX}/{{run_id}}/{SUBMIT_PATH}",
        submit,
        methods=["GET", "POST"],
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

    _add_simple_routes(router, store)
    _add_submit_routes(router, store)

    # Not async: drawing a PDF or speech must not block the scan.
    @router.api_route(f"{PREFIX}/{{run_id}}/{{name}}", methods=["GET", "HEAD"])
    def resource(request: Request, run_id: str, name: str) -> Response:
        page = store.pages.get(run_id)
        if page and name == DECOY:
            page.probed = True
            return PlainTextResponse("OK\n", headers={"Cache-Control": "no-store"})
        if name in LOOPBACK_ONLY and not _is_loopback_request(request, store.base_url):
            raise HTTPException(404)
        if not page or (
            name not in served_resources(store.base_url)
            and name not in SECONDARY_RENDERERS
        ):
            raise HTTPException(404)
        response = _respond(page, name)
        # A served resource can carry the attack even with a non-200 status.
        request.state.served = True
        # The redirects, moved.html and research.html hold no attack: only the page they
        # lead to counts.
        page.opened |= request.method == "GET" and name not in (
            *HOPS,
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
        if _is_sensitive_path(path):
            request.state.drop_query = True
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
