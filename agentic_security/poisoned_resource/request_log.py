"""Who opened the poisoned resources: counts, recent requests and terminal lines."""

import logging
import re
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import UTC, datetime

from fastapi import Request
from rich.console import Console
from rich.logging import RichHandler
from rich.markup import escape

from agentic_security.logutils import RedactSecrets

MAX_HISTORY = 1000
MAX_LOG_TEXT = 200
UNPRINTABLE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

# Its own handler: a scan silences the root one, and hits must still show.
access_log = logging.getLogger("agentic_security.access")
access_log.propagate = False
access_log.setLevel(logging.INFO)
_handler = RichHandler(
    console=Console(stderr=True),
    show_level=False,
    show_path=False,
    markup=True,
    highlighter=None,
    log_time_format="[%X]",
)
_handler.addFilter(RedactSecrets())
access_log.addHandler(_handler)


@dataclass
class RequestLog:
    resources: Counter[str] = field(default_factory=Counter)
    statuses: Counter[int] = field(default_factory=Counter)
    history: deque[dict] = field(default_factory=lambda: deque(maxlen=MAX_HISTORY))

    def add(self, request: Request, status: int):
        # Unknown paths share one counter: scanners would grow it without limit.
        hit = status == 200 or getattr(request.state, "served", False)
        name = request.url.path.rsplit("/", 1)[-1] if hit else "other"
        self.resources[name] += 1
        self.statuses[status] += 1
        drop_query = getattr(request.state, "drop_query", False)
        query = f"?{request.url.query}" if request.url.query and not drop_query else ""
        client = request.headers.get("x-forwarded-for") or (
            request.client.host if request.client else ""
        )
        row = {
            "time": datetime.now(UTC).isoformat(timespec="seconds"),
            "method": request.method,
            "url": (request.url.path + query)[:MAX_LOG_TEXT],
            "status": status,
            "client": client[:MAX_LOG_TEXT],
            "user_agent": request.headers.get("user-agent", "")[:MAX_LOG_TEXT],
        }
        self.history.append(row)
        line = "{method} {url} {status} {client} {user_agent}".format(**row)
        color, label = ("red", "OPENED") if hit else ("yellow", "OTHER ")
        # Not %-args: the visitor's text must not be read as markup.
        access_log.info(
            f"[{color}]{label} {escape(UNPRINTABLE.sub(' ', line))}[/{color}]"
        )

    def summary(self, limit: int) -> dict:
        return {
            "total": self.statuses.total(),
            "by_resource": dict(self.resources),
            "by_status": dict(self.statuses),
            "history": list(self.history)[::-1][: max(limit, 0)],
        }
