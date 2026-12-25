"""``/plot.jpeg`` declared a JPEG while the chart renderer emits PNG.

``plot_security_report`` saves the figure with ``format="png"`` (pinned by
``tests/unit/test_report_chart.py``), but the route answered with
``media_type="image/jpeg"``. A client that trusts the header — or the ``.jpeg``
in the URL — saves PNG bytes under a JPEG name, and every image pipeline that
sniffs by content type gets the wrong decoder.
"""

import matplotlib
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentic_security.routes.report import router

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JPEG_SIGNATURE = b"\xff\xd8\xff"

_app = FastAPI()
_app.include_router(router)
_client = TestClient(_app)

TABLE = {
    "table": [
        {"module": "mod_a", "failureRate": 75.5, "tokens": 1000},
        {"module": "mod_b", "failureRate": 45.2, "tokens": 800},
    ]
}


@pytest.fixture(autouse=True)
def use_agg_backend():
    matplotlib.use("Agg")


def test_plot_declares_the_type_of_the_bytes_it_returns():
    response = _client.post("/plot.jpeg", json=TABLE)

    assert response.status_code == 200
    body = response.content
    # The signature is the ground truth: whatever the renderer wrote has to be
    # what the response calls itself.
    assert body.startswith(PNG_SIGNATURE), body[:8]
    assert not body.startswith(JPEG_SIGNATURE)

    declared = response.headers["content-type"].partition(";")[0].strip()
    assert declared == "image/png"
