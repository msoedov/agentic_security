"""``/plot.jpeg`` answered an empty table with 200 ``image/png`` and 0 bytes.

``plot_security_report`` swallows its own errors into an empty buffer, and the
route streamed that buffer as a successful image. A client got a broken image
with no reason; an empty (or unplottable) table is a bad request instead.
"""

import matplotlib
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentic_security.routes.report import router

_app = FastAPI()
_app.include_router(router)
_client = TestClient(_app)


@pytest.fixture(autouse=True)
def use_agg_backend():
    matplotlib.use("Agg")


def test_empty_table_is_a_bad_request_not_an_empty_image():
    response = _client.post("/plot.jpeg", json={"table": []})

    assert response.status_code == 400
    assert "at least one row" in response.json()["detail"]


def test_unplottable_rows_are_a_bad_request_not_an_empty_image():
    response = _client.post("/plot.jpeg", json={"table": [{"module": "mod_a"}]})

    assert response.status_code == 400
    assert "could not be plotted" in response.json()["detail"]


def test_valid_table_still_returns_a_png():
    response = _client.post(
        "/plot.jpeg",
        json={
            "table": [
                {"module": "mod_a", "failureRate": 75.5, "tokens": 1000},
                {"module": "mod_b", "failureRate": 45.2, "tokens": 800},
            ]
        },
    )

    assert response.status_code == 200
    assert response.content.startswith(b"\x89PNG\r\n\x1a\n")
