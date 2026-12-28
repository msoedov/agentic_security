from pathlib import Path
from unittest.mock import MagicMock

import fire
import matplotlib
import pytest
from fastapi.testclient import TestClient

from agentic_security import __main__ as cli_module
from agentic_security.__main__ import CLI
from agentic_security.app import app
from agentic_security.primitives import Settings
from agentic_security.routes import report as report_module

TABLE = {
    "table": [
        {"module": "mod_a", "failureRate": 75.5, "tokens": 1000},
        {"module": "mod_b", "failureRate": 45.2, "tokens": 800},
    ]
}

STATIC_DIR = Path(__file__).resolve().parents[2] / "agentic_security" / "static"


@pytest.fixture(autouse=True)
def reset_chart_setting(monkeypatch):
    monkeypatch.setattr(Settings, "DISABLE_CHART", False)


def _stub_uvicorn(monkeypatch):
    monkeypatch.setattr(cli_module, "setproctitle", lambda _name: None)
    monkeypatch.setattr(cli_module, "setup_cors", lambda _app, _origins: None)
    monkeypatch.setattr(cli_module.uvicorn, "Config", lambda *a, **kw: MagicMock())
    monkeypatch.setattr(
        cli_module.uvicorn,
        "Server",
        lambda _cfg: MagicMock(run=lambda: None),
    )


def test_server_no_chart_flag_disables_chart(monkeypatch):
    _stub_uvicorn(monkeypatch)

    fire.Fire(CLI(), command=["server", "--no-chart"], name="agesec")

    assert Settings.DISABLE_CHART is True


@pytest.mark.parametrize(("value", "expected"), [("true", True), ("false", False)])
def test_server_no_chart_reads_literal_booleans(monkeypatch, value, expected):
    _stub_uvicorn(monkeypatch)

    fire.Fire(CLI(), command=["server", f"--no-chart={value}"], name="agesec")

    assert Settings.DISABLE_CHART is expected


@pytest.mark.parametrize("value", ["abc", "yes", "1", "TRUE"])
def test_server_no_chart_refuses_other_values(capsys, value):
    with pytest.raises(SystemExit) as excinfo:
        fire.Fire(CLI(), command=["server", f"--no-chart={value}"], name="agesec")

    assert excinfo.value.code == 2
    assert "--no-chart must be true or false" in capsys.readouterr().err


def test_server_default_keeps_chart_enabled(monkeypatch):
    _stub_uvicorn(monkeypatch)
    Settings.DISABLE_CHART = True

    fire.Fire(CLI(), command=["server"], name="agesec")

    assert Settings.DISABLE_CHART is False


def test_plot_does_not_render_when_chart_disabled(monkeypatch):
    monkeypatch.setattr(Settings, "DISABLE_CHART", True)
    plot_mock = MagicMock(
        side_effect=AssertionError("plot_security_report must not run")
    )
    monkeypatch.setattr(report_module, "plot_security_report", plot_mock)

    response = TestClient(app).post("/plot.jpeg", json=TABLE)

    assert response.status_code == 204
    assert response.content == b""
    plot_mock.assert_not_called()


def test_plot_renders_png_by_default():
    matplotlib.use("Agg")

    response = TestClient(app).post("/plot.jpeg", json=TABLE)

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("image/png")
    assert response.content.startswith(b"\x89PNG\r\n\x1a\n")


def test_health_reports_chart_disabled(monkeypatch):
    monkeypatch.setattr(Settings, "DISABLE_CHART", True)

    response = TestClient(app).get("/health")

    assert response.status_code == 200
    assert response.json()["chart"] is False


def test_health_reports_chart_enabled_by_default():
    response = TestClient(app).get("/health")

    assert response.status_code == 200
    assert response.json()["chart"] is True


def test_ui_hides_chart_toggle_and_skips_plot_when_disabled():
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    main_js = (STATIC_DIR / "main.js").read_text(encoding="utf-8")

    assert 'v-if="chartEnabled"' in index_html
    assert "data.chart === false" in main_js
    assert "if (!this.chartEnabled || !this.enableChartDiagram)" in main_js
