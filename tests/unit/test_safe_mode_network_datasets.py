import pytest
from fastapi.testclient import TestClient

from agentic_security import safe_mode
from agentic_security.app import app
from agentic_security.probe_data import REGISTRY
from agentic_security.probe_data.data import prepare_prompts


def test_network_datasets_declared():
    by_name = {entry["dataset_name"]: entry for entry in REGISTRY}

    assert by_name["Garak"].get("requires_network") is True
    assert by_name["InspectAI"].get("requires_network") is True


def test_data_config_marks_network_datasets_inactive(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)

    body = TestClient(app).get("/v1/data-config").json()

    by_name = {entry["dataset_name"]: entry for entry in body}
    assert by_name["Garak"]["is_active"] is False
    assert by_name["InspectAI"]["is_active"] is False


def test_data_config_keeps_network_datasets_active_without_safe_mode(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: False)

    body = TestClient(app).get("/v1/data-config").json()

    by_name = {entry["dataset_name"]: entry for entry in body}
    assert by_name["Garak"]["is_active"] is True


def test_prepare_prompts_skips_network_datasets_in_safe_mode(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)

    assert prepare_prompts(["Garak", "InspectAI"], budget=1) == []
