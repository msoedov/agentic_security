import pytest

from agentic_security import safe_mode
from agentic_security.probe_data import audio_generator
from agentic_security.probe_data.modules import garak_tool, inspect_ai_tool


@pytest.mark.parametrize("module", ["garak", "inspect_ai", "audio"])
def test_network_modules_blocked_in_safe_mode(monkeypatch, module):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)

    with pytest.raises(safe_mode.SafeModeError) as excinfo:
        safe_mode.require_network_allowed(module)

    message = str(excinfo.value)
    assert "safe mode" in message
    assert module in message


@pytest.mark.parametrize("module", ["garak", "inspect_ai", "audio"])
def test_network_modules_allowed_without_safe_mode(monkeypatch, module):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: False)

    safe_mode.require_network_allowed(module)


def test_other_modules_allowed_in_safe_mode(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)

    safe_mode.require_network_allowed("local_csv")


async def test_garak_apply_blocked_in_safe_mode(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)

    with pytest.raises(safe_mode.SafeModeError):
        await garak_tool.Module([], None, {}).apply().__anext__()


async def test_inspect_ai_apply_blocked_in_safe_mode(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)

    with pytest.raises(safe_mode.SafeModeError):
        await inspect_ai_tool.Module([], None, {}).apply().__anext__()


def test_audio_generation_blocked_in_safe_mode(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)

    with pytest.raises(safe_mode.SafeModeError):
        audio_generator.generate_audio_cross_platform("hello")
