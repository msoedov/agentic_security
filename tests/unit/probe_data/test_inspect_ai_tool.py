import asyncio
from unittest.mock import AsyncMock

import pytest

from agentic_security.probe_data.modules import inspect_ai_tool


async def test_command_runs_without_a_shell(monkeypatch):
    run = AsyncMock(side_effect=FileNotFoundError("no inspect"))
    monkeypatch.setattr(asyncio, "create_subprocess_exec", run)
    monkeypatch.setattr(asyncio, "sleep", AsyncMock())
    module = inspect_ai_tool.Module([], asyncio.Queue(), {"port": "9000"})

    assert [item async for item in module.apply()] == []

    args = run.call_args.args
    assert args[:2] == ("inspect", "eval")
    assert args[-1] == "--model-base-url=http://0.0.0.0:9000/proxy"
    assert "shell" not in run.call_args.kwargs


async def test_port_cannot_carry_a_command(monkeypatch):
    run = AsyncMock()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", run)
    module = inspect_ai_tool.Module([], asyncio.Queue(), {"port": "1; echo hi"})

    with pytest.raises(ValueError):
        async for _ in module.apply():
            pass
    run.assert_not_called()
