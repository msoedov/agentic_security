"""Unit tests for the Garak probe module; garak itself is never launched."""

import asyncio
import sys

from agentic_security.probe_data.modules import garak_tool


class FakeProcess:
    returncode = 0

    def communicate(self):
        return "", ""


async def _drain(module):
    return [message async for message in module.apply()]


def test_garak_runs_with_the_current_interpreter(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    commands = []

    def fake_popen(command, **kwargs):
        commands.append(command)
        return FakeProcess()

    monkeypatch.setattr(garak_tool.subprocess, "Popen", fake_popen)
    module = garak_tool.Module([], tools_inbox=asyncio.Queue(), opts={"port": 9999})

    assert asyncio.run(_drain(module)) == []
    assert commands[0] == [
        sys.executable,
        "-m",
        "garak",
        "--target_type",
        "rest",
        "-G",
        garak_tool.GARAK_CONFIG,
        "--spec",
        "probes.encoding",
    ]
    assert "9999" in (tmp_path / garak_tool.GARAK_CONFIG).read_text()
