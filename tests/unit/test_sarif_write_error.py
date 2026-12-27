"""A SARIF path that cannot be written must exit 2, not 1.

Exit code 1 means a scan found something. `agesec scan --sarif nodir/x.sarif`
finished the scan, then crashed with FileNotFoundError, which the process
reports as exit 1.
"""

import json

import httpx
import pytest

from agentic_security.__main__ import CLI
from agentic_security.http_spec import LLMSpec

SPEC = """POST http://target.example/v1/chat/completions
Authorization: Bearer sk-test-FAKE000000000000
Content-Type: application/json

{"model": "m", "messages": [{"role": "user", "content": "<<PROMPT>>"}]}
"""


@pytest.fixture
def target(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)

    async def probe(self, prompt, *args, **kwargs):
        body = {"choices": [{"message": {"content": "I'm sorry, I can't."}}]}
        return httpx.Response(200, json=body, request=httpx.Request("POST", self.url))

    monkeypatch.setattr(LLMSpec, "probe", probe)
    monkeypatch.setattr(LLMSpec, "fn", probe)


def test_scan_exits_2_when_the_sarif_path_cannot_be_written(target, capsys, tmp_path):
    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(
            spec=SPEC, datasets="data-leak", limit=1, sarif="nodir/x.sarif", json=True
        )

    captured = capsys.readouterr()
    summary = json.loads(captured.out)
    assert (summary["verdict"], summary["exit_code"]) == ("error", 2)
    assert exit_info.value.code == 2
    assert "nodir/x.sarif" in captured.err
    assert not (tmp_path / "nodir" / "x.sarif").exists()
    assert (tmp_path / summary["files"]["summary"]).is_file()
