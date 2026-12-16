import builtins
import sys
import types

from agentic_security_harness.runlog import RunLog


def test_lock_falls_back_to_msvcrt_without_fcntl(tmp_path, monkeypatch):
    calls = []
    fake = types.SimpleNamespace(
        LK_LOCK=1,
        LK_UNLCK=0,
        locking=lambda fd, mode, n: calls.append(mode),
    )
    monkeypatch.setitem(sys.modules, "msvcrt", fake)
    monkeypatch.setitem(sys.modules, "fcntl", None)  # import raises ImportError

    with RunLog(tmp_path).lock() as log:
        assert log.path == tmp_path
        assert calls == [1]
    assert calls == [1, 0]
