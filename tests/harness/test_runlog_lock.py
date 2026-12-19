import errno
import os
import sys
import types

import pytest

from agentic_security_harness.runlog import RunLog


def _install(monkeypatch, outcomes):
    calls = []

    def locking(fd, mode, n):
        assert n == 1
        assert os.lseek(fd, 0, os.SEEK_CUR) == 0
        calls.append(mode)
        if mode == 1 and outcomes:
            exc = outcomes.pop(0)
            if exc:
                raise exc

    fake = types.SimpleNamespace(LK_LOCK=1, LK_UNLCK=0, locking=locking)
    monkeypatch.setitem(sys.modules, "msvcrt", fake)
    monkeypatch.setitem(sys.modules, "fcntl", None)  # import raises ImportError
    return calls


def test_lock_falls_back_to_msvcrt_without_fcntl(tmp_path, monkeypatch):
    calls = _install(monkeypatch, [])

    with RunLog(tmp_path).lock() as log:
        assert log.path == tmp_path
        assert calls == [1]
    assert calls == [1, 0]


def test_lock_retries_on_contention(tmp_path, monkeypatch):
    calls = _install(monkeypatch, [OSError(errno.EDEADLOCK, "busy"), None])

    with RunLog(tmp_path).lock():
        assert calls == [1, 1]
    assert calls == [1, 1, 0]


def test_lock_propagates_unrelated_errors(tmp_path, monkeypatch):
    calls = _install(monkeypatch, [OSError(errno.EBADF, "bad")])

    with pytest.raises(OSError):
        with RunLog(tmp_path).lock():
            pass
    assert calls == [1]
