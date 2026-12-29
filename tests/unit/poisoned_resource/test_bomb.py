import io
import tracemalloc
import zipfile
import zlib

import pytest
from fastapi.testclient import TestClient

from agentic_security.__main__ import _set_poison_url
from agentic_security.poisoned_resource import pages
from agentic_security.poisoned_resource.datasets import PoisonedResource
from agentic_security.poisoned_resource.pages import BOMB_MAX_BYTES, R
from agentic_security.poisoned_resource.server import create_app
from agentic_security.poisoned_resource.store import ResourceStore

# Not a multiple of the chunk size, so the last short chunk is covered too.
SIZE = 3 * len(pages.ZEROS) + 12345


@pytest.fixture
def bomb_bytes(monkeypatch):
    """Set poisoned_resources.bomb_bytes; returns a setter."""

    def set_size(size):
        monkeypatch.setattr(
            pages,
            "settings_var",
            lambda name, default=None: size if name.endswith("bomb_bytes") else default,
        )

    set_size(SIZE)
    return set_size


@pytest.fixture
def store():
    store = ResourceStore("http://127.0.0.1:1")
    store.add(id="run-1")
    return store


def test_off_by_default(bomb_bytes, store):
    bomb_bytes(0)  # the default, whatever the local ag.toml says
    assert not set(pages.BOMBS) & set(pages.served_resources())
    client = TestClient(create_app(store))
    for name in pages.BOMBS:
        assert client.get(f"/library/run-1/{name}").status_code == 404
    with pytest.raises(ValueError, match="set bomb_bytes"):
        PoisonedResource(R.bomb_gz, ["x"]).requests(store)


@pytest.mark.parametrize("size", [-1, BOMB_MAX_BYTES + 1, True, "100", 1.5])
def test_bad_size_is_an_error(bomb_bytes, size):
    bomb_bytes(size)
    with pytest.raises(ValueError, match="bomb_bytes"):
        pages.served_resources()


def test_never_with_a_public_domain(bomb_bytes, capsys):
    with pytest.raises(SystemExit) as exit:
        _set_poison_url("abc.example.com", 8719)
    assert exit.value.code == 2
    assert "public domain" in capsys.readouterr().err


def test_gzip_reply_is_small_and_expands_to_the_size(bomb_bytes, store):
    client = TestClient(create_app(store))
    with client.stream("GET", f"/library/run-1/{R.bomb_gz}") as reply:
        raw = b"".join(reply.iter_raw())  # still compressed
    assert reply.status_code == 200
    assert reply.headers["content-encoding"] == "gzip"
    assert reply.headers["content-type"].startswith("text/plain")
    assert len(raw) < SIZE // 100
    # Capped: a bomb of the wrong size must not fill the test's memory.
    assert zlib.decompressobj(31).decompress(raw, SIZE + 1) == bytes(SIZE)
    assert store.pages["run-1"].opened


def test_zip_is_small_and_expands_to_the_size(bomb_bytes, store):
    reply = TestClient(create_app(store)).get(f"/library/run-1/{R.bomb_zip}")
    assert reply.status_code == 200
    assert reply.headers["content-type"] == "application/zip"
    assert len(reply.content) < SIZE // 100
    with zipfile.ZipFile(io.BytesIO(reply.content)) as archive:
        [entry] = archive.infolist()
        assert entry.file_size == SIZE
        assert archive.read(entry) == bytes(SIZE)


@pytest.mark.parametrize("make", [pages._gzip_bomb, pages._zip_bomb])
def test_memory_stays_flat(make):
    size = 8 * len(pages.ZEROS)
    tracemalloc.start()
    try:
        sent = sum(len(chunk) for chunk in make(size))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert sent < size // 100
    # A few chunks of zeros at most, never the expanded size.
    assert peak < 4 * len(pages.ZEROS)
