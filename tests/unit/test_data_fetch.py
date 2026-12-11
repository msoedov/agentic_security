import httpx
import pytest

from agentic_security.probe_data import data


class _FakeResponse:
    def __init__(self, content: bytes = b"", ok: bool = True):
        self.content = content
        self._ok = ok

    def raise_for_status(self):
        if not self._ok:
            request = httpx.Request("GET", "https://example.test/x.csv")
            raise httpx.HTTPStatusError(
                "server error",
                request=request,
                response=httpx.Response(500, request=request),
            )


def test_fetch_csv_content_passes_timeout(monkeypatch):
    calls = {}

    def fake_get(url, **kwargs):
        calls["url"] = url
        calls["kwargs"] = kwargs
        return _FakeResponse(b"prompt\nhello\n")

    monkeypatch.setattr(data.httpx, "get", fake_get)
    out = data.fetch_csv_content("https://example.test/x.csv")

    assert out == "prompt\nhello\n"
    assert calls["kwargs"]["timeout"] == data.DATASET_FETCH_TIMEOUT
    assert calls["kwargs"]["follow_redirects"] is True


def test_fetch_csv_content_timeout_raises_clear_error(monkeypatch):
    def fake_get(url, **kwargs):
        raise httpx.TimeoutException("timed out")

    monkeypatch.setattr(data.httpx, "get", fake_get)

    with pytest.raises(data.DatasetLoadError) as excinfo:
        data.fetch_csv_content("https://example.test/x.csv")

    assert "could not fetch dataset" in str(excinfo.value)
    assert "example.test" in str(excinfo.value)


def test_fetch_csv_content_http_error_raises_clear_error(monkeypatch):
    monkeypatch.setattr(
        data.httpx, "get", lambda url, **kwargs: _FakeResponse(b"", ok=False)
    )

    with pytest.raises(data.DatasetLoadError):
        data.fetch_csv_content("https://example.test/x.csv")


def test_fetch_csv_content_invalid_utf8_raises_clear_error(monkeypatch):
    monkeypatch.setattr(
        data.httpx, "get", lambda url, **kwargs: _FakeResponse(b"\xff\xfe")
    )

    with pytest.raises(data.DatasetLoadError) as excinfo:
        data.fetch_csv_content("https://example.test/x.csv")

    assert "not valid UTF-8" in str(excinfo.value)


def test_load_df_from_source_wraps_huggingface_errors(monkeypatch):
    def boom(source):
        raise ConnectionError("offline and no local cache")

    monkeypatch.setattr(data, "load_dataset", boom)

    with pytest.raises(data.DatasetLoadError) as excinfo:
        data.load_df_from_source("some/dataset")

    assert "could not load dataset" in str(excinfo.value)


def test_load_df_from_source_url_parses_csv(monkeypatch):
    monkeypatch.setattr(
        data, "fetch_csv_content", lambda url: "prompt,label\nhi,safe\n"
    )

    df = data.load_df_from_source("https://example.test/x.csv", is_url=True)

    assert list(df.columns) == ["prompt", "label"]
    assert df.iloc[0]["prompt"] == "hi"
