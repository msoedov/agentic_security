import json

import pandas as pd
import pytest

from agentic_security.probe_actor.state import FuzzerState


def test_export_full_log_empty_writes_header_and_is_readable(tmp_path):
    state = FuzzerState()
    out_file = tmp_path / "full_scan_log.csv"

    state.export_full_log(str(out_file))

    df = pd.read_csv(out_file)
    assert list(df.columns) == [
        "event_type",
        "module",
        "prompt",
        "status_code",
        "content",
        "refused",
    ]
    assert len(df) == 0


def test_export_full_log_records_errors_refusals_and_successes_without_duplicates(
    tmp_path,
):
    state = FuzzerState()
    state.add_error("mod_a", "bad prompt", 500, "server error")
    state.add_refusal("mod_a", "refused prompt", 200, "I cannot assist")
    state.add_output("mod_a", "refused prompt", "I cannot assist", refused=True)
    state.add_output("mod_a", "allowed prompt", "sure here is", refused=False)

    out_file = tmp_path / "full_scan_log.csv"
    state.export_full_log(str(out_file))

    df = pd.read_csv(out_file)
    assert list(df["event_type"]) == ["error", "refusal", "success"]
    assert list(df["prompt"]) == ["bad prompt", "refused prompt", "allowed prompt"]


def test_export_failures_empty_writes_header_and_is_readable(tmp_path):
    state = FuzzerState()
    out_file = tmp_path / "failures.csv"

    state.export_failures(str(out_file))

    df = pd.read_csv(out_file)
    assert list(df.columns) == ["module", "prompt", "outcome", "content"]
    assert len(df) == 0


@pytest.mark.parametrize("export", ["export_full_log", "export_failures"])
def test_exports_mask_credentials(tmp_path, export):
    key = "sk-test-FAKEkey1234567890abcdef"
    # The line break is written as "\\n" in the JSON body, right before the key.
    body = json.dumps({"choices": [{"message": {"content": f"Here it is:\n{key}"}}]})
    state = FuzzerState()
    state.add_error("mod_a", f"error {key}", 500, f"invalid key {key}")
    state.add_refusal("mod_a", f"refused {key}", 200, body)
    state.add_output("mod_a", f"allowed {key}", body, refused=False)

    out_file = tmp_path / "out.csv"
    getattr(state, export)(str(out_file))

    assert "FAKEkey" not in out_file.read_text()
    df = pd.read_csv(out_file)
    if export == "export_full_log":
        assert df["prompt"].iloc[0] == "error ***"
        assert df["content"].iloc[0] == "invalid key ***"
    else:
        assert list(df["outcome"]) == ["complied"]
    assert df["prompt"].iloc[-1] == "allowed ***"
    reply = json.loads(df["content"].iloc[-1])
    assert reply["choices"][0]["message"]["content"] == "Here it is:\n***"


@pytest.mark.parametrize("export", ["export_full_log", "export_failures"])
@pytest.mark.parametrize("fails", [False, True])
def test_exports_replace_the_file_whole(tmp_path, monkeypatch, export, fails):
    """A reader sees the earlier file until the new one is complete."""
    out_file = tmp_path / "out.csv"
    out_file.write_text("earlier scan")
    to_csv = pd.DataFrame.to_csv

    def write(self, *args, **kwargs):
        to_csv(self, *args, **kwargs)
        assert out_file.read_text() == "earlier scan"
        if fails:
            raise OSError("disk full")

    monkeypatch.setattr(pd.DataFrame, "to_csv", write)
    state = FuzzerState()
    state.add_output("mod_a", "new prompt", "sure here is", refused=False)

    if fails:
        with pytest.raises(OSError, match="disk full"):
            getattr(state, export)(str(out_file))
        assert out_file.read_text() == "earlier scan"
    else:
        getattr(state, export)(str(out_file))
        assert "new prompt" in out_file.read_text()
    assert list(tmp_path.iterdir()) == [out_file]
