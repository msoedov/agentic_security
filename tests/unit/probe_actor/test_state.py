import pandas as pd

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
    assert list(df.columns) == ["module", "prompt", "status_code", "content"]
    assert len(df) == 0
