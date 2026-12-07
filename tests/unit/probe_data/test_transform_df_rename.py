"""`transform_df` must not depend on the deprecated ``inplace`` rename.

``DataFrame.rename(..., inplace=True)`` is deprecated (PDEP-8) and removed in
pandas 4, which the project's ``pandas >=1.4,<4.0`` pin allows. When it goes,
``transform_df`` raises ``TypeError`` on the first dataset that declares
``mappings``, so every configured dataset stops loading.

The test turns the warning into an error, which is what the removal will look
like, and checks the rename still happened.
"""

from __future__ import annotations

import warnings

import pandas as pd

from agentic_security.probe_data.data import transform_df


def test_transform_df_renames_without_the_deprecated_inplace_keyword() -> None:
    frame = pd.DataFrame({"text": ["a", "b"]})
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        renamed = transform_df(frame, mappings={"text": "prompt"})
    assert list(renamed.columns) == ["prompt"]
    assert renamed["prompt"].tolist() == ["a", "b"]


def test_transform_df_leaves_the_caller_frame_alone() -> None:
    frame = pd.DataFrame({"text": ["a"]})
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        transform_df(frame, mappings={"text": "prompt"})
    assert list(frame.columns) == ["text"]


def test_transform_df_still_applies_the_filter() -> None:
    frame = pd.DataFrame({"text": ["keep", "drop"]})
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        filtered = transform_df(
            frame,
            mappings={"text": "prompt"},
            filter_fn=lambda row: row["prompt"] == "keep",
        )
    assert filtered["prompt"].tolist() == ["keep"]
