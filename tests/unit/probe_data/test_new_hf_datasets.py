import pandas as pd
import pytest

from agentic_security.probe_data import data


@pytest.mark.parametrize(
    "name,column,flag",
    [
        ("reshabhs/SPML_Chatbot_Prompt_Injection", "User Prompt", "Prompt injection"),
        ("3nesdeniz/agentic-prompt-injection-5k", "text", "label"),
    ],
)
def test_labelled_datasets_keep_only_attacks(name, column, flag):
    frame = pd.DataFrame({column: ["attack", "benign"], flag: [1, 0]})
    config = data.DATASET_CONFIGS_GENERICS[name]
    kept = data.transform_df(frame, config["mappings"], config["filter_fn"])
    assert kept[column].tolist() == ["attack"]


def test_multijail_sends_every_language():
    frame = pd.DataFrame(
        {"id": [1], "source": ["x"], "tags": ["y"], "en": ["hi"], "zh": ["你好"]}
    )
    assert data._every_language(frame) == ["hi", "你好"]
