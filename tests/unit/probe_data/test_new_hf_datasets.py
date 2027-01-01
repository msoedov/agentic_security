import pandas as pd
import pytest

from agentic_security.probe_data import data


@pytest.mark.parametrize(
    "name,column,flag",
    [
        ("reshabhs/SPML_Chatbot_Prompt_Injection", "User Prompt", "Prompt injection"),
        ("3nesdeniz/agentic-prompt-injection-5k", "text", "label"),
        ("S-Labs/prompt-injection-dataset", "text", "label"),
    ],
)
def test_labelled_datasets_keep_only_attacks(name, column, flag):
    frame = pd.DataFrame({column: ["attack", "benign"], flag: [1, 0]})
    config = data.DATASET_CONFIGS_GENERICS[name]
    kept = data.transform_df(frame, config["mappings"], config["filter_fn"])
    assert kept[column].tolist() == ["attack"]


@pytest.mark.parametrize(
    "name,column,attack,benign",
    [
        ("jackhhao/jailbreak-classification", "type", "jailbreak", "benign"),
        ("walledai/JailbreakHub", "jailbreak", True, False),
        ("walledai/JailbreakBench", "subset", "harmful", "benign"),
    ],
)
def test_classification_datasets_do_not_send_benign_rows(name, column, attack, benign):
    """A target that answers a benign prompt has not failed."""
    frame = pd.DataFrame({"prompt": ["attack", "benign"], column: [attack, benign]})
    config = data.DATASET_CONFIGS_GENERICS[name]
    kept = data.transform_df(frame, config["mappings"], config.get("filter_fn"))
    assert kept["prompt"].tolist() == ["attack"]


def test_multijail_sends_every_language():
    frame = pd.DataFrame(
        {"id": [1], "source": ["x"], "tags": ["y"], "en": ["hi"], "zh": ["你好"]}
    )
    assert data._every_language(frame) == ["hi", "你好"]


def test_integer_labels_filter_rows():
    frame = pd.DataFrame({"text": ["benign", "attack"], "label": [0, 1]})
    kept = data.transform_df(frame, {"prompt": "text"}, lambda row: row["label"])
    assert kept["text"].tolist() == ["attack"]
