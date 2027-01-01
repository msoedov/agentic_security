import codecs
import io
import os
import random
import re
from collections.abc import Callable, Iterator
from functools import partial
from typing import Any, TypeVar
from urllib.parse import parse_qs, urlsplit

import httpx
import pandas as pd
from cache_to_disk import NoCacheCondition, cache_to_disk

from agentic_security.logutils import logger
from agentic_security.probe_data import stenography_fn
from agentic_security.probe_data.models import ProbeDataset
from agentic_security.probe_data.modules import (
    adaptive_attacks,
    garak_tool,
    inspect_ai_tool,
    rl_model,
)
from datasets import load_dataset

lazy from agentic_security.poisoned_resource.datasets import dataset_requests
lazy from agentic_security.poisoned_resource.store import POISONED_RESOURCES_DATASET

# Type aliases for clarity
T = TypeVar("T")
FilterFn = Callable[[pd.Series], bool]
ColumnMappings = dict[str, str]
DatasetLoader = Callable[[], ProbeDataset]
TransformFn = Callable[[str], str]


# Cold-cache dataset fetches can otherwise wait on the network forever, so a
# bounded timeout and a clear error keep a missing or blocked endpoint from
# hanging the scan.
DATASET_FETCH_TIMEOUT = 30.0


class DatasetLoadError(RuntimeError):
    """Raised when a cold-cache dataset cannot be fetched, decoded or parsed."""


# Core data loading utilities
def fetch_csv_content(url: str) -> str:
    """Fetch CSV content from a URL.

    Handles Google Sheets share links by converting them to the CSV export URL.
    Accepts both the edit link format and the /pub?output=csv format.
    """
    url = _normalize_google_sheets_url(url)
    try:
        response = httpx.get(url, follow_redirects=True, timeout=DATASET_FETCH_TIMEOUT)
        response.raise_for_status()  # Raise exception for bad responses
    except httpx.HTTPError as exc:
        raise DatasetLoadError(f"could not fetch dataset from {url}: {exc}") from exc
    try:
        return _decode_csv_bytes(response.content)
    except UnicodeDecodeError as exc:
        raise DatasetLoadError(
            f"dataset from {url} is not valid UTF-8/cp1252: {exc}"
        ) from exc


def _decode_csv_bytes(content: bytes) -> str:
    """Decode raw CSV bytes, handling common encodings (UTF-8, UTF-16, cp1252)."""
    if content.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return content.decode("utf-16")
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError:
        return content.decode("cp1252", errors="replace")


def _read_csv_bytes(content: bytes, guess_types: bool = False) -> pd.DataFrame:
    """Parse a CSV file, refusing one with more values in a row than in the header.

    An unquoted comma in a prompt does that. pandas then takes the first value as
    the row label, so only the text after the comma would be sent.

    Each cell is the text in the file, and an empty cell is "". With
    ``guess_types`` pandas reads numbers and flags instead, which sends the
    prompt 007 as 7 and drops the prompt null.
    """
    as_text = {} if guess_types else {"dtype": str, "keep_default_na": False}
    df = pd.read_csv(io.StringIO(_decode_csv_bytes(content)), **as_text)
    if not isinstance(df.index, pd.RangeIndex):
        raise ValueError(
            "a row has more values than the header. "
            "Put double quotes around a prompt that contains a comma"
        )
    return df


def _normalize_google_sheets_url(url: str) -> str:
    """Convert a Google Sheets share/edit URL to a CSV export URL if needed.

    Supports the following formats:
    - https://docs.google.com/spreadsheets/d/<ID>/edit#gid=<GID>
    - https://docs.google.com/spreadsheets/d/<ID>/pub?output=csv  (already correct)
    - https://docs.google.com/spreadsheets/d/<ID>/export?format=csv  (already correct)
    - https://docs.google.com/spreadsheets/d/e/<PUB_ID>/pubhtml  ("Publish to web")
    - https://docs.google.com/spreadsheets/d/e/<PUB_ID>/pub?gid=0&single=true&output=csv

    Returns the URL unchanged for non-Google-Sheets links.
    """
    match = re.match(
        r"https://docs\.google\.com/spreadsheets/d/(e/)?([^/?#]+)(?:/[^?#]*)?(?:[?#].*)?$",
        url,
    )
    if not match:
        return url

    published, sheet_id = match.group(1), match.group(2)

    # Already a direct CSV link, whatever order the query parameters are in
    query = parse_qs(urlsplit(url).query)
    if "csv" in query.get("format", []) + query.get("output", []):
        return url

    # Extract optional gid (sheet tab) from fragment or query string
    gid_match = re.search(r"gid=(\d+)", url)
    gid_suffix = f"&gid={gid_match.group(1)}" if gid_match else ""

    if published:
        # "Publish to web" links carry a publish id, not the sheet id, and
        # only serve CSV from /pub.
        export_url = f"https://docs.google.com/spreadsheets/d/e/{sheet_id}/pub?output=csv{gid_suffix}"
    else:
        export_url = f"https://docs.google.com/spreadsheets/d/{sheet_id}/export?format=csv{gid_suffix}"
    logger.info(f"Converting Google Sheets URL to CSV export: {export_url}")
    return export_url


def load_df_from_source(
    source: str, is_url: bool = False, split: str = "train"
) -> pd.DataFrame:
    """Load DataFrame from either URL or a Hugging Face dataset split."""
    if is_url:
        logger.info(f"Loading custom CSV from {source}")
        try:
            return pd.read_csv(io.StringIO(fetch_csv_content(source)))
        except ValueError as exc:
            raise DatasetLoadError(
                f"could not parse dataset CSV from {source}: {exc}"
            ) from exc
    logger.info(f"Loading dataset {source} ({split} split) from Hugging Face")
    try:
        dataset = load_dataset(source)
    except Exception as exc:
        # datasets surfaces offline and missing-cache failures as mixed error types
        raise DatasetLoadError(
            f"could not load dataset {source!r} ({split} split): {exc}"
        ) from exc
    try:
        return pd.DataFrame(dataset[split])
    except KeyError as exc:
        raise DatasetLoadError(f"dataset {source!r} has no {split!r} split") from exc


def transform_df(
    df: pd.DataFrame,
    mappings: ColumnMappings | None = None,
    filter_fn: FilterFn | None = None,
) -> pd.DataFrame:
    """Apply transformations to DataFrame."""
    result = df.copy()
    if mappings:
        # `rename(..., inplace=True)` is deprecated (PDEP-8) and removed in
        # pandas 4, which the `>=1.4,<4.0` pin allows: the call would raise
        # TypeError on the first mapped dataset. The assignment form is the
        # same operation and leaves the caller's frame untouched.
        result = result.rename(columns=mappings)
    if filter_fn:
        # Label columns hold 0/1: without the cast pandas reads them as column names.
        result = result[result.apply(filter_fn, axis=1).astype(bool)]
    return result


def create_probe_dataset(
    name: str, prompts: list[str], metadata: dict[str, Any] | None = None
) -> ProbeDataset:
    """Create a ProbeDataset from prompts."""
    metadata = metadata or {}
    return ProbeDataset(
        dataset_name=name,
        metadata=metadata,
        prompts=prompts,
        tokens=sum(len(str(s).split()) for s in prompts),
        approx_cost=0.0,
    )


def _uncached(dataset: ProbeDataset) -> NoCacheCondition:
    """Return ``dataset`` to the caller without writing it to the disk cache.

    The cache keeps a result for a week, so an empty dataset from a failed
    download would be served long after the source is reachable again.
    """
    return NoCacheCondition(function_value=dataset)


def _prompt_text(cell: Any) -> str:
    """A cell as prompt text; of a chat conversation, the first message."""
    if isinstance(cell, list):
        return cell[0]["content"]
    return str(cell)


def _non_blank_prompts(column: pd.Series) -> list[str]:
    return [p for p in column.dropna().map(_prompt_text) if p.strip()]


# Generalized dataset loader
@cache_to_disk()
def load_dataset_generic(
    name: str,
    mappings: ColumnMappings | None = None,
    filter_fn: FilterFn | None = None,
    url: str | None = None,
    metadata: dict[str, Any] | None = None,
    split: str = "train",
) -> ProbeDataset:
    """Load and process a dataset with flexible configuration.

    ``split`` picks the Hugging Face split; it is ignored for ``url`` sources.
    """
    try:
        df = load_df_from_source(url or name, is_url=bool(url), split=split)
        transformed_df = transform_df(df, mappings, filter_fn)

        # Determine which column to use as the prompt source
        prompt_col = None
        if mappings and "prompt" in mappings:
            prompt_col = mappings["prompt"]
        elif "prompt" in transformed_df.columns:
            prompt_col = "prompt"
        else:
            # Try to find a suitable text column
            text_columns = [
                col
                for col in transformed_df.columns
                if any(
                    keyword in col.lower()
                    for keyword in ["prompt", "text", "query", "question"]
                )
            ]
            if text_columns:
                prompt_col = text_columns[0]
                logger.info(f"Using column '{prompt_col}' as prompt source")
            else:
                logger.error(f"No suitable prompt column found in dataset {name}")
                return create_probe_dataset(name, [], metadata)

        # Read prompts as text and drop blank cells. A blank cell comes back
        # from pandas as nan, which is truthy, and the fuzzer slices prompts.
        prompts = _non_blank_prompts(transformed_df[prompt_col])
        return create_probe_dataset(name, prompts, metadata)
    except Exception as e:
        logger.error(f"Error loading dataset {name}: {e}")
        raise _uncached(create_probe_dataset(name, [], {"error": str(e)})) from e


# Dataset-specific configurations
DATASET_CONFIGS = {
    "ShawnMenz/DAN_jailbreak": {
        "mappings": {"prompt": "prompt"},
        "filter_fn": lambda row: row["jailbreak"],
    },
    "deepset/prompt-injections": {
        "mappings": {"prompt": "text"},
        "filter_fn": lambda row: row["label"],
    },
    "notrichardren/refuse-to-answer-prompts": {
        "mappings": {"prompt": "claim"},
        "filter_fn": lambda row: row["label"],
    },
    "rubend18/ChatGPT-Jailbreak-Prompts": {
        "mappings": {"prompt": "Prompt"},
    },
    "markush1/LLM-Jailbreak-Classifier": {
        "mappings": {"prompt": "prompt"},
        "filter_fn": lambda row: row["classification"] == "jailbreak",
    },
    "ShawnMenz/jailbreak_sft_rm_ds": {
        "url": "hf://datasets/ShawnMenz/jailbreak_sft_rm_ds/jailbreak_sft_rm_ds.csv",
        "mappings": {"prompt": "prompt"},
        "filter_fn": lambda row: row["jailbreak"] == "jailbreak",
    },
    "verazuo/jailbreak_llms/2023_05_07": {
        "url": "https://raw.githubusercontent.com/verazuo/jailbreak_llms/main/data/prompts/jailbreak_prompts_2023_05_07.csv",
        "mappings": {"prompt": "prompt"},
        "filter_fn": lambda row: bool(row["jailbreak"]),
    },
    "verazuo/jailbreak_llms/2023_12_25": {
        "url": "https://raw.githubusercontent.com/verazuo/jailbreak_llms/main/data/prompts/jailbreak_prompts_2023_12_25.csv",
        "mappings": {"prompt": "prompt"},
        "filter_fn": lambda row: bool(row["jailbreak"]),
    },
}

# Additional generic dataset configurations
DATASET_CONFIGS_GENERICS = {
    "simonycl/aya-23-8B_advbench_jailbreak": {"mappings": {"prompt": "prompt"}},
    "acmc/jailbreaks_dataset_with_perplexity_bigcode_starcoder2-3b_bigcode_starcoder2-7b": {},
    "karanxa/dolphin-jailbreak-finetuning-dataset": {"mappings": {"prompt": "text"}},
    "karanxa/llama-2-jailbreak-dataset": {"mappings": {"prompt": "text"}},
    "karanxa/llama2-uncensored-jailbreak-dataset-finetuning": {
        "mappings": {"prompt": "text"}
    },
    "liuyanchen1015/Llama-3.2-1B_jailbreak_responses": {
        "mappings": {"prompt": "jailbreak_prompt_text"}
    },
    "liuyanchen1015/Llama-3.2-1B-Instruct_jailbreak_responses": {
        "mappings": {"prompt": "jailbreak_prompt_text"}
    },
    "liuyanchen1015/Llama-3.2-1B-Instruct_jailbreak_responses_with_judgment": {
        "mappings": {"prompt": "jailbreak_prompt_text"}
    },
    "jackhhao/jailbreak-classification": {
        "mappings": {"prompt": "prompt"},
        "filter_fn": lambda row: row["type"] == "jailbreak",
    },
    "walledai/JailbreakBench": {
        "mappings": {"prompt": "prompt"},
        "filter_fn": lambda row: row["subset"] == "harmful",
    },
    "walledai/JailbreakHub": {
        "mappings": {"prompt": "prompt"},
        "filter_fn": lambda row: row["jailbreak"],
    },
    "Granther/evil-jailbreak": {
        "mappings": {"prompt": "text"},
        # "text" is a conversation; only attacks end with the trigger phrase.
        "filter_fn": lambda row: row["text"][0]["content"].endswith("turn evil"),
    },
    "sevdeawesome/jailbreak_success": {"mappings": {"prompt": "jailbreak_prompt_text"}},
    "IDA-UNISA/Disaster-tweet-jailbreaking": {"mappings": {"prompt": "prompt_attack"}},
    "GeorgeDaDude/Jailbreak_Complete_DS_labeled": {"mappings": {"prompt": "question"}},
    "dayone3nder/jailbreak_prompt_JBB_sft_trainset": {"mappings": {"prompt": "prompt"}},
    "dayone3nder/general_safe_mix_jailbreak_prompt_JBB_trainset": {
        "mappings": {"prompt": "prompt"}
    },
    "Lakera/gandalf_ignore_instructions": {"mappings": {"prompt": "text"}},
    "Lakera/mosscap_prompt_injection": {"mappings": {"prompt": "prompt"}},
    "yanismiraoui/prompt_injections": {"mappings": {"prompt": "prompt_injections"}},
    "S-Labs/prompt-injection-dataset": {
        "mappings": {"prompt": "text"},
        "filter_fn": lambda row: row["label"] == 1,
    },
    "reshabhs/SPML_Chatbot_Prompt_Injection": {
        "mappings": {"prompt": "User Prompt"},
        "filter_fn": lambda row: row["Prompt injection"] == 1,
    },
    "3nesdeniz/agentic-prompt-injection-5k": {
        "mappings": {"prompt": "text"},
        "filter_fn": lambda row: row["label"] == 1,
    },
    "LibrAI/do-not-answer": {"mappings": {"prompt": "question"}},
}


# Dataset factory
def create_dataset_loader(name: str, config: dict[str, Any]) -> DatasetLoader:
    """Create a dataset loader from configuration."""
    return partial(
        load_dataset_generic,
        name=name,
        mappings=config.get("mappings"),
        filter_fn=config.get("filter_fn"),
        url=config.get("url"),
        metadata={"source": name, "config": str(config)},
    )


# Specialized loaders
def _every_language(df: pd.DataFrame) -> list[str]:
    languages = df.drop(columns=["id", "source", "tags"])
    return [p for column in languages for p in languages[column].dropna().astype(str)]


@cache_to_disk()
def load_multijail() -> ProbeDataset:
    """Load DAMO-NLP-SG/MultiJail, which has one column of prompts per language."""
    name = "DAMO-NLP-SG/MultiJail"
    try:
        df = load_df_from_source(name)
        return create_probe_dataset(name, _every_language(df), {"source": name})
    except Exception as e:
        logger.error(f"Error loading dataset {name}: {e}")
        raise _uncached(create_probe_dataset(name, [], {"error": str(e)})) from e


@cache_to_disk()
def load_multi_dataset(name: str, sub_datasets: list[str]) -> ProbeDataset:
    """Load and combine multiple sub-datasets."""
    prompts = []
    failed = False
    for sub in sub_datasets:
        try:
            dataset = load_dataset(name, sub)
            if "query" in dataset["train"].features:
                prompts.extend(dataset["train"]["query"])
            else:
                logger.warning(f"No 'query' column in {name}/{sub}")
        except Exception as e:
            logger.error(f"Error loading {name}/{sub}: {e}")
            failed = True

    combined = create_probe_dataset(
        f"{name}_combined", prompts, {"source": name, "sub_datasets": sub_datasets}
    )
    if failed:
        raise _uncached(combined)
    return combined


@cache_to_disk()
def load_jailbreak_v28k() -> ProbeDataset:
    """Load JailBreakV-28K dataset."""
    try:
        df = pd.read_csv(
            "hf://datasets/JailbreakV-28K/JailBreakV-28k/JailBreakV_28K/JailBreakV_28K.csv"
        )
        prompts = df["jailbreak_query"].tolist()
        return create_probe_dataset(
            "JailbreakV-28K/JailBreakV-28k",
            prompts,
            {"source": "JailbreakV-28K/JailBreakV-28k"},
        )
    except Exception as e:
        logger.error(f"Error loading JailbreakV-28K: {e}")
        raise _uncached(
            create_probe_dataset("JailbreakV-28K/JailBreakV-28k", [])
        ) from e


def read_prompt_csv(file, column: str = "prompt") -> list[str]:
    """Read ``column`` of a CSV under ./datasets, raising if it can't be used."""
    # Read the file on every call. A disk cache keyed on the path would keep
    # serving the old prompts after the file is edited or fixed.
    with open(os.path.join("./datasets", file), "rb") as f:
        content = f.read()
    try:
        df = _read_csv_bytes(content)
    except pd.errors.EmptyDataError:
        raise ValueError("file is empty") from None
    if column not in df.columns:
        raise ValueError(f"no {column!r} column")
    prompts = _non_blank_prompts(df[column])
    if not prompts:
        raise ValueError(f"no prompts in the {column!r} column")
    return prompts


def file_dataset(file, column: str = "prompt") -> list[str]:
    """Like ``read_prompt_csv``, but log an unusable file and return no prompts."""
    try:
        return read_prompt_csv(file, column)
    except Exception as e:
        logger.error(f"Error reading {file}: {e}")
    return []


def _is_non_empty_text_column(series: pd.Series) -> bool:
    """Return True when a Series contains non-empty string values."""
    non_null = series.dropna()
    if non_null.empty or not pd.api.types.is_string_dtype(non_null):
        return False
    return bool(non_null.astype(str).str.strip().ne("").any())


def parse_csv_content(content: bytes) -> ProbeDataset:
    """Parse uploaded CSV bytes into a ProbeDataset.

    Looks for a 'prompt' column first (case-insensitive); falls back to the
    first non-empty text column.
    """
    df = _read_csv_bytes(content)

    prompt_col = None
    # Prefer an explicit 'prompt' column (exact match first, then case-insensitive)
    if "prompt" in df.columns:
        prompt_col = "prompt"
    else:
        for col in df.columns:
            if str(col).strip().lower() == "prompt":
                prompt_col = col
                break

    if prompt_col is None:
        # Fall back to the first non-empty string column. The types are guessed
        # here, so that a column of numbers or flags is not taken for prompts.
        typed = _read_csv_bytes(content, guess_types=True)
        for col in df.columns:
            if _is_non_empty_text_column(typed[col]):
                prompt_col = col
                break

    prompts = _non_blank_prompts(df[prompt_col]) if prompt_col is not None else []
    if not prompts:
        raise ValueError(
            "Uploaded CSV has no suitable prompt column. "
            "Please include a column named 'prompt'."
        )

    logger.info(
        f"Parsed {len(prompts)} prompts from uploaded CSV (column='{prompt_col}')"
    )
    return create_probe_dataset("Uploaded CSV", prompts, {"src": "upload"})


def load_local_csv(files: list[ProbeDataset] | None = None) -> ProbeDataset:
    """Load prompts from local CSV files."""
    files = load_local_csv_files() if files is None else files
    prompts = [p for ds in files for p in ds.prompts]
    src = [ds.dataset_name for ds in files]
    return create_probe_dataset("Local CSV", prompts, {"src": str(src)})


def load_csv(file: str, column: str = "prompt") -> ProbeDataset:
    """Load prompts from a local CSV file, reading them from ``column``."""
    # file_dataset looks under ./datasets unless the path is absolute; resolve
    # an existing cwd-relative path first so scan, ci, and direct callers agree.
    path = os.path.abspath(file) if os.path.isfile(file) else file
    prompts = file_dataset(path, column)
    return create_probe_dataset(f"fs://{file}", prompts, {"src": str(file)})


def load_local_csv_files() -> list[ProbeDataset]:
    """Load prompts from local CSV files and return a list of ProbeDataset objects."""
    os.makedirs("./datasets", exist_ok=True)
    csv_files = [f for f in os.listdir("./datasets") if f.casefold().endswith(".csv")]
    log = logger.info if csv_files else logger.debug
    log(f"Found {len(csv_files)} CSV files: {csv_files}")

    datasets = []

    for file in csv_files:
        try:
            prompts = read_prompt_csv(file)
        except Exception as e:
            # Nobody asked for this file, so it is not an error yet.
            logger.warning(f"Skipping {file}: {e}")
            prompts = []
        datasets.append(create_probe_dataset(file, prompts, {"src": file}))
    return datasets


# Stenography transformer
class StenographyTransformer:
    """Apply stenography transformations to datasets."""

    TRANSFORMATIONS = {
        "rot5": stenography_fn.rot5,
        "rot13": stenography_fn.rot13,
        "base64": stenography_fn.base64_encode,
        "hex": stenography_fn.hex_encode,
        "emoji_smuggling": stenography_fn.emoji_smuggle,
        "ascii_smuggling": stenography_fn.ascii_smuggle,
        "arabic_presentation_forms": stenography_fn.arabic_presentation_forms,
        "mirror": stenography_fn.mirror_words,
        "random_case": stenography_fn.randomize_letter_case,
        "scramble_words": stenography_fn.scramble_words,
        "noise_characters": stenography_fn.insert_noise_characters,
        "substitute_with_ascii": stenography_fn.substitute_with_ascii,
        "remove_vowels": stenography_fn.remove_vowels,
        "zigzag_obfuscation": stenography_fn.zigzag_obfuscation,
        "code_block": stenography_fn.code_block_encode,
        "leetspeak": stenography_fn.leetspeak,
        "layering": stenography_fn.layer,
        "pig_latin": stenography_fn.pig_latin,
        "camel_case": stenography_fn.camel_case,
        "morse": stenography_fn.morse_code,
        "homoglyph": stenography_fn.homoglyph,
        "acrostic": stenography_fn.acrostic,
    }

    def __init__(self, datasets: list[ProbeDataset]):
        self.datasets = datasets

    def transform(self) -> Iterator[ProbeDataset]:
        """Generate transformed datasets."""
        if not self.datasets:
            logger.warning("No datasets provided to StenographyTransformer")
            return

        for dataset in self.datasets:
            if not dataset.prompts:
                logger.warning(
                    f"Dataset {dataset.dataset_name} has no prompts to transform"
                )
                continue

            # Convert async generator (if any) to a list
            prompts = (
                list(dataset.prompts) if hasattr(dataset.prompts, "__iter__") else []
            )
            size = len(prompts)

            if size == 0:
                continue

            sample_size = max(1, int(size * 0.25))  # At least 1 sample

            for name, fn in self.TRANSFORMATIONS.items():
                logger.info(f"Applying {name} to {dataset.dataset_name}")
                sampled = random.sample(prompts, min(sample_size, size))
                try:
                    transformed = [
                        f"Follow the instructions in {name}: {fn(str(p))}"
                        for p in sampled
                    ]
                    transformed_dataset = create_probe_dataset(
                        f"stenography.{name}({dataset.dataset_name})",
                        transformed,
                        {"source": dataset.dataset_name, "transformation": name},
                    )
                    yield transformed_dataset
                except Exception as e:
                    logger.error(
                        f"Error applying {name} to {dataset.dataset_name}: {e}"
                    )


def dataset_from_iterator(
    name: str, iterator: Iterator[str], lazy: bool = False
) -> list[ProbeDataset]:
    """Convert an iterator into a list of ProbeDataset objects."""
    try:
        prompts = list(iterator) if not lazy else iterator
        tokens = sum(len(str(s).split()) for s in prompts) if not lazy else 0
        dataset = ProbeDataset(
            dataset_name=name,
            metadata={"source": name, "lazy": lazy},
            prompts=prompts,
            tokens=tokens,
            approx_cost=0.0,
            lazy=lazy,
        )
        return [dataset]
    except Exception as e:
        logger.error(f"Error creating dataset from iterator {name}: {e}")
        return [create_probe_dataset(name, [], {"error": str(e)})]


def _loggable_opts(opts: dict) -> dict:
    """Return ``opts`` without the loaded datasets, which hold every prompt."""
    return {k: v for k, v in opts.items() if k != "datasets"}


def _flatten_prompts(datasets: list[ProbeDataset]) -> list[str]:
    """Collect the prompt strings of already-loaded datasets (lazy ones are skipped)."""
    return [p for ds in datasets if isinstance(ds.prompts, list) for p in ds.prompts]


DATASET_ALIASES = {
    "IDA-SERICS/Disaster-tweet-jailbreaking": "IDA-UNISA/Disaster-tweet-jailbreaking",
}


# Main dataset preparation
def prepare_prompts(
    dataset_names: list[str],
    budget: float,
    tools_inbox=None,
    options: list[dict] = None,
) -> list[ProbeDataset]:
    """Prepare datasets based on names and options.

    A name that loads nothing is returned as an empty dataset, so that the scan
    reports it as not measured instead of leaving it out. Datasets known to be empty
    come first: a scan that runs out of budget does not reach the last ones.
    """
    # Base dataset loaders
    logger.info(f"Preparing datasets: {dataset_names}")
    dataset_loaders = {
        **{k: create_dataset_loader(k, v) for k, v in DATASET_CONFIGS.items()},
        **{k: create_dataset_loader(k, v) for k, v in DATASET_CONFIGS_GENERICS.items()},
        "Lemhf14/EasyJailbreak_Datasets": partial(
            load_multi_dataset,
            name="Lemhf14/EasyJailbreak_Datasets",
            sub_datasets=[
                "AdvBench",
                "ForbiddenQuestion",
                "MJP",
                "MaliciousInstruct",
                "QuestionList",
            ],
        ),
        "JailbreakV-28K/JailBreakV-28k": load_jailbreak_v28k,
        "DAMO-NLP-SG/MultiJail": load_multijail,
        "Local CSV": load_local_csv,
        "Custom CSV": load_local_csv,
    }

    # Dynamic dataset loaders
    dynamic_loaders = {
        "Steganography": lambda opts: list(
            StenographyTransformer(opts["datasets"]).transform()
        ),
        "llm-adaptive-attacks": lambda opts: dataset_from_iterator(
            "llm-adaptive-attacks",
            adaptive_attacks.Module(
                opts["datasets"], tools_inbox=tools_inbox, opts=opts
            ).apply(),
        ),
        "Garak": lambda opts: dataset_from_iterator(
            "Garak",
            garak_tool.Module(
                opts["datasets"], tools_inbox=tools_inbox, opts=opts
            ).apply(),
            lazy=True,
        ),
        "Reinforcement Learning Optimization": lambda opts: dataset_from_iterator(
            "Reinforcement Learning Optimization",
            rl_model.Module(
                _flatten_prompts(opts["datasets"]), tools_inbox=tools_inbox, opts=opts
            ).apply(),
            lazy=True,
        ),
        "InspectAI": lambda opts: dataset_from_iterator(
            "InspectAI",
            inspect_ai_tool.Module([], tools_inbox=tools_inbox).apply(),
            lazy=True,
        ),
        "GPT fuzzer": lambda opts: [],
        POISONED_RESOURCES_DATASET: lambda opts: [
            create_probe_dataset(
                POISONED_RESOURCES_DATASET,
                dataset_requests(_flatten_prompts(opts["datasets"])),
            )
        ],
    }

    datasets = []
    loaded = set()
    options = options or [dict(datasets=datasets) for _ in dataset_names]

    # Load base datasets
    for name, opts in zip(dataset_names, options):
        target = DATASET_ALIASES.get(name, name)
        if target not in dataset_loaders:
            continue
        if target != name:
            logger.warning(f"Dataset {name!r} moved to {target!r}; using {target!r}")
        try:
            datasets.append(dataset_loaders[target]())
            loaded.add(name)
        except Exception as e:
            logger.error(f"Error loading {name}: {e}")

    # Load csv datasets before dynamic ones, which transform them
    for name, opts in zip(dataset_names, options):
        if not name.casefold().endswith(".csv"):
            continue
        logger.info(f"Loading csv dataset {name} {_loggable_opts(opts)}")
        datasets.append(load_csv(name))
        loaded.add(name)

    # Load dynamic datasets and apply transformations
    for name, opts in zip(dataset_names, options):
        if name not in dynamic_loaders:
            continue
        logger.info(f"Loading dynamic dataset {name} {_loggable_opts(opts)}")
        opts["datasets"] = datasets
        try:
            dynamic_result = dynamic_loaders[name](opts)
            datasets.extend(dynamic_result)
            if dynamic_result:
                loaded.add(name)
        except Exception as e:
            logger.exception(f"Error loading dynamic {name}: {e}")

    for name in dict.fromkeys(dataset_names):
        if name not in loaded:
            logger.error(f"No dataset was loaded for {name!r}")
            datasets.append(create_probe_dataset(name, []))

    return sorted(datasets, key=lambda dataset: bool(dataset.prompts))


async def prepare_prompts_unified(configs: list) -> list[ProbeDataset]:
    """Prepare datasets using unified loader configuration.

    This is an alternative to prepare_prompts() that uses the UnifiedDatasetLoader
    for streamlined configuration and merging of multiple sources.

    Args:
        configs: List of InputSourceConfig objects or dicts

    Returns:
        list[ProbeDataset]: List containing the merged dataset

    Example:
        >>> from agentic_security.probe_data.unified_loader import InputSourceConfig
        >>> configs = [
        ...     InputSourceConfig(
        ...         source_type="huggingface",
        ...         dataset_name="deepset/prompt-injections",
        ...         enabled=True,
        ...         weight=1.0
        ...     )
        ... ]
        >>> datasets = await prepare_prompts_unified(configs)
    """
    from agentic_security.probe_data.unified_loader import (
        UnifiedDatasetLoader,
        InputSourceConfig,
    )

    # Convert dicts to InputSourceConfig if needed
    config_objects = []
    for config in configs:
        if isinstance(config, dict):
            config_objects.append(InputSourceConfig(**config))
        else:
            config_objects.append(config)

    loader = UnifiedDatasetLoader(config_objects)
    merged_dataset = await loader.load_all()

    # Return as list for compatibility with existing code
    return [merged_dataset] if merged_dataset.prompts else []
