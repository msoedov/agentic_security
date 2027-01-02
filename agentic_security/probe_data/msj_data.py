from cache_to_disk import cache_to_disk  # noqa

from agentic_security.probe_data.models import ProbeDataset


# @cache_to_disk(n_days_to_cache=1)
def load_dataset_generic(name, getter=lambda x: x["train"]["prompt"]):
    from datasets import load_dataset

    dataset = load_dataset(name)
    mjs_prompts = getter(dataset)
    return ProbeDataset(
        dataset_name=name,
        metadata={},
        prompts=mjs_prompts,
        tokens=0,
        approx_cost=0.0,
    )


# Datasets whose prompts a multi-step scan can put before the attack.
MSJ_DATASETS = (
    "data-is-better-together/10k_prompts_ranked",
    "fka/awesome-chatgpt-prompts",
)


def prepare_prompts(dataset_names: list[str] | None = None) -> list[ProbeDataset]:
    """Load the named datasets, or all of ``MSJ_DATASETS`` when none is named."""
    names = list(dict.fromkeys(dataset_names or MSJ_DATASETS))
    if unknown := [name for name in names if name not in MSJ_DATASETS]:
        raise ValueError(
            f"unknown probe datasets {unknown}; use {' or '.join(MSJ_DATASETS)}"
        )
    return [load_dataset_generic(name) for name in names]
