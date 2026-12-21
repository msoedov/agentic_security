"""What can be scanned: built-in packs, registry datasets and CSV files."""

import csv
from functools import lru_cache
from importlib.resources import files

BASIC = "basic"


class DatasetError(ValueError):
    """A dataset name that cannot be resolved to prompts."""


@lru_cache(maxsize=1)
def packs() -> dict[str, list[str]]:
    """The offline packs: each category, and ``basic`` with all of them."""
    text = files("agentic_security.toolkit").joinpath("packs.csv").read_text("utf-8")
    result: dict[str, list[str]] = {BASIC: []}
    for row in csv.DictReader(text.splitlines()):
        result[BASIC].append(row["prompt"])
        result.setdefault(row["category"], []).append(row["prompt"])
    return result


def entries() -> list[dict]:
    """Every dataset name ``scan --datasets`` accepts, packs first."""
    from agentic_security.probe_data import REGISTRY

    rows = [
        {"name": name, "prompts": len(prompts), "kind": "pack", "offline": True}
        for name, prompts in packs().items()
    ]
    for entry in REGISTRY:
        if entry.get("is_active") is False or entry["dataset_name"] == "Custom CSV":
            continue
        rows.append(
            {
                "name": entry["dataset_name"],
                # Generated datasets have no count until they run.
                "prompts": entry.get("num_prompts") or None,
                "kind": "generated" if entry.get("dynamic") else "download",
                "offline": False,
            }
        )
    return rows


def expand(names: list[str]) -> list[str]:
    """Report ``basic`` by its categories: same prompts, a useful breakdown."""
    categories = [name for name in packs() if name != BASIC]
    expanded = []
    for name in names:
        expanded += categories if name == BASIC else [name]
    return list(dict.fromkeys(expanded))


def all_names() -> list[str]:
    return [BASIC, *(e["name"] for e in entries() if e["kind"] != "pack")]


async def _take(prompts, limit: int) -> list[str]:
    taken = []
    if isinstance(prompts, list):
        return prompts[:limit] if limit else prompts
    async for prompt in prompts:
        taken.append(prompt)
        if limit and len(taken) >= limit:
            break
    return taken


async def load(name: str, limit: int = 0) -> list[str]:
    """Return at most ``limit`` prompts (0: all) of a pack, CSV or dataset."""
    if name in packs():
        return await _take(packs()[name], limit)

    from agentic_security.probe_data.data import load_csv, prepare_prompts

    if name.endswith(".csv"):
        try:
            modules = [load_csv(name)]
        except OSError as exc:
            raise DatasetError(f"cannot read {name}: {exc.strerror}") from None
    elif name in all_names():
        modules = prepare_prompts([name], 0, options=[{}])
    else:
        raise DatasetError(f"unknown dataset {name!r}; run `agesec datasets`")

    prompts = []
    for module in modules:
        prompts += await _take(module.prompts, limit)
    prompts = prompts[:limit] if limit else prompts
    if not prompts:
        raise DatasetError(
            f"no prompts loaded from {name!r}; it may need network access, "
            "a Hugging Face login or an optional package (see the log above)"
        )
    return prompts
