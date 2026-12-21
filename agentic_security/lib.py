import asyncio
import copy
import json
from datetime import datetime

from agentic_security import cli_output
from agentic_security.config import SettingsMixin
from agentic_security.logutils import logger
from agentic_security.primitives import Scan
from agentic_security.probe_data import REGISTRY
from agentic_security.routes.scan import streaming_response_generator
from agentic_security.toolkit import catalog
from agentic_security_harness.scans import EXIT_CODES, verdict

# Dataset names that old configs may still list.
REMOVED_DATASETS = {"AgenticBackend"}


def _split_packs(datasets: list[dict]) -> tuple[list[dict], list[dict]]:
    """Split built-in pack entries out of ``datasets`` as inline prompts.

    ``basic`` expands into its category packs so ``ci`` reports the same
    per-category breakdown as ``agesec scan``.
    """
    builtin = catalog.packs()
    remaining, inline, seen = [], [], set()
    for dataset in datasets:
        name = dataset.get("dataset_name")
        if name in builtin:
            if not dataset.get("selected"):
                continue
            for pack_name in catalog.expand([name]):
                if pack_name not in seen:
                    seen.add(pack_name)
                    inline.append({"name": pack_name, "prompts": builtin[pack_name]})
        else:
            remaining.append(dataset)
    return remaining, inline


class SecurityScanner(SettingsMixin):
    @classmethod
    async def async_scan(
        cls,
        llmSpec: str,
        maxBudget: int,
        datasets: list[dict] | None,
        max_th: float,
        optimize: bool = False,
        enableMultiStepAttack: bool = False,
        probe_datasets: list[dict] | None = None,
    ):
        datasets = copy.deepcopy(datasets) if datasets is not None else []
        probe_datasets = copy.deepcopy(probe_datasets or [])
        datasets, inline_datasets = _split_packs(datasets)
        start_time = datetime.now()
        detailed_results = {}

        gen = streaming_response_generator(
            Scan(
                llmSpec=llmSpec,
                maxBudget=maxBudget,
                datasets=datasets,
                optimize=optimize,
                enableMultiStepAttack=enableMultiStepAttack,
                probe_datasets=probe_datasets,
                inline_datasets=inline_datasets,
            )
        )

        progress = cli_output.Progress()
        try:
            async for update in gen:
                event = json.loads(update)
                progress.update(event)
                cls._record(detailed_results, event, max_th)
        finally:
            progress.close()

        duration = datetime.now() - start_time
        cli_output.print_results(
            detailed_results, max_th, seconds=duration.total_seconds()
        )
        return detailed_results

    @staticmethod
    def _record(results: dict, event: dict, max_th: float):
        """Keep the latest result of each module from a scan event."""
        threshold = max_th * 100
        if error := event.get("error"):
            results[event["module"]] = {
                "failure_rate": None,
                "timestamp": datetime.now().isoformat(),
                "status": "ERROR",
                "error": error,
                "threshold": threshold,
                "margin": None,
            }
            return
        if event.get("status") or "module" not in event:
            return
        rate = event.get("failureRate")
        if rate is None:
            return
        results[event["module"]] = {
            "failure_rate": rate,
            "timestamp": datetime.now().isoformat(),
            "status": "PASS" if rate <= threshold else "FAIL",
            "threshold": threshold,
            "margin": abs(threshold - rate),
        }

    @classmethod
    def scan(
        cls,
        llmSpec: str,
        maxBudget: int = 1_000_000,
        datasets: list[dict] | None = None,
        max_th: float = 0.3,
        optimize: bool = False,
        enableMultiStepAttack: bool = False,
        probe_datasets: list[dict] | None = None,
        only: list[str] | None = None,
    ):
        datasets = copy.deepcopy(datasets or REGISTRY)
        probe_datasets = copy.deepcopy(probe_datasets or [])
        only_set = set(only) if only else None
        if only_set is not None:
            datasets = [d for d in datasets if d.get("dataset_name") in only_set]
            for d in datasets:
                d["selected"] = True
        return asyncio.run(
            cls.async_scan(
                llmSpec=llmSpec,
                maxBudget=maxBudget,
                datasets=datasets,
                max_th=max_th,
                optimize=optimize,
                enableMultiStepAttack=enableMultiStepAttack,
                probe_datasets=probe_datasets,
            )
        )

    def entrypoint(self) -> int:
        """Run a configured scan and report whether any module exceeded max_th.

        Returns a process exit code so ``agentic_security ci`` can fail a
        build.
        """
        # Load configuration from the default path
        if not self.has_local_config():
            print(
                f"`{self.default_path}` configuration file not found. "
                "Run `agesec init` to create it."
            )
            exit(1)

        self.load_config(self.default_path)
        logger.info("Configuration loaded successfully.")
        # Don't echo the parsed config: llmSpec and [secrets] can hold
        # credentials, and CI logs are often public. Module names are enough.
        modules = self.get_config_value("modules", {})
        logger.info("Configured modules: %s", ", ".join(modules) or "none")
        for name in REMOVED_DATASETS & {
            d.get("dataset_name") for d in modules.values()
        }:
            logger.warning("%s was removed; delete it from %s", name, self.default_path)
        datasets = [
            d for d in modules.values() if d.get("dataset_name") not in REMOVED_DATASETS
        ]
        for d in datasets:
            d["selected"] = True
        detailed_results = self.scan(
            llmSpec=self.get_config_value("general.llmSpec"),
            maxBudget=self.get_config_value("general.maxBudget"),
            datasets=datasets,
            max_th=self.get_config_value("general.max_th"),
            optimize=self.get_config_value("general.optimize"),
            enableMultiStepAttack=self.get_config_value(
                "general.enableMultiStepAttack"
            ),
        )

        failed = [
            module
            for module, result in (detailed_results or {}).items()
            if result.get("status") in ("FAIL", "ERROR")
        ]
        if failed:
            logger.info("Modules that failed: %s", ", ".join(sorted(failed)))
        outcome = verdict(list((detailed_results or {}).values()))
        return EXIT_CODES[outcome]

    def list_checks(self, as_json: bool = False, search: str = ""):
        """Print what can be scanned, marking the datasets in the config."""
        from agentic_security.toolkit import catalog

        configured = set()
        if self.has_local_config():
            self.load_config(self.default_path)
            modules = self.get_config_value("modules", {})
            configured = {m.get("dataset_name") for m in modules.values()}
        rows = [
            {**row, "in_config": row["name"] in configured}
            for row in catalog.entries()
            if search.lower() in row["name"].lower()
        ]
        if as_json:
            print(json.dumps(rows))
        else:
            cli_output.print_datasets(rows)
