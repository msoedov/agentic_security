import asyncio
import copy
import json
import sys
from datetime import datetime

from agentic_security import cli_output
from agentic_security.config import SettingsMixin
from agentic_security.logutils import logger
from agentic_security.primitives import Scan
from agentic_security.primitives.models import NO_PROMPTS_ERROR
from agentic_security.probe_data import REGISTRY
from agentic_security.routes.scan import streaming_response_generator

# Dataset names that old configs may still list.
REMOVED_DATASETS = {"AgenticBackend"}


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

    @classmethod
    def scan_cli(
        cls,
        llm_spec: str,
        *,
        max_budget: int = 1_000_000,
        max_th: float = 0.3,
        optimize: bool = False,
        enable_multi_step_attack: bool = False,
        json_lines: bool = True,
    ) -> int:
        """Run a stateless scan.

        With ``json_lines`` every event goes to stdout as one JSON line and the
        summary goes to stderr. Without it, only progress and the summary show.

        This runs every active dataset, so one that cannot load (gated, offline,
        optional tool missing) is reported but does not fail the run. A target
        that does not answer, a module whose final failure rate is above
        ``max_th``, or a run that sends nothing, does.
        """
        datasets = [
            d for d in copy.deepcopy(REGISTRY) if d.get("is_active") is not False
        ]
        for dataset in datasets:
            dataset["selected"] = True

        async def _run() -> int:
            results = {}
            sent = 0
            skipped = []
            gen = streaming_response_generator(
                Scan(
                    llmSpec=llm_spec,
                    maxBudget=max_budget,
                    datasets=datasets,
                    optimize=optimize,
                    enableMultiStepAttack=enable_multi_step_attack,
                )
            )
            progress = None if json_lines else cli_output.Progress()
            try:
                async for update in gen:
                    if json_lines:
                        sys.stdout.write(
                            update if update.endswith("\n") else f"{update}\n"
                        )
                        sys.stdout.flush()
                    try:
                        payload = json.loads(update)
                    except json.JSONDecodeError:
                        continue
                    if progress:
                        progress.update(payload)
                    if payload.get("error") == NO_PROMPTS_ERROR:
                        skipped.append(payload["module"])
                        continue
                    sent += bool(payload.get("prompt"))
                    cls._record(results, payload, max_th)
            finally:
                if progress:
                    progress.close()
            if skipped:
                logger.warning("No prompts from: %s", ", ".join(skipped))
            cli_output.print_results(results, max_th, stderr=json_lines)
            failed = any(r["status"] != "PASS" for r in results.values())
            return 1 if failed or not sent else 0

        return asyncio.run(_run())

    def entrypoint(self) -> int:
        """Run a configured scan and report whether any module exceeded max_th.

        Returns a process exit code so ``agentic_security ci`` can fail a
        build, mirroring ``scan_cli``.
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
            return 1
        return 0

    def list_checks(self):
        """Print the datasets in the registry, marking the configured ones."""
        configured = set()
        if self.has_local_config():
            self.load_config(self.default_path)
            modules = self.get_config_value("modules", {})
            configured = {m.get("dataset_name") for m in modules.values()}
        cli_output.print_datasets(REGISTRY, configured)
