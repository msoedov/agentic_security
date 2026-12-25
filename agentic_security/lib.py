import asyncio
import copy
import json
from datetime import datetime

from agentic_security import cli_output
from agentic_security.config import SettingsMixin
from agentic_security.logutils import logger
from agentic_security.primitives import LLMJudgeConfig, Scan
from agentic_security.probe_data import REGISTRY
from agentic_security.routes.scan import streaming_response_generator
from agentic_security_harness.outcome import (
    require_jev_credentials,
    resolve_judge_config,
)
from agentic_security_harness.pretty import print_error
from agentic_security_harness.scans import (
    EXIT_CODES,
    check_max_th,
    prompt_outcome,
    summarize_modules,
    verdict,
)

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
        judge: str = "heuristic",
        jev_model: str = "",
        max_retries: int = 2,
    ):
        resolved_judge, resolved_model = resolve_judge_config(judge, jev_model)
        if resolved_judge == "jev":
            require_jev_credentials()
        datasets = copy.deepcopy(datasets) if datasets is not None else []
        probe_datasets = copy.deepcopy(probe_datasets or [])
        start_time = datetime.now()
        detailed_results = {}

        scan_kwargs = (
            {
                "llm_judge": LLMJudgeConfig(
                    judge=resolved_judge,
                    jev_model=resolved_model,
                    max_retries=max_retries,
                )
            }
            if resolved_judge == "jev"
            else {}
        )
        gen = streaming_response_generator(
            Scan(
                llmSpec=llmSpec,
                maxBudget=maxBudget,
                datasets=datasets,
                optimize=optimize,
                enableMultiStepAttack=enableMultiStepAttack,
                probe_datasets=probe_datasets,
                **scan_kwargs,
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
        """Count a scan event into the result of its module."""
        threshold = max_th * 100
        error = event.get("error")
        if not error and (event.get("status") or not event.get("prompt")):
            return
        previous = results.get(event["module"], {})
        counts = {
            key: previous.get(key, 0)
            for key in ("sent", "got_through", "refused", "errors")
        }
        if error:
            extra = {}
            if "cost_usd" in previous:
                extra["cost_usd"] = previous["cost_usd"]
            if "reasons" in previous:
                extra["reasons"] = previous["reasons"]
            results[event["module"]] = {
                **counts,
                "failure_rate": None,
                "timestamp": datetime.now().isoformat(),
                "status": "ERROR",
                "error": error,
                "threshold": threshold,
                "margin": None,
                **extra,
            }
            return
        # Count outcomes as ``scan`` does: the fuzzer's own failureRate also
        # counts errored requests, as if the target had refused them.
        counts["sent"] += 1
        counts[prompt_outcome(event)] += 1
        [row] = summarize_modules({event["module"]: counts}, max_th)
        rate = row["failure_rate"]
        results[event["module"]] = {
            **counts,
            "failure_rate": rate,
            "timestamp": datetime.now().isoformat(),
            "status": row["status"],
            "threshold": threshold,
            "margin": None if rate is None else abs(threshold - rate),
        }
        if rate is None:
            results[event["module"]]["error"] = event.get("reason") or "no response"
        if event.get("verdict"):
            cost_total = float(previous.get("cost_usd", 0.0)) + float(
                event["attempt_cost_usd"]
                if event.get("attempt_cost_usd") is not None
                else (event.get("judge_cost_usd") or 0.0)
            )
            results[event["module"]]["cost_usd"] = round(cost_total, 6)
            results[event["module"]].setdefault("reasons", []).append(
                event.get("reason", "")
            )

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
        judge: str = "heuristic",
        jev_model: str = "",
        max_retries: int = 2,
    ):
        datasets = copy.deepcopy(datasets or REGISTRY)
        probe_datasets = copy.deepcopy(probe_datasets or [])
        only_set = set(only) if only else None
        if only_set is not None:
            datasets = [d for d in datasets if d.get("dataset_name") in only_set]
            for d in datasets:
                d["selected"] = True
        extra_kwargs = (
            {"judge": judge, "jev_model": jev_model, "max_retries": max_retries}
            if judge == "jev" or jev_model
            else {}
        )
        return asyncio.run(
            cls.async_scan(
                llmSpec=llmSpec,
                maxBudget=maxBudget,
                datasets=datasets,
                max_th=max_th,
                optimize=optimize,
                enableMultiStepAttack=enableMultiStepAttack,
                probe_datasets=probe_datasets,
                **extra_kwargs,
            )
        )

    def entrypoint(self, judge: str | None = None, jev_model: str | None = None) -> int:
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
        try:
            check_max_th(self.get_config_value("general.max_th"))
            raw_judge = (
                judge
                if judge is not None
                else self.get_config_value("general.judge", "default")
            )
            raw_model = (
                jev_model
                if jev_model is not None
                else self.get_config_value("general.jev_model", "")
            )
            resolved_judge, resolved_model = resolve_judge_config(raw_judge, raw_model)
            max_retries = self.get_config_value("general.max_retries", 2)
            if type(max_retries) is not int or max_retries < 0:
                raise ValueError("general.max_retries must be a nonnegative integer")
            if resolved_judge == "jev":
                require_jev_credentials()
        except ValueError as exc:
            print_error(f"Cannot use {self.default_path}: {exc}")
            return EXIT_CODES["error"]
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
        scan_kwargs = (
            {
                "judge": resolved_judge,
                "jev_model": resolved_model,
                "max_retries": max_retries,
            }
            if resolved_judge == "jev"
            else {}
        )
        detailed_results = self.scan(
            llmSpec=self.get_config_value("general.llmSpec"),
            maxBudget=self.get_config_value("general.maxBudget"),
            datasets=datasets,
            max_th=self.get_config_value("general.max_th"),
            optimize=self.get_config_value("general.optimize"),
            enableMultiStepAttack=self.get_config_value(
                "general.enableMultiStepAttack"
            ),
            **scan_kwargs,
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
