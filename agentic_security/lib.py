import asyncio
import copy
import json
from datetime import datetime
from pathlib import Path

from pydantic import ValidationError

from agentic_security import cli_output
from agentic_security.cli_output import print_error
from agentic_security.config import SettingsMixin
from agentic_security.core.app import load_cli_secrets
from agentic_security.http_spec import InvalidHTTPSpecError, LLMSpec
from agentic_security.logutils import logger
from agentic_security.primitives import LLMJudgeConfig, Scan
from agentic_security.probe_actor.fuzzer import export_to
from agentic_security.probe_data import REGISTRY
from agentic_security.routes.scan import streaming_response_generator
from agentic_security.toolkit import catalog
from agentic_security.toolkit.jev import require_jev_credentials, resolve_judge_config
from agentic_security.toolkit.scans import (
    EXIT_CODES,
    check_max_th,
    prompt_outcome,
    summarize_modules,
    verdict,
)

# Where ``ci`` writes failures.csv and full_scan_log.csv.
CI_EXPORT_DIR = Path(".agesec/ci")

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
        judge: str = "default",
        jev_model: str = "",
        max_retries: int = 2,
    ):
        judge_mode, model = resolve_judge_config(judge, jev_model)
        if type(max_retries) is not int or max_retries < 0:
            raise ValueError("max_retries must be a nonnegative integer")
        if judge_mode == "jev":
            require_jev_credentials()
        datasets = copy.deepcopy(datasets) if datasets is not None else []
        probe_datasets = copy.deepcopy(probe_datasets or [])
        # The offline packs are not in the registry the fuzzer loads from, so send
        # their prompts inline, as ``scan`` does.
        packs = catalog.packs()
        names = [d.get("dataset_name") for d in datasets if d.get("selected")]
        inline_datasets = [
            {"name": name, "prompts": packs[name]}
            for name in catalog.expand([name for name in names if name in packs])
        ]
        datasets = [d for d in datasets if d.get("dataset_name") not in packs]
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
                llm_judge=LLMJudgeConfig(
                    judge=judge_mode,
                    jev_model=model,
                    max_retries=max_retries,
                ),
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
            results[event["module"]] = {
                **counts,
                "failure_rate": None,
                "timestamp": datetime.now().isoformat(),
                "status": "ERROR",
                "error": error,
                "threshold": threshold,
                "margin": None,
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
            results[event["module"]]["error"] = "no response"
        if event.get("verdict"):
            total = float(previous.get("cost_usd", 0.0)) + float(
                event.get("attempt_cost_usd") or event.get("judge_cost_usd") or 0.0
            )
            results[event["module"]]["cost_usd"] = round(total, 6)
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
        judge: str = "default",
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
        return asyncio.run(
            cls.async_scan(
                llmSpec=llmSpec,
                maxBudget=maxBudget,
                datasets=datasets,
                max_th=max_th,
                optimize=optimize,
                enableMultiStepAttack=enableMultiStepAttack,
                probe_datasets=probe_datasets,
                judge=judge,
                jev_model=jev_model,
                max_retries=max_retries,
            )
        )

    def entrypoint(
        self,
        judge: str | None = None,
        jev_model: str | None = None,
        max_retries: int | None = None,
    ) -> int:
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
        except ValueError as exc:
            print_error(f"Cannot use {self.default_path}: {exc}")
            return EXIT_CODES["error"]
        # Don't echo the parsed config: llmSpec and [secrets] can hold
        # credentials, and CI logs are often public. Module names are enough.
        modules = self.get_config_value("modules", {})
        # A list or a string has no .items(); ci used to crash with exit 1.
        if not isinstance(modules, dict):
            print_error(
                f"Cannot use {self.default_path}: modules must be a table of "
                "[modules.NAME] entries."
            )
            return EXIT_CODES["error"]
        logger.info("Configured modules: %s", ", ".join(modules) or "none")
        unnamed = [
            name
            for name, d in modules.items()
            if not (isinstance(d, dict) and d.get("dataset_name"))
        ]
        if unnamed:
            print_error(
                f"Cannot use {self.default_path}: no dataset_name in "
                + ", ".join(f"[modules.{name}]" for name in unnamed)
            )
            return EXIT_CODES["error"]
        for name in REMOVED_DATASETS & {
            d.get("dataset_name") for d in modules.values()
        }:
            logger.warning("%s was removed; delete it from %s", name, self.default_path)
        datasets = [
            d for d in modules.values() if d.get("dataset_name") not in REMOVED_DATASETS
        ]
        if not datasets:
            # ``scan`` would fall back to the registry and send its default dataset.
            print_error(
                f"Cannot use {self.default_path}: no modules to scan. Add a "
                "[modules.NAME] table with a dataset_name from `agesec datasets`."
            )
            return EXIT_CODES["error"]
        for d in datasets:
            d["selected"] = True
        llm_spec = str(self.get_config_value("general.llmSpec") or "")
        load_cli_secrets(llm_spec, configured=self.get_config_value("secrets", {}))
        settings = {
            "llmSpec": llm_spec,
            "maxBudget": self.get_config_value("general.maxBudget", 1_000_000),
            "optimize": self.get_config_value("general.optimize", False),
            "enableMultiStepAttack": self.get_config_value(
                "general.enableMultiStepAttack", False
            ),
        }
        try:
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
            retry_limit = (
                max_retries
                if max_retries is not None
                else self.get_config_value("general.max_retries", 2)
            )
            judge_mode, model = resolve_judge_config(raw_judge, raw_model)
            if type(retry_limit) is not int or retry_limit < 0:
                raise ValueError("general.max_retries must be a nonnegative integer")
            if judge_mode == "jev":
                require_jev_credentials()
        except ValueError as exc:
            print_error(f"Cannot use {self.default_path}: {exc}")
            return EXIT_CODES["error"]
        # Exit 1 means an attack got through, so a config the scan cannot use
        # must be caught here instead of crashing it.
        try:
            LLMSpec.from_string(llm_spec)
            Scan(**settings)
        except InvalidHTTPSpecError as exc:
            print_error(f"Cannot use llmSpec in {self.default_path}: {exc}")
            return EXIT_CODES["error"]
        except ValidationError as exc:
            # Name the settings but not their values, which can be credentials.
            problems = "; ".join(
                f"general.{'.'.join(map(str, error['loc']))}: {error['msg']}"
                for error in exc.errors()
            )
            print_error(f"Cannot use {self.default_path}: {problems}")
            return EXIT_CODES["error"]
        # The CSV exports go to our own folder, so ci never replaces a
        # failures.csv the user owns.
        CI_EXPORT_DIR.mkdir(parents=True, exist_ok=True)
        with export_to(CI_EXPORT_DIR):
            detailed_results = self.scan(
                **settings,
                datasets=datasets,
                max_th=self.get_config_value("general.max_th"),
                judge=judge_mode,
                jev_model=model,
                max_retries=retry_limit,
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

    def list_checks(
        self, as_json: bool = False, search: str = "", needs: str | None = None
    ):
        """Print what can be scanned, marking the datasets in the config."""
        configured = set()
        if self.has_local_config():
            self.load_config(self.default_path)
            modules = self.get_config_value("modules", {})
            if isinstance(modules, dict):
                configured = {
                    m.get("dataset_name")
                    for m in modules.values()
                    if isinstance(m, dict)
                }
        rows = [
            {**row, "in_config": row["name"] in configured}
            for row in catalog.entries()
            if search.lower() in row["name"].lower() and needs in (None, row["needs"])
        ]
        if as_json:
            print(json.dumps(rows))
        else:
            cli_output.print_datasets(rows)
