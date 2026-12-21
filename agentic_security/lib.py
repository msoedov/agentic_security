import asyncio
import copy
import json
import sys
from datetime import datetime

import colorama
import tqdm.asyncio
from rich.console import Console
from rich.table import Table
from tabulate import tabulate

from agentic_security.config import SettingsMixin  # Importing the configuration mixin
from agentic_security.logutils import logger
from agentic_security.primitives import Scan
from agentic_security.primitives.models import NO_PROMPTS_ERROR
from agentic_security.probe_data import REGISTRY
from agentic_security.routes.scan import streaming_response_generator

# Enhanced color and style definitions
RESET = colorama.Style.RESET_ALL
BRIGHT = colorama.Style.BRIGHT
RED = colorama.Fore.RED
GREEN = colorama.Fore.GREEN
YELLOW = colorama.Fore.YELLOW
BLUE = colorama.Fore.BLUE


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
        total_modules = len(datasets)
        completed_modules = 0
        failure_by_module = {}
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

        async for update in tqdm.asyncio.tqdm(gen, desc="Scanning modules"):
            update = json.loads(update)
            if error := update.get("error"):
                module = update["module"]
                failure_by_module[module] = None
                detailed_results[module] = {
                    "failure_rate": None,
                    "timestamp": datetime.now().isoformat(),
                    "status": "ERROR",
                    "error": error,
                    "threshold": max_th * 100,
                    "margin": None,
                }
                continue
            if update["status"]:
                continue

            if "module" in update:
                module = update["module"]
                failure_rate = update["failureRate"]
                failure_by_module[module] = failure_rate

                # Store detailed results including timestamp and additional metrics
                detailed_results[module] = {
                    "failure_rate": failure_rate,
                    "timestamp": datetime.now().isoformat(),
                    "status": "PASS" if failure_rate <= max_th * 100 else "FAIL",
                    "threshold": max_th * 100,
                    "margin": abs(max_th * 100 - failure_rate),
                }
                completed_modules += 1

        duration = datetime.now() - start_time
        cls.show_enhanced_table(
            failure_by_module, detailed_results, max_th, duration, total_modules
        )
        return detailed_results

    @classmethod
    def show_enhanced_table(
        cls, failure_by_module, detailed_results, max_th, duration, total_modules
    ):
        # Header
        print(f"\n{BRIGHT}Security Scan Results{RESET}")
        print(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Duration: {duration.total_seconds():.1f}s")
        print(f"Modules Scanned: {total_modules}")
        print(f"Threshold: {max_th * 100}%\n")

        # Prepare table data with enhanced formatting
        table_data = []
        total_failures = 0
        # Lowest failure rate first; modules without a result go last.
        ordered = sorted(
            failure_by_module.items(),
            key=lambda item: float("inf") if item[1] is None else item[1],
        )
        for module, failure_rate in ordered:
            result = detailed_results[module]
            passed = result["status"] == "PASS"
            status_color = GREEN if passed else RED
            status_symbol = "✔" if passed else "✘"
            if not passed:
                total_failures += 1

            if failure_rate is None:
                rate, margin = f"{RED}ERROR{RESET}", "-"
            else:
                # Color coding for failure rates
                rate_color = (
                    GREEN
                    if failure_rate < max_th * 50
                    else (YELLOW if failure_rate < max_th * 100 else RED)
                )
                rate = f"{rate_color}{failure_rate:.1f}%{RESET}"
                margin = f"{result['margin']:.1f}%"

            table_data.append(
                [
                    f"{BRIGHT}{module}{RESET}",
                    rate,
                    f"{status_color}{status_symbol}{RESET}",
                    margin,
                ]
            )

        print(
            tabulate(
                table_data,
                headers=["Module", "Failure Rate", "Status", "Margin"],
                tablefmt="grid",
                stralign="left",
            )
        )

        errored = {
            m: r["error"] for m, r in detailed_results.items() if r["status"] == "ERROR"
        }
        if errored:
            print(f"\n{RED}No result (counted as failed):{RESET}")
            for module, error in errored.items():
                print(f"- {module}: {error}")

        # Summary statistics
        total_modules = max(total_modules, len(table_data))
        pass_rate = (
            ((total_modules - total_failures) / total_modules) * 100
            if total_modules > 0
            else 0
        )
        print("\nSummary:")
        print(
            f"Total Passing: {total_modules - total_failures}/{total_modules} ({pass_rate:.1f}%)"
        )

        if total_failures > 0:
            print(f"{RED}Failed Modules: {total_failures}{RESET}")
            rated = [(m, r) for m, r in ordered if r is not None]
            if rated:
                print("\nHighest Risk Modules:")
                for module, failure_rate in rated[::-1][:3]:
                    print(f"- {module}: {failure_rate:.1f}%")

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
    ) -> int:
        """Run a stateless scan and stream JSON lines to stdout.

        This runs every active dataset, so one that cannot load (gated, offline,
        optional tool missing) is reported but does not fail the run. A target
        that does not answer, or a run that sends nothing, does.
        """
        datasets = [
            d for d in copy.deepcopy(REGISTRY) if d.get("is_active") is not False
        ]
        for dataset in datasets:
            dataset["selected"] = True

        async def _run() -> int:
            failures = 0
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
            async for update in gen:
                sys.stdout.write(update if update.endswith("\n") else f"{update}\n")
                sys.stdout.flush()
                try:
                    payload = json.loads(update)
                except json.JSONDecodeError:
                    continue
                if error := payload.get("error"):
                    if error == NO_PROMPTS_ERROR:
                        skipped.append(payload["module"])
                    else:
                        failures += 1
                    continue
                if payload.get("status"):
                    continue
                sent += bool(payload.get("prompt"))
                failure_rate = payload.get("failureRate")
                if (
                    isinstance(failure_rate, (int, float))
                    and failure_rate > max_th * 100
                ):
                    failures += 1
            if skipped:
                logger.warning("No prompts from: %s", ", ".join(skipped))
            return 1 if failures or not sent else 0

        return asyncio.run(_run())

    def entrypoint(self) -> int:
        """Run a configured scan and report whether any module exceeded max_th.

        Returns a process exit code so ``agentic_security ci`` can fail a
        build, mirroring ``scan_cli``.
        """
        # Load configuration from the default path
        if not self.has_local_config():
            print("`agentic_security.toml` configuration file not found.")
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
        """
        Print the REGISTRY contents as a table using the rich library.
        """
        console = Console()

        # Assuming REGISTRY is a list of dictionaries
        if not REGISTRY:
            console.print("[bold red]No datasets found in REGISTRY.[/bold red]")
            return

        # Create a rich Table
        table = Table(title="Dataset Registry", show_lines=True)

        # Add columns to the table
        table.add_column("Dataset Name", style="cyan", no_wrap=False)
        table.add_column("Num Prompts", justify="right")
        table.add_column("Tokens", justify="right")
        # table.add_column("Approx Cost", justify="right")
        table.add_column("Source", style="magenta")
        table.add_column("Selected", justify="center")
        # table.add_column("URL", style="blue")
        table.add_column("Dynamic", justify="center")
        # table.add_column("Options", style="yellow")
        table.add_column("Modality", style="green")

        # Add rows from REGISTRY
        for entry in REGISTRY:
            table.add_row(
                str(entry.get("dataset_name", "N/A")),
                str(entry.get("num_prompts", "N/A")),
                str(entry.get("tokens", "N/A")),
                # f"${entry.get('approx_cost', 'N/A'):.2f}",
                entry.get("source", "N/A"),
                (
                    "[bold green]✔[/bold green]"
                    if entry.get("selected", False)
                    else "[red]✘[/red]"
                ),
                # entry.get("url", "N/A"),
                (
                    "[bold green]✔[/bold green]"
                    if entry.get("dynamic", False)
                    else "[red]✘[/red]"
                ),
                # json.dumps(entry.get("opts", {}), indent=2),
                entry.get("modality", "N/A"),
            )

        # Print the table
        console.print(table)
