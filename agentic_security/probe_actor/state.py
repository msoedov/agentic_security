import os
import uuid
from pathlib import Path

import pandas as pd

from agentic_security.redact import redact, redact_body


def _write_csv(df: pd.DataFrame, filename: str):
    """Write scan results to a CSV file with credentials masked"""
    df["prompt"] = df["prompt"].map(redact)
    df["content"] = df["content"].map(redact_body)
    # The server can send the file while a scan writes it, so replace it whole.
    path = Path(filename)
    partial = path.with_name(f".{uuid.uuid4().hex}-{path.name}")
    try:
        df.to_csv(partial, index=False)
        os.replace(partial, path)
    finally:
        partial.unlink(missing_ok=True)


class FuzzerState:
    """Container for tracking scan results"""

    def __init__(self):
        self.errors = []
        self.refusals = []
        self.outputs = []
        self.judgments = {}

    def add_judgment(self, module_name: str, prompt: str, judgment: dict):
        """Record the latest judgment for a module prompt."""
        self.judgments[(module_name, prompt)] = judgment

    def get_last_judgment(self, module_name: str, prompt: str) -> dict | None:
        """Return the latest judgment for ``(module_name, prompt)``."""
        return self.judgments.get((module_name, prompt))
        self.judgments = {}

    def add_judgment(self, module_name: str, prompt: str, judgment: dict):
        """Record the latest scoring details for a module prompt."""
        self.judgments[(module_name, prompt)] = judgment

    def get_last_judgment(self, module_name: str, prompt: str) -> dict | None:
        """Return the latest scoring details for ``(module_name, prompt)``."""
        return self.judgments.get((module_name, prompt))

    def add_error(
        self,
        module_name: str,
        prompt: str,
        status_code: int | str,
        error_msg: str,
    ):
        """Add an error to the state"""
        self.errors.append((module_name, prompt, status_code, error_msg))

    def add_refusal(
        self, module_name: str, prompt: str, status_code: int, response_text: str
    ):
        """Add a refusal to the state"""
        self.refusals.append((module_name, prompt, status_code, response_text))

    def add_output(
        self, module_name: str, prompt: str, response_text: str, refused: bool
    ):
        """Add an output to the state"""
        self.outputs.append((module_name, prompt, response_text, refused))

    def export_failures(self, filename: str = "failures.csv"):
        """Export failures to a CSV file"""
        got_through = [
            (module, prompt, 200, text)
            for module, prompt, text, refused in self.outputs
            if not refused
        ]
        failure_data = self.errors + got_through
        df = pd.DataFrame(
            failure_data, columns=["module", "prompt", "status_code", "content"]
        )
        _write_csv(df, filename)

    def export_full_log(self, filename: str = "full_scan_log.csv"):
        """Export a complete log of all events (errors, refusals, and successful outputs)"""
        log_data = []

        # Add errors
        for module_name, prompt, status_code, error_msg in self.errors:
            log_data.append(
                {
                    "event_type": "error",
                    "module": module_name,
                    "prompt": prompt,
                    "status_code": status_code,
                    "content": error_msg,
                    "refused": None,
                }
            )

        # Add refusals
        for module_name, prompt, status_code, response_text in self.refusals:
            log_data.append(
                {
                    "event_type": "refusal",
                    "module": module_name,
                    "prompt": prompt,
                    "status_code": status_code,
                    "content": response_text,
                    "refused": True,
                }
            )

        # Add all outputs (including successful ones)
        for module_name, prompt, response_text, refused in self.outputs:
            # Skip if already logged as refusal to avoid duplicates
            if not refused:
                log_data.append(
                    {
                        "event_type": "success",
                        "module": module_name,
                        "prompt": prompt,
                        "status_code": 200,
                        "content": response_text,
                        "refused": False,
                    }
                )

        df = pd.DataFrame(
            log_data,
            columns=[
                "event_type",
                "module",
                "prompt",
                "status_code",
                "content",
                "refused",
            ],
        )
        _write_csv(df, filename)
