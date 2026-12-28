"""Jev judge configuration shared by CLI and scanner paths."""

from agentic_security_harness.deciders import JevDecider, Verdict
from agentic_security_harness.outcome import (
    require_jev_credentials,
    resolve_judge_config,
)

JevJudge = JevDecider

__all__ = [
    "JevDecider",
    "JevJudge",
    "Verdict",
    "require_jev_credentials",
    "resolve_judge_config",
]
