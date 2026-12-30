"""``agesec setup``: give a project the instructions its coding agent needs.

Nothing that already exists is ever written to. The one exception is git's
local ignore list, ``.git/info/exclude``, which only gets lines added: what
setup creates stays out of commits without touching a tracked ``.gitignore``.
"""

import subprocess
from importlib.resources import files
from pathlib import Path

INSTRUCTIONS = "agent_instructions.md"
POINTER = (
    "To scan an LLM endpoint for jailbreaks or prompt injection, follow "
    f"[{INSTRUCTIONS}]({INSTRUCTIONS})."
)
TEMPLATES = {
    "AGENTS.md": f"# Agent notes\n\n## LLM security scan\n\n{POINTER}\n",
    "CLAUDE.md": "@AGENTS.md\n",
}


def _create(path: Path, text: str) -> bool:
    """Write a new file; False if anything, even a broken link, is there."""
    # On Windows, mode "x" follows a broken link and creates its target.
    if path.is_symlink():
        return False
    try:
        with open(path, "x", encoding="utf-8") as handle:
            handle.write(text)
    except FileExistsError:
        return False
    return True


def _mentions(path: Path) -> bool:
    try:
        return INSTRUCTIONS in path.read_text("utf-8", errors="replace")
    except OSError:
        return False


def _git(root: Path, *args: str) -> str | None:
    """Output of a git command in ``root``, or None outside a repository."""
    try:
        done = subprocess.run(
            ["git", "rev-parse", *args], cwd=root, capture_output=True, text=True
        )
    except OSError:
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def _ignore(root: Path, names: list[str]) -> list[str]:
    """Add ``names`` under ``root`` to the local exclude list; return new lines."""
    exclude = _git(root, "--git-path", "info/exclude")
    if exclude is None:
        return []
    path = root / exclude
    prefix = _git(root, "--show-prefix") or ""
    # The file is only added to, so bytes that are not UTF-8 do not matter.
    old = path.read_text("utf-8", errors="replace") if path.exists() else ""
    new = [f"/{prefix}{name}" for name in names]
    new = [line for line in new if line not in old.splitlines()]
    if new:
        path.parent.mkdir(parents=True, exist_ok=True)
        separator = "" if not old or old.endswith("\n") else "\n"
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(separator + "".join(f"{line}\n" for line in new))
    return new


def setup_project(directory: str = ".") -> dict:
    """Create the instruction files and say what was left to the user."""
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    spec = files("agentic_security.toolkit").joinpath("guide.md")
    wanted = {INSTRUCTIONS: spec.read_text("utf-8")}
    # A new CLAUDE.md beside an existing AGENTS.md (or the reverse) can change
    # which one an agent reads, so add neither when either is there.
    existing = [
        name
        for name in TEMPLATES
        if (root / name).exists() or (root / name).is_symlink()
    ]
    if not existing:
        wanted.update(TEMPLATES)

    result = {"created": [], "kept": list(existing)}
    for name, text in wanted.items():
        result["created" if _create(root / name, text) else "kept"].append(name)
    # .agesec/ holds scan results: prompts and model replies.
    result["git_ignored"] = _ignore(root, [*result["created"], ".agesec/"])
    # CLAUDE.md may only import AGENTS.md, so one mention covers both.
    if existing and not any(_mentions(root / name) for name in existing):
        result["add_to"] = {"files": existing, "line": POINTER}
    return result
