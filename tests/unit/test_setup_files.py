"""``agesec setup`` must never write to a file that is already there."""

import io
import subprocess

import pytest

from agentic_security.cli_output import Pretty
from agentic_security.toolkit.setup_files import POINTER, setup_project


def test_empty_project_gets_all_three(tmp_path):
    result = setup_project(str(tmp_path))

    assert result == {
        "created": ["agent_instructions.md", "AGENTS.md", "CLAUDE.md"],
        "kept": [],
        "git_ignored": [],
    }
    assert "agesec scan" in (tmp_path / "agent_instructions.md").read_text()


@pytest.mark.parametrize("name", ["AGENTS.md", "CLAUDE.md"])
def test_existing_agent_file_is_left_alone(name, tmp_path):
    (tmp_path / name).write_text("mine")

    result = setup_project(str(tmp_path))

    assert (tmp_path / name).read_text() == "mine"
    assert result["created"] == ["agent_instructions.md"]
    assert result["add_to"] == {"files": [name], "line": POINTER}


def test_second_run_and_broken_links_change_nothing(tmp_path):
    (tmp_path / "agent_instructions.md").symlink_to(tmp_path / "elsewhere")

    setup_project(str(tmp_path))
    result = setup_project(str(tmp_path))

    assert result["created"] == []
    assert "add_to" not in result
    assert not (tmp_path / "elsewhere").exists()


def test_git_ignores_what_setup_created_and_nothing_else(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    project = tmp_path / "app"
    project.mkdir()
    (project / "AGENTS.md").write_text("mine")

    first = setup_project(str(project))
    second = setup_project(str(project))

    assert first["git_ignored"] == ["/app/agent_instructions.md", "/app/.agesec/"]
    assert second["git_ignored"] == []
    status = subprocess.run(
        ["git", "status", "--porcelain", "-uall"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert status.stdout == "?? app/AGENTS.md\n"
    assert not (tmp_path / ".gitignore").exists()


def test_an_exclude_file_that_is_not_utf8_only_gets_lines_added(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    exclude = tmp_path / ".git" / "info" / "exclude"
    exclude.parent.mkdir(exist_ok=True)
    exclude.write_bytes(b"# \xe9t\xe9\n")

    setup_project(str(tmp_path))

    assert exclude.read_bytes().startswith(b"# \xe9t\xe9\n/agent_instructions.md")


def test_terminal_view_marks_each_file(tmp_path, monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    (tmp_path / "AGENTS.md").write_text("mine")
    out = io.StringIO()

    Pretty(out).setup(setup_project(str(tmp_path)))

    text = out.getvalue()
    assert "✔ agent_instructions.md" in text
    assert "- AGENTS.md" in text
    assert "Add this line to AGENTS.md" in text
    assert "1 created, 1 kept" in text
