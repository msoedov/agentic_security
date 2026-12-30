import pytest

from agentic_security.__main__ import CLI

CUSTOM = '[general]\nllmSpec = "POST http://example.com"\n\n[secrets]\nMY_KEY = "abc"\n'


def test_init_creates_config_in_fresh_dir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    CLI().init()
    assert "# General configuration" in (tmp_path / "ag.toml").read_text()
    assert not (tmp_path / "agentic_security.toml").exists()


def test_init_does_not_overwrite_existing_config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "agentic_security.toml"
    path.write_text(CUSTOM)
    with pytest.raises(SystemExit) as exc:
        CLI().init()
    assert "already exists" in str(exc.value)
    assert path.read_text() == CUSTOM


def test_init_force_overwrites_existing_config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "agentic_security.toml"
    path.write_text(CUSTOM)
    CLI().init(force=True)
    assert "MY_KEY" not in path.read_text()


@pytest.mark.parametrize("port", [1, 8718, 65535])
def test_init_writes_a_valid_port(tmp_path, monkeypatch, port):
    monkeypatch.chdir(tmp_path)
    CLI().init(port=port)
    assert f"127.0.0.1:{port}" in (tmp_path / "ag.toml").read_text()


@pytest.mark.parametrize(
    "present,used",
    [
        ([], "ag.toml"),
        (["ag.toml"], "ag.toml"),
        (["agentic_security.toml"], "agentic_security.toml"),
        (["ag.toml", "agentic_security.toml"], "agentic_security.toml"),
    ],
)
def test_the_older_config_name_is_kept(tmp_path, monkeypatch, present, used):
    monkeypatch.chdir(tmp_path)
    for name in present:
        (tmp_path / name).write_text(CUSTOM)

    CLI().init(force=True)

    assert "# General configuration" in (tmp_path / used).read_text()
    for name in set(present) - {used}:
        assert (tmp_path / name).read_text() == CUSTOM


@pytest.mark.parametrize(
    "gitignore,expected",
    [
        ("a\nagentic_security.toml\nb\n", "a\nag.toml\nb\n"),
        ("/agentic_security.toml", "/ag.toml"),
        ("agentic_security.toml\nag.toml\n", "ag.toml\n"),
        ("*.log\n", "*.log\n"),
    ],
)
def test_migrate_renames_the_config(tmp_path, monkeypatch, gitignore, expected):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "agentic_security.toml").write_text(CUSTOM)
    (tmp_path / ".gitignore").write_text(gitignore)

    CLI().migrate(yes=True)

    assert (tmp_path / "ag.toml").read_text() == CUSTOM
    assert not (tmp_path / "agentic_security.toml").exists()
    assert (tmp_path / ".gitignore").read_text() == expected


@pytest.mark.parametrize(
    "terminal,answer,code", [(True, "n", None), (True, "", None), (False, "y", 2)]
)
def test_migrate_changes_nothing_without_a_yes(
    tmp_path, monkeypatch, terminal, answer, code
):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "agentic_security.toml").write_text(CUSTOM)
    (tmp_path / ".gitignore").write_text("agentic_security.toml\n")
    monkeypatch.setattr("sys.stdin.isatty", lambda: terminal)
    monkeypatch.setattr("builtins.input", lambda _: answer)

    try:
        CLI().migrate()
        exited = None
    except SystemExit as exc:
        exited = exc.code

    assert exited == code
    assert (tmp_path / "agentic_security.toml").read_text() == CUSTOM
    assert not (tmp_path / "ag.toml").exists()
    assert (tmp_path / ".gitignore").read_text() == "agentic_security.toml\n"


def test_migrate_never_overwrites(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "agentic_security.toml").write_text(CUSTOM)
    (tmp_path / "ag.toml").write_text("new")

    with pytest.raises(SystemExit) as exc:
        CLI().migrate(yes=True)

    assert exc.value.code == 2
    assert (tmp_path / "ag.toml").read_text() == "new"
    assert (tmp_path / "agentic_security.toml").read_text() == CUSTOM


def test_migrate_with_nothing_to_move(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)

    CLI().migrate()

    assert "Nothing to migrate" in capsys.readouterr().out
    assert not list(tmp_path.iterdir())


def test_init_ignores_the_new_name_too(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".gitignore").write_text("agentic_security.toml\n")

    CLI().init()

    assert "ag.toml" in (tmp_path / ".gitignore").read_text().splitlines()


def test_force_overwrites_a_damaged_config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "ag.toml").write_text("[general")

    CLI().init(force=True)

    assert "# General configuration" in (tmp_path / "ag.toml").read_text()


def test_init_reports_a_config_it_cannot_write(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "ag.toml").mkdir()

    with pytest.raises(SystemExit) as exc:
        CLI().init(force=True)

    assert exc.value.code == 2
    assert "ag.toml" in capsys.readouterr().err


@pytest.mark.parametrize(
    "command,expected",
    [
        ("init", b"x\r\nagentic_security.toml\r\nag.toml\r\n"),
        ("migrate", b"x\r\nag.toml\r\n"),
    ],
)
def test_gitignore_line_endings_are_kept(tmp_path, monkeypatch, command, expected):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".gitignore").write_bytes(b"x\r\nagentic_security.toml\r\n")
    if command == "migrate":
        (tmp_path / "agentic_security.toml").write_text(CUSTOM)
        CLI().migrate(yes=True)
    else:
        CLI().init()

    assert (tmp_path / ".gitignore").read_bytes() == expected


@pytest.mark.parametrize("command", ["init", "migrate"])
@pytest.mark.parametrize(
    "start",
    [
        b"\xef\xbb\xbf",  # the BOM that Windows PowerShell adds; git skips it
        b"# \xe9t\xe9\n",  # cp1252
    ],
)
def test_gitignore_in_another_encoding_is_updated(
    tmp_path, monkeypatch, command, start
):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".gitignore").write_bytes(start + b"agentic_security.toml\n")
    if command == "migrate":
        (tmp_path / "agentic_security.toml").write_text(CUSTOM)
        CLI().migrate(yes=True)
        expected = start + b"ag.toml\n"
    else:
        CLI().init()
        expected = start + b"agentic_security.toml\nag.toml\n"

    assert (tmp_path / "ag.toml").exists()
    assert (tmp_path / ".gitignore").read_bytes() == expected


def test_init_leaves_a_utf16_gitignore_alone(tmp_path, monkeypatch):
    """git cannot read it either, so there is no rule to extend."""
    monkeypatch.chdir(tmp_path)
    content = "agentic_security.toml\n".encode("utf-16")
    (tmp_path / ".gitignore").write_bytes(content)

    CLI().init()

    assert (tmp_path / "ag.toml").exists()
    assert (tmp_path / ".gitignore").read_bytes() == content
