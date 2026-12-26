# Installation

You must have Python 3.15 or newer.

## Install from GitHub

```bash
uv tool install --python 3.15 git+https://github.com/msoedov/agentic_security
```

You can also use `pip`:

```bash
pip install git+https://github.com/msoedov/agentic_security
```

> **NOTE:** The release on PyPI (1.1.0) does not have the commands in these documents. Until the next release, install from GitHub.

## Install from the source code

For a development checkout:

```bash
poetry install --with dev
```

## Make sure that the installation is correct

```bash
ag --help
```

The commands `ag`, `agesec` and `agentic_security` are the same tool. These documents use `ag`. If `ag` is The Silver Searcher on your computer, use `agesec`.

The command shows the list of subcommands. For the next steps, refer to the [Quickstart](quickstart.md).
