# Installation

You must have Python 3.15 or newer.

## Install from PyPI

```bash
pip install agentic_security
```

## Install from the source code

For a development checkout:

```bash
poetry install --with dev
```

To install the CLI directly from the GitHub source with `uv`:

```bash
uv tool install --python 3.15 git+https://github.com/msoedov/agentic_security
```

## Make sure that the installation is correct

```bash
agentic_security --help
```

The command shows the list of subcommands. For the next steps, refer to the [Quickstart](quickstart.md).
