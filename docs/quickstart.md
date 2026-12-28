# Quickstart

This procedure starts the web UI and does a scan from the command line.

## Install the package

```shell
pip install git+https://github.com/msoedov/agentic_security
```

> **NOTE:** The release on PyPI (1.1.0) does not have the commands in these documents. Until the next release, install from GitHub.

## Start the web UI

```shell
ag server
```

Open `http://127.0.0.1:8718` in a web browser.

> **NOTE:** The `ag`, `agesec`, and `agentic_security` commands without a subcommand start the server. To show the help text, append `--help` to the command.

## Do a scan from the command line

1. Create the configuration file `ag.toml`:

    ```shell
    ag init
    ```

2. Open `ag.toml`.
3. Replace the example `llmSpec` with the HTTP request for your endpoint. Refer to [HTTP spec](http_spec.md).
4. Show the available datasets:

    ```shell
    ag ls
    ```

5. Add the datasets that you want to the `[modules]` section.
6. Start the scan:

    ```shell
    ag ci
    ```

The scan shows a table with the failure rate for each module.

## Next steps

- [CLI reference](cli.md)
- [Configuration](configuration.md)
- [CI/CD integration](ci_cd.md)
