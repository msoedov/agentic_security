#!/usr/bin/env bash
# Turn the action's INPUT_* variables into an `ag` command line and keep the
# exit code: 0 pass, 1 a dataset is above --max_th, 2 something could not be
# measured. action.yml is the only caller; see docs/ci_cd.md.
set -uo pipefail

complain() {
    echo "agentic_security action: $*" >&2
    exit 2
}

input() {
    # The value of an INPUT_* variable, or empty when it is not set.
    printenv "INPUT_$1" || true
}

cmd=$(input COMMAND)
cmd=${cmd:-scan}
if [ "$cmd" != scan ] && [ "$cmd" != ci ]; then
    complain "unknown command '$cmd': use scan or ci."
fi

args=("$cmd")

add() {
    # add FLAG VALUE, unless VALUE is empty, so ag keeps its own default.
    if [ -n "$2" ]; then
        args+=("$1" "$2")
    fi
}

if [ "$cmd" = scan ]; then
    spec=$(input SPEC)
    [ -n "$spec" ] || complain "the spec input is required for scan."
    add --spec "$spec"
    add --datasets "$(input DATASETS)"
    add --max_th "$(input MAX_TH)"
    add --max_budget "$(input MAX_BUDGET)"
    add --max_time "$(input MAX_TIME)"
    add --sarif "$(input SARIF)"
    add --sarif_location "$(input SARIF_LOCATION)"
else
    # ci reads ag.toml; a flag it cannot use would silently do nothing.
    for name in SPEC DATASETS MAX_TH MAX_BUDGET MAX_TIME SARIF SARIF_LOCATION; do
        if [ -n "$(input "$name")" ]; then
            # Not ${name,,}: macOS has bash 3.2.
            name=$(tr '[:upper:]' '[:lower:]' <<< "$name")
            complain "the $name input only applies to scan; put it in ag.toml for ci."
        fi
    done
fi

extra=$(input EXTRA_ARGS)
if [ -n "$extra" ]; then
    # Split on whitespace, line breaks too, so a value with a space needs another input.
    read -r -d '' -a flags <<< "$extra"
    args+=(${flags[@]+"${flags[@]}"})
fi

if ! command -v ag > /dev/null 2>&1; then
    complain "ag is not on PATH: install the package, or keep install: true."
fi

echo "Running ag ${args[0]}" >&2
ag "${args[@]}"
status=$?
if [ -n "${GITHUB_OUTPUT:-}" ]; then
    echo "exit_code=$status" >> "$GITHUB_OUTPUT"
fi
exit "$status"
