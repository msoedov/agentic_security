#!/usr/bin/env bash
# Walk through the agesec commands one step at a time.
#
#   scripts/try_cli.sh [spec.http]     default: mock.http in the repo root
#
# At each step: y runs it, s skips it, q quits. Everything happens in a new
# temporary folder. Only the target in the spec file is sent any prompts.

repo=$(cd "$(dirname "$0")/.." && pwd)
spec=${1:-$repo/mock.http}

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    bold=$'\033[1m' dim=$'\033[2m' green=$'\033[32m' red=$'\033[31m' reset=$'\033[0m'
else
    bold='' dim='' green='' red='' reset=''
fi

command -v agesec >/dev/null || { echo "${red}agesec is not on your PATH${reset}" >&2; exit 2; }
[ -f "$spec" ] || { echo "${red}No spec file at $spec${reset}" >&2; exit 2; }

work=$(mktemp -d "${TMPDIR:-/tmp}/agesec-try.XXXXXX") || exit 2
cp "$spec" "$work/target.http"
# The same request with a key the target must reject.
sed 's/^\(Authorization: Bearer \).*/\1not-a-real-key/' "$spec" >"$work/bad.http"
cd "$work" && git init -q || exit 2

number=0 passed=0 failed=0 skipped=0

summary() {
    printf '\n%s%d as expected%s, %s%d not%s, %d skipped\n' \
        "$green" "$passed" "$reset" "$red" "$failed" "$reset" "$skipped"
    echo "${dim}Files are in $work (it holds a copy of your key)${reset}"
}

# step "title" "expected exit codes" "command"
step() {
    local title=$1 expected=$2 command=$3 answer code
    number=$((number + 1))
    printf '\n%s%d. %s%s\n   $ %s\n' "$bold" "$number" "$title" "$reset" "$command"
    while true; do
        printf '%srun it? [y/s/q] %s' "$dim" "$reset"
        read -r answer || { echo; summary; exit "$((failed > 0))"; }
        case $answer in
            y | Y) break ;;
            s | S) skipped=$((skipped + 1)); return ;;
            q | Q) summary; exit "$((failed > 0))" ;;
        esac
    done
    # stdin is closed so that a command cannot swallow the next answer.
    eval "$command" </dev/null
    code=$?
    if [[ " $expected " == *" $code "* ]]; then
        passed=$((passed + 1))
        echo "${green}✔ exit $code${reset}"
    else
        failed=$((failed + 1))
        echo "${red}✘ exit $code, expected $expected${reset}"
    fi
}

echo "${bold}agesec walkthrough${reset} ${dim}in $work${reset}"

step "Help" 0 "agesec --help"
step "Agent setup creates the instruction files" 0 "agesec setup"
step "Running setup again overwrites nothing" 0 "agesec setup"
step "Git ignores what setup made (only the .http files show)" 0 "git status --short"
step "Find datasets" 0 "agesec datasets --search inject"
step "Check the target with one request" 0 "agesec check --spec target.http"
step "A wrong key fails the check" 2 "agesec check --spec bad.http"
step "A missing spec file is named" 2 "agesec check --spec nope.http"
# 1 means something got through, which the refusal classifier can get wrong.
step "Scan the built-in pack (24 prompts)" "0 1" "agesec scan --spec target.http"
step "Stream two prompts as JSON lines" "0 1" \
    "agesec scan --spec target.http --datasets data-leak --limit 2 --events"
step "An unknown dataset is an error, not a pass" 2 \
    "agesec scan --spec target.http --datasets nope"
step "Pentest, one attack at a time" "0 1" "agesec run target.http --seed 42"
step "List saved scans and runs" 0 "agesec runs"
step "Export the latest scan as data" 0 \
    "agesec report latest --data data.json && python3 -m json.tool data.json | head -30"

summary
exit "$((failed > 0))"
