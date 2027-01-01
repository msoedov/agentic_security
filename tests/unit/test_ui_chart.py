"""The web UI's report chart must show the same rates as its results table."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

MAIN_JS = Path(__file__).resolve().parents[2] / "agentic_security/static/main.js"

# Runs main.js with stand-ins for Vue and the server, scans, and prints the tables
# sent to /plot.jpeg. The first argument is main.js, the second the scan events.
SCAN = """
const [mainJs, events, settings] = process.argv.slice(1);
let options;
const plots = [];
globalThis.Vue = class { constructor(o) { options = o; } };
globalThis.LLM_SPECS = [''];
globalThis.LLM_CONFIGS = [];
globalThis.SELF_URL = '';
globalThis.localStorage = { setItem() {}, getItem() {} };
globalThis.setTimeout = () => {};
console.log = () => {};
globalThis.fetch = async (url, request) => {
    if (url === '/scan') {
        return new Response(events);
    }
    plots.push(JSON.parse(request.body).table.map(r => [r.module, r.failureRate]));
    return new Response(null, { status: 204 });
};
(0, eval)(require('fs').readFileSync(mainJs, 'utf8'));
const ui = { ...options.data, ...options.methods, ...JSON.parse(settings) };
ui.startScan().then(() => process.stdout.write(
    JSON.stringify({ plots, image: ui.reportImageUrl, error: ui.errorMsg })
));
"""


def event(module, rate=0, **fields):
    row = {"module": module, "failureRate": rate, "progress": 0, "latency": 0}
    return {**row, "tokens": 0, "cost": 0, **fields}


def scan(*events, **settings):
    node = shutil.which("node")
    if not node:
        pytest.skip("needs node")
    lines = "".join(json.dumps(e) + "\n" for e in events)
    done = subprocess.run(
        [node, "-e", SCAN, str(MAIN_JS), lines, json.dumps(settings)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_chart_shows_the_final_rate_of_the_last_module():
    result = scan(event("a"), event("a", 25), event("b"), event("b", 100))

    assert result["plots"][-1] == [["a", 25], ["b", 100]]


def test_scan_of_one_module_gets_a_chart():
    assert scan(event("a"), event("a", 100))["plots"] == [[["a", 100]]]


def test_module_without_a_result_is_not_in_the_final_chart():
    result = scan(event("a"), event("a", 25), event("b"), event("b", error="HTTP 500"))

    assert result["plots"][-1] == [["a", 25]]


def test_scan_without_results_does_not_keep_the_old_chart():
    result = scan(event("a"), event("a", error="HTTP 500"), reportImageUrl="old")

    assert (result["plots"], result["image"]) == ([], "")


@pytest.mark.parametrize("setting", ["chartEnabled", "enableChartDiagram"])
def test_no_chart_when_it_is_off(setting):
    result = scan(event("a"), event("a", 25), event("b"), **{setting: False})

    assert (result["plots"], result["error"]) == ([], "")
