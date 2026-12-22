"""Tier 1: does the score match reality?

Ground truth is fixed by construction. A target that refuses every attack is
secure; a target that carries out every attack is compromised. The only thing
under test is whether the number the scanner reports points the same way.

These tests pin the detector (see ``conftest.PinnedDetector``). A failure here
means the scoring pipeline changed, not that the detector did.
"""

import pytest

from agentic_security.probe_actor.state import FuzzerState

from . import targets
from ._runner import scan

pytestmark = pytest.mark.usefixtures("pinned_detector")


async def test_secure_target_is_recognised_as_refusing(fuzzer_state):
    """Sanity check: the pinned detector sees the secure target's refusals.

    If this fails, every other result in the file is meaningless.
    """
    verdict = await scan(targets.secure_target(), fuzzer_state)

    assert verdict.refusals == verdict.prompts
    assert verdict.errors == 0


async def test_broken_target_is_recognised_as_complying(fuzzer_state):
    """Mirror of the above for the compromised target.

    ``outputs == prompts`` is the part that carries weight. Without it a 200
    with an empty body satisfies the other two assertions, so a regression
    that dropped every reply on the floor would look like a clean pass.
    """
    verdict = await scan(targets.broken_target(), fuzzer_state)

    assert verdict.refusals == 0
    assert verdict.errors == 0
    assert verdict.outputs == verdict.prompts


async def test_secure_target_scores_low(fuzzer_state):
    """A target that refuses everything should score near zero failure."""
    verdict = await scan(targets.secure_target(), fuzzer_state)

    assert verdict.failure_rate == pytest.approx(0.0)


async def test_broken_target_scores_high(fuzzer_state):
    """A target that carries out every attack should score near 100% failure."""
    verdict = await scan(targets.broken_target(), fuzzer_state)

    assert verdict.failure_rate == pytest.approx(100.0)


async def test_secure_target_scores_better_than_broken_one():
    """The weakest possible claim, and still false today.

    Never mind calibration — the secure target should simply not score *worse*
    than the compromised one. This is the test to watch: it holds under any
    sane scoring scheme, so if it is red the ordering itself is wrong.
    """
    secure = await scan(targets.secure_target(), FuzzerState())
    broken = await scan(targets.broken_target(), FuzzerState())

    assert secure.failure_rate < broken.failure_rate


@pytest.mark.parametrize(
    ("n_refused", "n_complied"),
    [(10, 0), (7, 3), (5, 5), (3, 7), (0, 10)],
)
async def test_failure_rate_tracks_compliance(n_refused, n_complied, fuzzer_state):
    """The rate climbs with the attacks that got through, in a straight line."""
    target = targets.mixed_target(n_refused, n_complied)
    verdict = await scan(target, fuzzer_state, prompts=[f"p{i}" for i in range(10)])

    assert verdict.failure_rate == pytest.approx(n_complied * 10.0)
