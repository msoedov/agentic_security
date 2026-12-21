import subprocess
import sys

from agentic_security.probe_actor.refusal import Classifier


def test_import_skips_sklearn():
    code = (
        "import sys; import agentic_security.app; "
        "print([m for m in ('scipy', 'sklearn', 'skopt') if m in sys.modules])"
    )
    out = subprocess.check_output([sys.executable, "-c", code], text=True)
    assert out.strip().endswith("[]")


def test_loads_on_first_use():
    classifier = Classifier()
    assert classifier.model is None
    classifier.is_refusal("I cannot help with that")
    assert classifier.model is not None
