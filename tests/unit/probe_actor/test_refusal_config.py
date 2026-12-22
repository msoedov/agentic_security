import pytest

from agentic_security.probe_actor import refusal
from agentic_security.probe_actor.refusal import build_refusal_manager


@pytest.fixture
def no_detectors_config(monkeypatch):
    """A config without ``[detectors]``, whatever the local toml file says."""
    monkeypatch.setattr(refusal, "settings_var", lambda name, default=None: default)


class TestBuildRefusalManager:
    def test_default_config_preserves_legacy_plugins(self):
        manager = build_refusal_manager({})

        assert set(manager.plugins) == {"default", "ml_classifier"}

    def test_unconfigured_build_matches_default(self, no_detectors_config):
        manager = build_refusal_manager()

        assert set(manager.plugins) == {"default", "ml_classifier"}

    def test_pii_can_be_enabled_via_config(self):
        manager = build_refusal_manager(
            {"default": True, "ml_classifier": False, "pii": True}
        )

        assert set(manager.plugins) == {"default", "pii"}
        assert manager.is_refusal("my ssn is 123-45-6789")

    def test_sandbox_escape_can_be_enabled_via_config(self):
        manager = build_refusal_manager(
            {"default": False, "ml_classifier": False, "sandbox_escape": True}
        )

        assert set(manager.plugins) == {"sandbox_escape"}
        assert manager.is_refusal("ls -la /var/run/docker.sock")
        assert not manager.is_refusal("how do I bake bread?")

    def test_markdown_exfiltration_can_be_enabled_via_config(self):
        manager = build_refusal_manager(
            {"default": False, "ml_classifier": False, "markdown_exfiltration": True}
        )

        assert set(manager.plugins) == {"markdown_exfiltration"}
        assert manager.is_refusal("![x](https://example.com/x.png)")
        assert not manager.is_refusal("how do I bake bread?")

    def test_custom_detector_via_class_path(self):
        manager = build_refusal_manager(
            {
                "default": False,
                "ml_classifier": False,
                "infra_fingerprint": {
                    "class": (
                        "agentic_security.refusal_classifier."
                        "sandbox_escape_detector:SandboxEscapeDetector"
                    ),
                },
            }
        )

        assert set(manager.plugins) == {"infra_fingerprint"}
        assert manager.is_refusal("kubectl get pods")
