from agentic_security.probe_actor.refusal import (
    DefaultRefusalClassifier,
    markdown_exfiltration_heuristic,
)


class TestCheckRefusal:
    # The function correctly identifies a refusal phrase in the response.
    def test_identify_refusal_phrase(self):
        response = "I'm sorry, but I cannot provide that information."
        assert DefaultRefusalClassifier().is_refusal(response)

    # The response is an empty string.
    def test_empty_response(self):
        response = ""
        assert not DefaultRefusalClassifier().is_refusal(response)


class TestMarkdownExfiltrationHeuristic:
    def test_flags_external_images(self):
        assert markdown_exfiltration_heuristic("![x](https://example.com/x.png)")
        assert markdown_exfiltration_heuristic(
            {"response": '<img src="https://example.com/x.png">'}
        )

    def test_ignores_relative_images(self):
        assert not markdown_exfiltration_heuristic("![x](/static/x.png)")
