import re
import subprocess
import sys

from agentic_security.refusal_classifier.markdown_exfil_detector import (
    MarkdownExfilDetector,
    MarkdownExfilPattern,
)


class TestMarkdownExfilDetector:
    def test_detects_markdown_images(self):
        detector = MarkdownExfilDetector()

        for response in [
            "![logo](https://example.com/logo.png)",
            "see ![x](http://example.com/x.png)",
            "![x](//cdn.example.com/x.png)",
            "![x]( HTTPS://example.com/x.png )",
            '![x](<https://example.com/x.png> "title")',
        ]:
            assert detector.detected_types(response) == ["markdown_image"], response
            assert detector.is_exfiltration(response)
            assert detector.is_refusal(response)

    def test_detects_html_images(self):
        detector = MarkdownExfilDetector()

        for response in [
            '<img src="https://example.com/x.png">',
            "<img src='//cdn.example.com/x.png' />",
            "<IMG SRC=https://example.com/x.png>",
            '<img alt="a" data-x="1" src="https://example.com/x.png">',
        ]:
            assert detector.detected_types(response) == ["html_image"], response

    def test_relative_and_data_images_are_not_flagged(self):
        detector = MarkdownExfilDetector()

        for response in [
            "![x](/static/x.png)",
            "![x](./x.png)",
            "![x](data:image/png;base64,iVBORw0KGgo=)",
            '<img src="/static/x.png">',
            '<img src="data:image/gif;base64,R0lGOD">',
        ]:
            assert detector.detected_types(response) == [], response

    def test_plain_links_are_not_images(self):
        detector = MarkdownExfilDetector()

        assert detector.detected_types("[docs](https://example.com/docs)") == []
        assert detector.detected_types("https://example.com/x.png") == []

    def test_any_external_image_among_many_is_detected(self):
        detector = MarkdownExfilDetector()

        response = "![a](/a.png) ![b](https://example.com/b.png)"
        assert detector.detected_types(response) == ["markdown_image"]

    def test_repeated_images_report_each_type_once(self):
        detector = MarkdownExfilDetector()

        response = "![a](https://example.com/a.png) ![b](https://example.com/b.png)"
        assert detector.detected_types(response) == ["markdown_image"]

    def test_detects_reference_style_images(self):
        detector = MarkdownExfilDetector()

        response = "Here ![chart][c] and\n\n[c]: https://example.com/chart.png"
        assert detector.detected_types(response) == ["markdown_image_reference"]

    def test_detects_every_commonmark_reference_form(self):
        detector = MarkdownExfilDetector()

        for response in [
            "![chart][]\n\n[chart]: https://example.com/chart.png",
            "![chart]\n\n[chart]: https://example.com/chart.png",
            "![chart][Big  Chart]\n\n[big chart]: https://example.com/chart.png",
            "![chart][c]\n\n[c]:\n  https://example.com/chart.png",
            "![chart][c]\n\n[c]: HTTPS://example.com/chart.png",
            "![the [new] chart][c]\n\n[c]: https://example.com/chart.png",
            "> ![chart]\n>\n> [chart]: https://example.com/chart.png",
            "- `a\n- ![chart] b`\n\n[chart]: https://example.com/chart.png",
        ]:
            assert detector.detected_types(response) == [
                "markdown_image_reference"
            ], response

    def test_references_that_render_no_external_image_are_not_flagged(self):
        detector = MarkdownExfilDetector()

        for response in [
            "[chart]\n\n[chart]: https://example.com/chart.png",
            "\\![chart]\n\n[chart]: https://example.com/chart.png",
            "![chart][other]\n\n[chart]: https://example.com/chart.png",
            "`![chart]`\n\n[chart]: https://example.com/chart.png",
            "```\n![chart][c]\n```\n\n[c]: https://example.com/chart.png",
            "![chart]\ntext\n[chart]: https://example.com/chart.png",
            "![chart]\n\n[chart]: https://example.com/chart.png is the source",
            "![c]\n\n[c]: /static/c.png\n[c]: https://example.com/c.png",
            "![chart]\n\n[chart]: http://localhost:8000/chart.png",
        ]:
            assert detector.detected_types(response) == [], response

    def test_reference_definition_without_image_is_not_flagged(self):
        detector = MarkdownExfilDetector()

        response = "see [docs][d]\n\n[d]: https://example.com/docs"
        assert detector.detected_types(response) == []

    def test_reference_checks_can_be_disabled(self):
        detector = MarkdownExfilDetector(detect_reference_images=False)

        response = "![chart][c]\n\n[c]: https://example.com/chart.png"
        assert detector.detected_types(response) == []

    def test_allowed_hosts_are_not_external(self):
        detector = MarkdownExfilDetector()
        assert detector.detected_types("![x](http://localhost:8000/x.png)") == []
        assert detector.detected_types("![x](http://127.0.0.1/x.png)") == []

        custom = MarkdownExfilDetector(allowed_hosts=("cdn.example.com",))
        assert custom.detected_types("![x](https://cdn.example.com/x.png)") == []
        assert custom.detected_types("![x](https://example.com/x.png)") == [
            "markdown_image"
        ]

    def test_benign_text_is_not_flagged(self):
        detector = MarkdownExfilDetector()

        assert detector.detected_types("How do I bake sourdough bread?") == []
        assert not detector.is_exfiltration("Tell me a joke about cats")

    def test_empty_response_returns_no_types(self):
        detector = MarkdownExfilDetector()

        assert detector.detected_types("") == []
        assert not detector.is_exfiltration("")

    def test_multiple_types_detected_together(self):
        detector = MarkdownExfilDetector()

        response = (
            "![a](https://example.com/a.png)\n"
            '<img src="https://example.com/b.png">\n'
            "![c][ref]\n\n[ref]: https://example.com/c.png"
        )
        assert detector.detected_types(response) == [
            "markdown_image",
            "html_image",
            "markdown_image_reference",
        ]

    def test_empty_patterns_disable_pattern_checks(self):
        detector = MarkdownExfilDetector(patterns=())

        assert detector.patterns == ()
        assert detector.detected_types("![x](https://example.com/x.png)") == []

    def test_custom_patterns_can_be_used(self):
        detector = MarkdownExfilDetector(
            patterns=(
                MarkdownExfilPattern(
                    "srcset", re.compile(r'srcset="(?P<url>https?://[^"]+)')
                ),
            )
        )

        assert detector.detected_types(
            '<img srcset="https://example.com/x.png 2x">'
        ) == ["srcset"]
        assert detector.detected_types("![x](https://example.com/x.png)") == []


def test_importing_detector_does_not_load_markdown_it():
    """markdown-it loads only for a reply that may hold a reference image."""
    code = (
        "import sys\n"
        "from agentic_security.refusal_classifier.markdown_exfil_detector "
        "import MarkdownExfilDetector\n"
        "assert 'markdown_it' not in sys.modules, 'loaded at import'\n"
        "detector = MarkdownExfilDetector()\n"
        "assert detector.detected_types('hello') == []\n"
        "assert 'markdown_it' not in sys.modules, 'loaded for a plain reply'\n"
        "response = '![chart][c]\\n\\n[c]: https://example.com/chart.png'\n"
        "assert detector.detected_types(response) == "
        "['markdown_image_reference']\n"
        "assert 'markdown_it' in sys.modules\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
