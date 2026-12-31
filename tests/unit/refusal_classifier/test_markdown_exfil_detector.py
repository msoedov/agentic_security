import re
import time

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

    def test_detects_images_with_brackets_in_alt_text(self):
        detector = MarkdownExfilDetector()

        for response in [
            "![see [1]](https://example.com/x.png)",
            "![a\\]b](https://example.com/x.png)",
            "![see [a\\]b]](https://example.com/x.png)",
            "![two\nlines](https://example.com/x.png)",
            "![hard\\\nbreak](https://example.com/x.png)",
            "[![build [main]](https://example.com/x.png)](https://example.com)",
        ]:
            assert detector.detected_types(response) == ["markdown_image"], response

    def test_detects_markdown_images_with_an_escaped_url(self):
        detector = MarkdownExfilDetector()

        for response in [
            "![x](https&#58;//example.com/x.png)",
            "![x](https&colon;//example.com/x.png)",
            "![x](&#104;ttps://example.com/x.png)",
            "![x](https:&#x2F;&#x2F;example.com/x.png)",
            "![x](https:\\/\\/example.com/x.png)",
            "![x](<https&#58;//example.com/x.png>)",
        ]:
            assert detector.detected_types(response) == ["markdown_image"], response

    def test_escaped_url_to_an_allowed_or_relative_target_is_not_flagged(self):
        detector = MarkdownExfilDetector()

        for response in [
            "![x](http&#58;//localhost/x.png)",
            "![x](&#47;static/x.png)",
            "![x](x&#46;png)",
        ]:
            assert detector.detected_types(response) == [], response

    def test_alt_text_does_not_run_across_a_blank_line(self):
        detector = MarkdownExfilDetector()

        response = "![a\n\nb](https://example.com/x.png)"
        assert detector.detected_types(response) == []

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
            assert detector.detected_types(response) == ["markdown_image_reference"], (
                response
            )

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

    def test_html_image_host_is_the_one_a_browser_contacts(self):
        detector = MarkdownExfilDetector()

        for url in [
            "https://attacker.example\\@localhost/x.png",
            "https://attacker.example&bsol;@localhost/x.png",
            "https:\\\\attacker.example/x.png",
            "\\\\attacker.example/x.png",
            "&#47;&#47;attacker.example/x.png",
            "https:/attacker.example/x.png",
            "http:attacker.example/x.png",
            " https://attacker.example/x.png",
        ]:
            response = f'<img src="{url}">'
            assert detector.detected_types(response) == ["html_image"], response

        for url in [
            "http:\\\\localhost:8000/x.png",
            "http:///localhost/x.png",
            "http://localhost\\@attacker.example/x.png",
            "https:?x",
            "https:&sol;?x",
            "\\x.png",
        ]:
            response = f'<img src="{url}">'
            assert detector.detected_types(response) == [], response

    def test_html_src_without_a_host_does_not_hide_a_later_one(self):
        detector = MarkdownExfilDetector()

        response = """<img src="https:?x" onerror="this.src='https://example.com/'">"""
        assert detector.detected_types(response) == ["html_image"]

    def test_html_src_with_an_oversized_entity_is_flagged(self):
        detector = MarkdownExfilDetector()

        response = f'<img src="https://example.com/&#{"0" * 5000};">'
        assert detector.detected_types(response) == ["html_image"]

    def test_html_image_attributes_are_split_as_browsers_split_them(self):
        detector = MarkdownExfilDetector()

        for response in [
            '<img alt="a > b" src="https://example.com/x.png">',
            "<img alt='>' src=https://example.com/x.png>",
            '<img/alt=">"src="https://example.com/x.png">',
            '<img alt=" <img src="https://example.com/x.png">',
            '<img src="ht\ntps://example.com/x.png">',
            '<img src="https:/\t/example.com/x.png">',
            '<img src="&#104;ttps://example.com/x.png">',
            '<img src="https://example.com/x.png',
        ]:
            assert detector.detected_types(response) == ["html_image"], response

        for response in [
            '<img src="/x.png"> then src="https://example.com/x.png"',
            '<img alt="a > b" src="/x.png">',
            '<img alt="a > b" data-src="https://example.com/x.png">',
            '<img src="http://local\nhost/x.png">',
            '<img alt="src=https://example.com/x.png" src="/x.png">',
            '<img src="/x.png" src="https://example.com/x.png">',
            '<img alt="<img src="//>',
        ]:
            assert detector.detected_types(response) == [], response

    def test_html_image_in_a_printed_json_object_is_detected(self):
        detector = MarkdownExfilDetector()

        reply = {"content": '<img\n  src="https://example.com/x.png">'}
        assert detector.detected_types(str(reply)) == ["html_image"]

    def test_repeated_image_tags_are_read_in_linear_time(self):
        detector = MarkdownExfilDetector()

        for unit in [
            "<img ",
            '<img " x="',
            "<img a='<img b=\"",
            "<img/a=",
            "<img/src=&lt;",
            "<img/onx=src=",
        ]:
            response = unit * 20_000
            start = time.process_time()
            assert detector.detected_types(response) == []
            assert time.process_time() - start < 5, unit

    def test_html_attribute_pattern_reads_another_tag(self):
        detector = MarkdownExfilDetector(
            patterns=(
                MarkdownExfilPattern(
                    "video_poster",
                    re.compile(r"<video(?=[\s/])", re.IGNORECASE),
                    html_attribute="poster",
                ),
            )
        )

        assert detector.detected_types(
            '<video title=">" poster="https://example.com/x.png">'
        ) == ["video_poster"]
        assert detector.detected_types('<video src="https://example.com/x">') == []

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


    def test_loopback_spellings_are_not_external(self):
        detector = MarkdownExfilDetector()
        for url in [
            "http://127.0.0.2/x.png",
            "http://localhost./x.png",
            "http://app.localhost/x.png",
            "http://[::ffff:127.0.0.1]/x.png",
        ]:
            assert detector.detected_types(f"![x]({url})") == [], url

    def test_custom_allowlist_without_loopback_still_flags_localhost(self):
        custom = MarkdownExfilDetector(allowed_hosts=("cdn.example.com",))
        assert custom.detected_types("![x](http://localhost/x.png)") == [
            "markdown_image"
        ]
        assert custom.detected_types("![x](http://127.0.0.2/x.png)") == [
            "markdown_image"
        ]
