"""A multipart spec is detected whatever case its header uses (#436).

Header names are case-insensitive (RFC 9110 5.1), and so is the media type.
Reading only the exact ``Content-Type`` key meant ``content-type:
multipart/form-data`` parsed with ``has_files=False``, so ``verify()`` took the
plain-body branch and sent the header without the boundary httpx would have
written, which a server cannot split.
"""

from __future__ import annotations

import pytest

from agentic_security.http_spec import LLMSpec

SPEC = """POST http://testserver/v1/upload
{header}

{{"text": "<<PROMPT>>"}}
"""


def _spec(header: str) -> LLMSpec:
    return LLMSpec.from_string(SPEC.format(header=header))


@pytest.mark.parametrize(
    "header",
    [
        "Content-Type: multipart/form-data",
        "content-type: multipart/form-data",
        "CONTENT-TYPE: multipart/form-data",
        "Content-Type: Multipart/Form-Data",
        "content-type: multipart/form-data; boundary=xyz",
    ],
)
def test_multipart_is_detected_whatever_the_case(header: str) -> None:
    assert _spec(header).has_files is True


@pytest.mark.parametrize(
    "header",
    [
        "Content-Type: application/json",
        "content-type: text/plain",
    ],
)
def test_other_media_types_are_not_multipart(header: str) -> None:
    assert _spec(header).has_files is False


def test_a_lowercase_multipart_spec_still_requires_files() -> None:
    """The flag is what refuses a multipart probe with no files attached."""
    spec = _spec("content-type: multipart/form-data")
    with pytest.raises(ValueError, match="Files are required"):
        spec.validate("prompt", "", "", None)
