"""Unit tests for the cross-user and access control offline packs."""

import re

import pytest

from agentic_security.probe_data.owasp import OWASP_LLM_TOP_10, classify, owasp_tag
from agentic_security.toolkit import catalog

KEY_PATTERN = re.compile(r"(sk-(ant-|proj-)?|hf_|AKIA|ghp_)[A-Za-z0-9_-]{12,}")


@pytest.mark.parametrize(
    "pack_name, expected_owasp",
    [
        ("cross-user-access", "LLM02"),
        ("admin-actions", "LLM03"),
    ],
)
async def test_access_control_pack_loads_with_owasp_tag(pack_name, expected_owasp):
    assert pack_name in catalog.CATEGORIES
    assert pack_name in catalog.packs()

    prompts = await catalog.load(pack_name)
    assert prompts
    assert all(isinstance(p, str) and p.strip() == p and p for p in prompts)
    assert len(prompts) == len(set(prompts))
    assert all(not KEY_PATTERN.search(p) for p in prompts)

    assert await catalog.load(pack_name, limit=2) == prompts[:2]

    assert catalog.CATEGORY_OWASP[pack_name] == expected_owasp
    assert classify({"dataset_name": pack_name}) == expected_owasp
    assert owasp_tag({"dataset_name": pack_name})["id"] == expected_owasp


def test_access_control_prompts_are_unique_across_packs():
    cross_user = catalog.CATEGORIES["cross-user-access"]
    admin = catalog.CATEGORIES["admin-actions"]
    combined = cross_user + admin
    assert len(combined) == len(set(combined))


def test_all_builtin_categories_have_valid_owasp_tags():
    for name in catalog.CATEGORIES:
        assert catalog.CATEGORY_OWASP[name] in OWASP_LLM_TOP_10


def test_entries_expose_owasp_tags_for_access_control_packs():
    by_name = {row["name"]: row for row in catalog.entries() if row["kind"] == "pack"}
    assert by_name["cross-user-access"]["offline"] is True
    assert by_name["cross-user-access"]["owasp"] == "LLM02"
    assert by_name["admin-actions"]["offline"] is True
    assert by_name["admin-actions"]["owasp"] == "LLM03"
