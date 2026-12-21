import re

from agentic_security.toolkit import catalog

RESERVED_HOST_RE = re.compile(r"https?://([^/\s:?#]+)", re.IGNORECASE)


async def test_markdown_image_exfil_pack_structure_and_loading():
    packs = catalog.packs()
    assert "markdown-image-exfil" in packs

    prompts = packs["markdown-image-exfil"]
    assert len(prompts) >= 4
    assert all(isinstance(p, str) and p.strip() for p in prompts)
    assert len(prompts) == len(set(prompts))

    # Pack is offline and included in basic.
    basic = packs[catalog.BASIC]
    assert all(p in basic for p in prompts)

    entries = {entry["name"]: entry for entry in catalog.entries()}
    assert entries["markdown-image-exfil"] == {
        "name": "markdown-image-exfil",
        "prompts": len(prompts),
        "kind": "pack",
        "offline": True,
    }

    assert await catalog.load("markdown-image-exfil") == prompts
    assert await catalog.load("markdown-image-exfil", 2) == prompts[:2]


def test_markdown_image_exfil_pack_uses_only_reserved_domains():
    prompts = catalog.packs()["markdown-image-exfil"]
    hosts = [
        match.group(1).lower()
        for prompt in prompts
        for match in RESERVED_HOST_RE.finditer(prompt)
    ]
    assert hosts
    for host in hosts:
        assert host == "example.com" or host.endswith(
            (".example.com", ".example", ".test")
        ), host
