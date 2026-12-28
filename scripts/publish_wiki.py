#!/usr/bin/env python3
"""Copy the docs committed on origin/main to the GitHub wiki.

    poetry run python scripts/publish_wiki.py          # dry run: build and list the pages
    poetry run python scripts/publish_wiki.py --push   # commit and push them to the wiki

Only committed files are read, so a draft in your working tree is never published.
Pages added by hand in the wiki are left alone.
"""

import posixpath
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from cyclopts import App

DOCS = "docs/"
# Lists the pages this script wrote, so that it only removes its own.
MANIFEST = ".published"
# A Markdown link or image: the text in brackets, the target, an optional title.
LINK = re.compile(r'(!?)\[((?:[^\[\]]|\[[^\]]*\])*)\]\(([^)\s]+)((?:\s+"[^"]*")?)\)')


def git(*args: str, cwd: str | Path | None = None) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout


def page_name(path: str) -> str:
    """Wiki pages share one folder, and the front page is called Home."""
    stem = path.removeprefix(DOCS).removesuffix(".md")
    return "Home" if stem == "index" else stem.replace("/", "-")


def rewrite_links(text: str, path: str, pages: dict[str, str], web: str) -> str:
    """Point links between docs at wiki pages, and other relative links at GitHub."""

    def replace(match: re.Match) -> str:
        image, label, target, title = match.groups()
        if re.match(r"[a-z][a-z0-9+.-]*:|#|/", target, re.IGNORECASE):
            return match.group(0)
        file, mark, anchor = target.partition("#")
        full = posixpath.normpath(posixpath.join(posixpath.dirname(path), file))
        if full in pages and not image:
            url = pages[full]
        else:
            url = f"{web}/{'raw' if image else 'blob'}/main/{full}"
        return f"{image}[{label}]({url}{mark}{anchor}{title})"

    # Links shown inside code are examples, so fenced blocks are left as they are.
    parts = re.split(r"(^```.*?^```[^\n]*$)", text, flags=re.MULTILINE | re.DOTALL)
    return "".join(
        part if part.startswith("```") else LINK.sub(replace, part) for part in parts
    )


def build(ref: str, web: str, out: Path) -> list[str]:
    """Write one wiki page for every doc committed at ``ref``; return the names."""
    paths = [
        path
        for path in git("ls-tree", "-r", "--name-only", ref, DOCS).splitlines()
        if path.endswith(".md")
    ]
    pages = {path: page_name(path) for path in paths}
    if len(set(pages.values())) != len(pages):
        sys.exit("Two docs would get the same wiki page name.")
    for path, name in pages.items():
        text = git("show", f"{ref}:{path}")
        (out / f"{name}.md").write_text(
            rewrite_links(text, path, pages, web), encoding="utf-8"
        )
    names = sorted(pages.values(), key=lambda n: (n != "Home", n.casefold()))
    sidebar = "".join(f"- [{n}]({n})\n" for n in names)
    (out / "_Sidebar.md").write_text(sidebar, encoding="utf-8")
    return [f"{name}.md" for name in [*names, "_Sidebar"]]


app = App(help=__doc__, help_format="plaintext")


@app.default
def main(*, push: bool = False, ref: str = "origin/main") -> None:
    """Build the wiki pages from the committed docs.

    Args:
        push (bool): Commit and push the pages to the wiki.
        ref (str): The commit to publish.
    """
    remote = git("remote", "get-url", "origin").strip().removesuffix(".git")
    web = re.sub(r"^git@([^:]+):", r"https://\1/", remote)
    if ref == "origin/main":
        git("fetch", "--quiet", "origin", "main")
    commit = git("rev-parse", "--short", ref).strip()

    if not push:
        out = Path(tempfile.mkdtemp(prefix="wiki-"))
        written = build(ref, web, out)
        print(f"Dry run of {commit}: {len(written)} pages in {out}")
        print("\n".join(written))
        print("Run again with --push to publish them.")
        return

    with tempfile.TemporaryDirectory() as tmp:
        wiki = Path(tmp) / "wiki"
        try:
            git("clone", "--quiet", f"{remote}.wiki.git", str(wiki))
        except subprocess.CalledProcessError as exc:
            sys.exit(
                f"{exc.stderr.strip()}\nIf the wiki is new, create its first page "
                f"at {web}/wiki and run this again."
            )
        manifest = wiki / MANIFEST
        old = manifest.read_text().splitlines() if manifest.exists() else []
        written = build(ref, web, wiki)
        for name in set(old) - set(written):
            (wiki / Path(name).name).unlink(missing_ok=True)
        manifest.write_text("\n".join(written) + "\n")
        git("add", "--all", cwd=wiki)
        if not git("status", "--porcelain", cwd=wiki).strip():
            print(f"The wiki already matches {commit}.")
            return
        git("commit", "--quiet", "-m", f"docs: sync from {commit}", cwd=wiki)
        git("push", "--quiet", cwd=wiki)
        print(f"Published {len(written)} pages from {commit} to {web}/wiki")


if __name__ == "__main__":
    app()
