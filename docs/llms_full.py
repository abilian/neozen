"""Write src/llms-full.txt: every documentation page, as one Markdown file.

Pages come in the order of the navigation in zensical.toml, each headed by
its URL. Front matter is dropped and relative links to other pages become
absolute, so they still resolve once the pages share a single file.

    uv run python llms_full.py          # write the file
    uv run python llms_full.py --check  # exit 1 if the committed file is stale
"""

from __future__ import annotations

import re
import sys
import tomllib
from collections.abc import Iterator
from pathlib import Path
from posixpath import dirname, normpath
from typing import Any

DOCS = Path(__file__).parent
SRC = DOCS / "src"
OUTPUT = SRC / "llms-full.txt"

# A Markdown link target to a page: `](path.md)` or `](path.md#anchor)`.
_PAGE_LINK = re.compile(r"\]\((?!https?:|/|#)([^)\s#]+\.md)(#[^)\s]*)?\)")


def _pages(nav: list[Any]) -> Iterator[str]:
    """The page paths of the navigation, in order."""
    for entry in nav:
        for value in entry.values():
            if isinstance(value, str):
                yield value
            else:
                yield from _pages(value)


def _url(site_url: str, page: str) -> str:
    """The published URL of a page (directory URLs: `a/b.md` -> `a/b/`)."""
    path = page.removesuffix(".md")
    path = path.removesuffix("index")
    return site_url + (path + "/" if path and not path.endswith("/") else path)


def _content(site_url: str, page: str) -> str:
    text = (SRC / page).read_text()
    if text.startswith("---\n"):
        text = text.split("\n---\n", 1)[1]

    def absolute(match: re.Match[str]) -> str:
        target = normpath(f"{dirname(page)}/{match.group(1)}").lstrip("./")
        return f"]({_url(site_url, target)}{match.group(2) or ''})"

    return _PAGE_LINK.sub(absolute, text).strip()


def render() -> str:
    config = tomllib.loads((DOCS / "zensical.toml").read_text())["project"]
    site_url = config["site_url"]
    header = (
        f"# {config['site_name']}\n\n> {config['site_description']}\n\n"
        f"Every page of {site_url}, in the order of its navigation. "
        f"The index is {site_url}llms.txt."
    )
    sections = [
        f"Source: {_url(site_url, page)}\n\n{_content(site_url, page)}"
        for page in _pages(config["nav"])
    ]
    return "\n\n---\n\n".join([header, *sections]) + "\n"


if __name__ == "__main__":
    text = render()
    if "--check" in sys.argv:
        if not OUTPUT.exists() or OUTPUT.read_text() != text:
            sys.exit(f"{OUTPUT} is stale: run `uv run python llms_full.py`")
    else:
        OUTPUT.write_text(text)
