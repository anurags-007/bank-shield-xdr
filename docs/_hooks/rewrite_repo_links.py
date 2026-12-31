"""MkDocs build hook rewriting repo-relative links outside `docs/` to GitHub blob/tree URLs.

Raw markdown files in `docs/` keep repository-relative links (e.g. `../LICENSE`,
`../backend/app/main.py`) for local IDE navigation, while the static GitHub Pages
site only deploys `docs/`. This hook prevents HTTP 404 broken links on GitHub Pages
without altering the source markdown files on disk.
"""

from __future__ import annotations

import pathlib
import re

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DOCS_ROOT = REPO_ROOT / "docs"
GITHUB_BASE = "https://github.com/anurags-007/bank-shield-xdr"

_MD_LINK_RE = re.compile(r"(\[[^\]]+\]\()([^)#\s]+)((?:#[^)]*)?\))")


def on_page_markdown(markdown: str, page, config, files) -> str:
    src_file = pathlib.Path(page.file.abs_src_path).resolve()
    parent_dir = src_file.parent

    def _rewrite(match: re.Match[str]) -> str:
        prefix, target, suffix = match.groups()
        if target.startswith(("http://", "https://", "mailto:", "ftp://", "/")):
            return match.group(0)
        resolved = (parent_dir / target).resolve()
        if resolved.is_relative_to(DOCS_ROOT):
            return match.group(0)
        if not resolved.exists() or not resolved.is_relative_to(REPO_ROOT):
            return match.group(0)
        rel_repo = resolved.relative_to(REPO_ROOT).as_posix()
        kind = "tree" if resolved.is_dir() else "blob"
        return f"{prefix}{GITHUB_BASE}/{kind}/main/{rel_repo}{suffix}"

    return _MD_LINK_RE.sub(_rewrite, markdown)
