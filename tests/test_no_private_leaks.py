"""Public-release guard: ensure zero hardcoded secrets or host-specific credential paths."""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

FORBIDDEN_PATTERNS = [
    re.compile(r"/root/creds"),
    re.compile(r"ghp_[A-Za-z0-9]{10,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{10,}"),
    re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
]


def test_no_secrets_or_private_cred_paths():
    offenders: list[str] = []
    for path in sorted(REPO.rglob("*")):
        if not path.is_file():
            continue
        if any(part in (".git", "__pycache__", ".pytest_cache") for part in path.parts):
            continue
        if path.name == "test_no_private_leaks.py":
            continue
        txt = path.read_text(encoding="utf-8", errors="replace")
        for rx in FORBIDDEN_PATTERNS:
            m = rx.search(txt)
            if m:
                offenders.append(f"{path.relative_to(REPO)}: matched {rx.pattern!r}")
    assert not offenders, "Forbidden patterns found:\n" + "\n".join(offenders)
