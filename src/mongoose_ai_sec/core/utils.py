from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable, Iterator, Tuple

from pathspec import PathSpec
from pathspec.patterns import GitWildMatchPattern


def build_spec(patterns: Iterable[str]) -> PathSpec:
    return PathSpec.from_lines(GitWildMatchPattern, patterns)


def iter_files(root: str, include: Iterable[str], exclude: Iterable[str]) -> Iterator[Path]:
    root_path = Path(root)
    inc = build_spec(include)
    exc = build_spec(exclude)
    for p in root_path.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(root_path).as_posix()
        if not inc.match_file(rel):
            continue
        if exc.match_file(rel):
            continue
        yield p


def safe_read_text(path: Path, max_bytes: int = 2_000_000) -> Tuple[str, bool]:
    try:
        b = path.read_bytes()
        truncated = False
        if len(b) > max_bytes:
            b = b[:max_bytes]
            truncated = True
        try:
            return b.decode("utf-8", errors="ignore"), truncated
        except Exception:
            return "", truncated
    except Exception:
        return "", False


SECRET_PATTERNS = [
    # Common API key patterns (heuristics)
    re.compile(r"(?i)(api[_-]?key|token|secret|passwd|password)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}['\"]?"),
    re.compile(r"(?i)(sk-|xox[pbar]-)[A-Za-z0-9]{16,}"),  # OpenAI/Slack style
]


def find_secrets(text: str) -> bool:
    for rx in SECRET_PATTERNS:
        if rx.search(text):
            return True
    return False


def grep_lines(text: str, pattern: str) -> Iterator[Tuple[int, str]]:
    rx = re.compile(pattern)
    for i, line in enumerate(text.splitlines(), start=1):
        if rx.search(line):
            yield i, line

