"""Strict .env file parser with line numbers and duplicate tracking."""

from __future__ import annotations

import re
from pathlib import Path

from .models import EnvEntry

_KEY_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")


def _strip_unquoted_comment(value: str) -> str:
    """Remove trailing `# comment` when preceded by whitespace."""
    for idx, ch in enumerate(value):
        if ch == "#" and idx > 0 and value[idx - 1].isspace():
            return value[:idx].rstrip()
    return value.strip()


def parse_env_text(text: str) -> list[EnvEntry]:
    """Parse dotenv content into ordered EnvEntry records."""
    entries: list[EnvEntry] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        match = _KEY_RE.match(stripped)
        if not match:
            continue

        key = match.group(1)
        raw_val = match.group(2).strip()
        quoted = False

        if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("'", '"'):
            quoted = True
            value = raw_val[1:-1]
        else:
            value = _strip_unquoted_comment(raw_val)

        entries.append(
            EnvEntry(
                key=key,
                value=value,
                line=line_no,
                raw_line=raw_line,
                quoted=quoted,
            )
        )

    return entries


def parse_env_file(path: Path) -> list[EnvEntry]:
    """Read and parse a dotenv file from disk."""
    return parse_env_text(path.read_text(encoding="utf-8", errors="replace"))
