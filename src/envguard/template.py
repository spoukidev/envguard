"""Generate sanitized .env.example templates from an existing .env file."""

from __future__ import annotations

import re
from pathlib import Path

from .rules import SECRET_PATTERNS, SENSITIVE_KEY_RE, shannon_entropy

_ASSIGN_RE = re.compile(r"^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.*)$")
_BENIGN_VALUES = {"true", "false", "0", "1", "development", "production", "staging", "info", "debug", "warn"}


def _should_redact(key: str, value: str) -> bool:
    unquoted = value.strip().strip("'\"")
    if not unquoted:
        return False
    if SENSITIVE_KEY_RE.search(key):
        return True
    if any(pattern.search(unquoted) for _, pattern in SECRET_PATTERNS):
        return True
    if unquoted.lower() in _BENIGN_VALUES or unquoted.isdigit():
        return False
    if len(unquoted) >= 24 and shannon_entropy(unquoted) >= 3.8:
        return True
    return False


def scrub_env_text(text: str) -> str:
    """Scrub secret values while preserving comments, order, and safe defaults."""
    output_lines: list[str] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            output_lines.append(raw_line)
            continue

        match = _ASSIGN_RE.match(raw_line)
        if not match:
            output_lines.append(raw_line)
            continue

        prefix, key, sep, value = match.groups()
        if _should_redact(key, value):
            output_lines.append(f"{prefix}{key}{sep}<YOUR_{key.upper()}>")
        else:
            output_lines.append(raw_line)

    return "\n".join(output_lines) + ("\n" if text.endswith("\n") else "")


def generate_template(source: Path, destination: Path | None = None) -> str:
    """Create a sanitized template string and optionally write it to disk."""
    raw = source.read_text(encoding="utf-8", errors="replace")
    scrubbed = scrub_env_text(raw)
    if destination is not None:
        destination.write_text(scrubbed, encoding="utf-8")
    return scrubbed
