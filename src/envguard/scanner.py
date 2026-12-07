"""Directory and file scanner orchestrating EnvGuard audit rules."""

from __future__ import annotations

from pathlib import Path

from .models import Finding, ScanResult, Severity
from .parser import parse_env_file
from .rules import audit_entries, audit_parity, is_example_filename

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".tox",
}


def is_env_file(path: Path) -> bool:
    name = path.name
    return name == ".env" or name.startswith(".env.")


def discover_env_files(target: Path) -> list[Path]:
    """Find dotenv files under a file or directory target."""
    if target.is_file():
        return [target]

    discovered: list[Path] = []
    for item in sorted(target.rglob("*")):
        if any(part in SKIP_DIRS for part in item.parts):
            continue
        if item.is_file() and is_env_file(item):
            discovered.append(item)
    return discovered


def _gitignore_covers_env(root: Path) -> bool:
    gitignore = root / ".gitignore"
    if not gitignore.is_file():
        return False
    lines = [
        line.strip()
        for line in gitignore.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    return any(
        rule in (".env", ".env*", ".env.*", "*.env", "/.env")
        for rule in lines
    )


def scan_path(
    target: Path,
    *,
    example_file: Path | None = None,
    check_gitignore: bool = True,
) -> ScanResult:
    """Scan a single dotenv file or project directory."""
    result = ScanResult()
    base_dir = target.parent if target.is_file() else target
    env_files = discover_env_files(target)

    parsed_by_path: dict[Path, list] = {}
    for env_path in env_files:
        try:
            rel_label = str(env_path.relative_to(base_dir)).replace("\\", "/")
        except ValueError:
            rel_label = str(env_path)

        result.files_scanned.append(rel_label)
        entries = parse_env_file(env_path)
        parsed_by_path[env_path] = entries
        result.findings.extend(audit_entries(rel_label, entries))

    # Parity check between .env and .env.example
    explicit_example = example_file if example_file and example_file.is_file() else None
    default_example = base_dir / ".env.example"
    chosen_example = explicit_example or (default_example if default_example.is_file() else None)
    primary_env = base_dir / ".env"

    if chosen_example and primary_env.is_file() and primary_env in parsed_by_path:
        example_entries = parsed_by_path.get(chosen_example) or parse_env_file(chosen_example)
        env_label = str(primary_env.relative_to(base_dir)).replace("\\", "/")
        try:
            example_label = str(chosen_example.relative_to(base_dir)).replace("\\", "/")
        except ValueError:
            example_label = str(chosen_example)
        result.findings.extend(
            audit_parity(env_label, parsed_by_path[primary_env], example_label, example_entries)
        )

    # Check .gitignore hygiene when non-example .env files exist in a directory scan
    if check_gitignore and target.is_dir():
        has_active_env = any(not is_example_filename(p.name) for p in env_files)
        if has_active_env and not _gitignore_covers_env(target):
            result.findings.append(
                Finding(
                    rule_id="EG008",
                    severity=Severity.HIGH,
                    message="Active .env file found, but '.env' is not ignored in .gitignore.",
                    file=".gitignore",
                    line=1,
                    key=None,
                    remediation="Add '.env' and '.env.*' (with '!.env.example') to your .gitignore file.",
                )
            )

    result.findings.sort(key=lambda f: (-f.severity.rank, f.file, f.line, f.rule_id))
    return result
