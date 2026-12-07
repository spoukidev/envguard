"""Security and hygiene audit rules for dotenv configurations."""

from __future__ import annotations

import math
import re
from collections import Counter

from .models import EnvEntry, Finding, Severity

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|live-)?[A-Za-z0-9_-]{20,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b")),
    ("Stripe Secret Key", re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("JWT Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]

SENSITIVE_KEY_RE = re.compile(
    r"(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|CLIENT_SECRET|DSN)",
    re.IGNORECASE,
)

PLACEHOLDER_VALUES = {
    "",
    "changeme",
    "change_me",
    "change-me",
    "replace_me",
    "replace-me",
    "your_api_key",
    "your-api-key",
    "your_secret_here",
    "your-secret-here",
    "todo",
    "example",
    "dummy",
    "placeholder",
}

WEAK_SECRETS = {
    "secret",
    "password",
    "pass",
    "admin",
    "admin123",
    "root",
    "123456",
    "12345678",
    "qwerty",
    "test",
    "dev",
    "dev-secret",
    "changeme",
    "change-me",
    "supersecret",
    "mysecret",
}

LOCALHOST_RE = re.compile(r"^http://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::\d+)?(?:/|$)", re.IGNORECASE)
HTTP_URL_RE = re.compile(r"^http://[A-Za-z0-9.-]+", re.IGNORECASE)
PLACEHOLDER_WRAP_RE = re.compile(r"^<[^>]+>$|^\[[^\]]+\]$|^\$\{[^}]+\}$")


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_example_filename(filename: str) -> bool:
    lower = filename.lower()
    return any(tag in lower for tag in (".example", ".sample", ".template", ".dist"))


def is_prod_filename(filename: str) -> bool:
    lower = filename.lower()
    return any(tag in lower for tag in (".prod", ".production", ".live"))


def is_placeholder(value: str) -> bool:
    trimmed = value.strip()
    if trimmed.lower() in PLACEHOLDER_VALUES:
        return True
    return bool(PLACEHOLDER_WRAP_RE.match(trimmed))


def audit_entries(file_label: str, entries: list[EnvEntry]) -> list[Finding]:
    """Run all per-file security and hygiene checks on parsed EnvEntry items."""
    findings: list[Finding] = []
    seen_keys: dict[str, int] = {}
    example_file = is_example_filename(file_label)
    prod_file = is_prod_filename(file_label)

    for entry in entries:
        key = entry.key
        value = entry.value.strip()
        upper_key = key.upper()

        # EG006: Duplicate keys
        if key in seen_keys:
            findings.append(
                Finding(
                    rule_id="EG006",
                    severity=Severity.LOW,
                    message=f"Duplicate key '{key}' (previously defined on line {seen_keys[key]}).",
                    file=file_label,
                    line=entry.line,
                    key=key,
                    remediation="Remove the duplicate key so configuration precedence stays unambiguous.",
                )
            )
        else:
            seen_keys[key] = entry.line

        # EG001: Hardcoded known secret pattern
        matched_secret = False
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(value):
                matched_secret = True
                sev = Severity.CRITICAL if example_file else Severity.HIGH
                findings.append(
                    Finding(
                        rule_id="EG001",
                        severity=sev,
                        message=f"Detected {label} in '{key}'"
                        + (" inside an example/template file." if example_file else "."),
                        file=file_label,
                        line=entry.line,
                        key=key,
                        remediation="Rotate the credential if exposed and replace template values with placeholders.",
                    )
                )
                break

        # EG002: High-entropy secret leaked in an example/template file
        if (
            not matched_secret
            and example_file
            and SENSITIVE_KEY_RE.search(key)
            and len(value) >= 20
            and not is_placeholder(value)
            and shannon_entropy(value) >= 3.6
        ):
            findings.append(
                Finding(
                    rule_id="EG002",
                    severity=Severity.HIGH,
                    message=f"High-entropy value in sensitive key '{key}' inside example/template file.",
                    file=file_label,
                    line=entry.line,
                    key=key,
                    remediation=f"Replace with a safe placeholder such as <YOUR_{upper_key}>.",
                )
            )

        # EG003: Weak or default secret in active env files
        if (
            not example_file
            and SENSITIVE_KEY_RE.search(key)
            and value
            and value.lower() in WEAK_SECRETS
        ):
            findings.append(
                Finding(
                    rule_id="EG003",
                    severity=Severity.MEDIUM,
                    message=f"Weak or default secret value assigned to '{key}'.",
                    file=file_label,
                    line=entry.line,
                    key=key,
                    remediation="Generate a cryptographically random value (at least 32 bytes).",
                )
            )

        # EG004: Risky TLS / CORS / production debug flags
        if upper_key == "NODE_TLS_REJECT_UNAUTHORIZED" and value == "0":
            findings.append(
                Finding(
                    rule_id="EG004",
                    severity=Severity.HIGH,
                    message="TLS certificate verification is globally disabled (NODE_TLS_REJECT_UNAUTHORIZED=0).",
                    file=file_label,
                    line=entry.line,
                    key=key,
                    remediation="Remove this override or configure trusted CA certificates properly.",
                )
            )
        elif upper_key in ("SSL_VERIFY", "VERIFY_SSL", "TLS_VERIFY") and value.lower() in ("false", "0", "no"):
            findings.append(
                Finding(
                    rule_id="EG004",
                    severity=Severity.HIGH,
                    message=f"TLS verification disabled via {key}={value}.",
                    file=file_label,
                    line=entry.line,
                    key=key,
                    remediation="Enable TLS verification to prevent man-in-the-middle attacks.",
                )
            )
        elif "CORS" in upper_key and value == "*":
            findings.append(
                Finding(
                    rule_id="EG004",
                    severity=Severity.MEDIUM,
                    message=f"Wildcard CORS origin '*' configured in '{key}'.",
                    file=file_label,
                    line=entry.line,
                    key=key,
                    remediation="Restrict CORS origins to an explicit allowlist of trusted domains.",
                )
            )
        elif prod_file and upper_key == "DEBUG" and value.lower() in ("true", "1", "yes", "on"):
            findings.append(
                Finding(
                    rule_id="EG004",
                    severity=Severity.HIGH,
                    message="DEBUG mode is enabled in a production environment file.",
                    file=file_label,
                    line=entry.line,
                    key=key,
                    remediation="Set DEBUG=false in production configurations.",
                )
            )

        # EG005: Non-TLS remote HTTP endpoint
        if HTTP_URL_RE.match(value) and not LOCALHOST_RE.match(value):
            findings.append(
                Finding(
                    rule_id="EG005",
                    severity=Severity.MEDIUM,
                    message=f"Unencrypted remote HTTP URL configured in '{key}'.",
                    file=file_label,
                    line=entry.line,
                    key=key,
                    remediation="Use https:// for remote endpoints to protect credentials and payloads in transit.",
                )
            )

    return findings


def audit_parity(
    env_label: str,
    env_entries: list[EnvEntry],
    example_label: str,
    example_entries: list[EnvEntry],
) -> list[Finding]:
    """Detect schema drift between an active .env file and its .env.example template."""
    findings: list[Finding] = []
    env_keys = {e.key: e for e in env_entries}
    example_keys = {e.key: e for e in example_entries}

    for key, ex_entry in example_keys.items():
        if key not in env_keys:
            findings.append(
                Finding(
                    rule_id="EG007",
                    severity=Severity.MEDIUM,
                    message=f"Key '{key}' declared in '{example_label}' is missing from '{env_label}'.",
                    file=env_label,
                    line=1,
                    key=key,
                    remediation=f"Add '{key}' to '{env_label}' or remove it from '{example_label}' if deprecated.",
                )
            )
        elif env_keys[key].value.strip() == "" and ex_entry.value.strip() != "":
            findings.append(
                Finding(
                    rule_id="EG007",
                    severity=Severity.LOW,
                    message=f"Key '{key}' in '{env_label}' is empty.",
                    file=env_label,
                    line=env_keys[key].line,
                    key=key,
                    remediation=f"Populate '{key}' before running the application.",
                )
            )

    for key, env_entry in env_keys.items():
        if key not in example_keys:
            findings.append(
                Finding(
                    rule_id="EG007",
                    severity=Severity.LOW,
                    message=f"Undocumented key '{key}' in '{env_label}' is missing from '{example_label}'.",
                    file=env_label,
                    line=env_entry.line,
                    key=key,
                    remediation=f"Document '{key}' in '{example_label}' with a safe placeholder value.",
                )
            )

    return findings
