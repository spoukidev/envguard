"""Output formatters for terminal text, JSON, and SARIF 2.1.0."""

from __future__ import annotations

import json

from . import __version__
from .models import ScanResult

RULE_DESCRIPTIONS: dict[str, str] = {
    "EG001": "Hardcoded secret token or private key detected",
    "EG002": "High-entropy secret value committed in example/template env file",
    "EG003": "Weak or default secret value used in active env file",
    "EG004": "Risky security flag (TLS bypass, wildcard CORS, or prod debug mode)",
    "EG005": "Unencrypted remote HTTP endpoint configured",
    "EG006": "Duplicate environment variable key in the same file",
    "EG007": "Schema parity drift between .env and .env.example",
    "EG008": "Active .env file is not excluded in .gitignore",
}


def format_text(result: ScanResult) -> str:
    lines: list[str] = [
        f"EnvGuard v{__version__} — scanned {len(result.files_scanned)} file(s)",
    ]

    if not result.findings:
        lines.append("PASS: No security or hygiene issues found.")
        return "\n".join(lines)

    counts = result.counts_by_severity()
    summary = ", ".join(f"{sev}: {counts[sev]}" for sev in ("critical", "high", "medium", "low"))
    lines.append(f"Findings ({len(result.findings)}): {summary}")
    lines.append("")

    for finding in result.findings:
        sev = finding.severity.value.upper()
        lines.append(f"[{sev}] {finding.rule_id} {finding.file}:{finding.line} — {finding.message}")
        if finding.remediation:
            lines.append(f"  Fix: {finding.remediation}")

    return "\n".join(lines)


def format_json(result: ScanResult) -> str:
    payload = {
        "tool": "envguard",
        "version": __version__,
        "files_scanned": result.files_scanned,
        "summary": result.counts_by_severity(),
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(payload, indent=2)


def format_sarif(result: ScanResult) -> str:
    rules = [
        {
            "id": rule_id,
            "shortDescription": {"text": desc},
        }
        for rule_id, desc in sorted(RULE_DESCRIPTIONS.items())
    ]

    sarif_results = [
        {
            "ruleId": finding.rule_id,
            "level": finding.severity.sarif_level,
            "message": {"text": finding.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.file},
                        "region": {"startLine": max(1, finding.line)},
                    }
                }
            ],
        }
        for finding in result.findings
    ]

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "EnvGuard",
                        "version": __version__,
                        "informationUri": "https://github.com/spoukidev/envguard",
                        "rules": rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
