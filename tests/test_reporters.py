from __future__ import annotations

import json
import unittest

from envguard.models import Finding, ScanResult, Severity
from envguard.reporters import format_json, format_sarif, format_text


class TestReporters(unittest.TestCase):
    def setUp(self) -> None:
        self.result = ScanResult(
            files_scanned=[".env"],
            findings=[
                Finding(
                    rule_id="EG004",
                    severity=Severity.HIGH,
                    message="TLS verification disabled.",
                    file=".env",
                    line=4,
                    key="SSL_VERIFY",
                    remediation="Set SSL_VERIFY=true.",
                )
            ],
        )

    def test_text_formatter_includes_rule_and_fix(self) -> None:
        output = format_text(self.result)
        self.assertIn("[HIGH] EG004 .env:4", output)
        self.assertIn("Set SSL_VERIFY=true.", output)

    def test_json_formatter_outputs_valid_schema(self) -> None:
        data = json.loads(format_json(self.result))
        self.assertEqual(data["tool"], "envguard")
        self.assertEqual(data["summary"]["high"], 1)
        self.assertEqual(len(data["findings"]), 1)

    def test_sarif_formatter_outputs_sarif_2_1_0(self) -> None:
        sarif = json.loads(format_sarif(self.result))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "EG004")
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "error")


if __name__ == "__main__":
    unittest.main()
