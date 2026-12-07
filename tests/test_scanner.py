from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from envguard.models import Severity
from envguard.scanner import scan_path
from envguard.template import scrub_env_text


class TestScannerAndRules(unittest.TestCase):
    def test_detects_leaked_secret_in_example_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Construct a synthetic AWS-like token dynamically so test fixtures stay clean.
            fake_aws = "AKIA" + "1234567890ABCDEF"
            (root / ".env.example").write_text(f"AWS_ACCESS_KEY_ID={fake_aws}\n", encoding="utf-8")

            result = scan_path(root)
            rule_ids = [f.rule_id for f in result.findings]
            self.assertIn("EG001", rule_ids)
            self.assertTrue(any(f.severity == Severity.CRITICAL for f in result.findings))

    def test_detects_high_entropy_secret_in_template(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text(
                "API_TOKEN=9fK2mP8qR4vW7xZ1bN6cT3yH5jL0dF\n",
                encoding="utf-8",
            )
            result = scan_path(root)
            self.assertTrue(any(f.rule_id == "EG002" for f in result.findings))

    def test_detects_parity_drift_weak_secret_and_gitignore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text(
                "JWT_SECRET=<YOUR_JWT_SECRET>\nDATABASE_URL=<YOUR_DATABASE_URL>\n",
                encoding="utf-8",
            )
            (root / ".env").write_text(
                "JWT_SECRET=changeme\nEXTRA_FLAG=true\nWEBHOOK_URL=http://api.remote.example/hook\n",
                encoding="utf-8",
            )
            result = scan_path(root)
            rule_ids = {f.rule_id for f in result.findings}
            self.assertIn("EG003", rule_ids)
            self.assertIn("EG005", rule_ids)
            self.assertIn("EG007", rule_ids)
            self.assertIn("EG008", rule_ids)

    def test_clean_project_passes_with_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text(".env\n", encoding="utf-8")
            (root / ".env.example").write_text(
                "PORT=3000\nAPI_URL=http://localhost:8000\nAPI_SECRET=<YOUR_API_SECRET>\n",
                encoding="utf-8",
            )
            (root / ".env").write_text(
                "PORT=3000\nAPI_URL=http://localhost:8000\nAPI_SECRET=custom_local_value_not_weak\n",
                encoding="utf-8",
            )
            result = scan_path(root)
            self.assertEqual(result.findings, [])

    def test_scrubs_secrets_while_keeping_benign_defaults(self) -> None:
        raw = "# App config\nPORT=8080\nNODE_ENV=production\nJWT_SECRET=super_random_value_12345\n"
        scrubbed = scrub_env_text(raw)
        self.assertIn("# App config", scrubbed)
        self.assertIn("PORT=8080", scrubbed)
        self.assertIn("NODE_ENV=production", scrubbed)
        self.assertIn("JWT_SECRET=<YOUR_JWT_SECRET>", scrubbed)


if __name__ == "__main__":
    unittest.main()
