from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from envguard.cli import main


class TestCli(unittest.TestCase):
    def test_scan_exits_nonzero_when_threshold_met(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.production").write_text("DEBUG=true\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["scan", str(root), "--fail-on", "high", "--no-gitignore-check"])
            self.assertEqual(code, 1)
            self.assertIn("EG004", buf.getvalue())

    def test_template_subcommand_writes_sanitized_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / ".env"
            out = root / ".env.example"
            src.write_text("PORT=4000\nAPI_KEY=real_secret_value_xyz\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["template", str(src), "-o", str(out)])
            self.assertEqual(code, 0)
            written = out.read_text(encoding="utf-8")
            self.assertIn("PORT=4000", written)
            self.assertIn("API_KEY=<YOUR_API_KEY>", written)


if __name__ == "__main__":
    unittest.main()
