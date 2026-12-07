from __future__ import annotations

import unittest

from envguard.parser import parse_env_text


class TestParser(unittest.TestCase):
    def test_parses_standard_quoted_and_export_entries(self) -> None:
        text = """
        # Comment line
        APP_ENV=production
        export API_PORT=8080 # inline comment
        SECRET_KEY="quoted # not comment"
        SINGLE='hello world'
        """
        entries = parse_env_text(text)
        mapping = {e.key: e.value for e in entries}
        self.assertEqual(mapping["APP_ENV"], "production")
        self.assertEqual(mapping["API_PORT"], "8080")
        self.assertEqual(mapping["SECRET_KEY"], "quoted # not comment")
        self.assertEqual(mapping["SINGLE"], "hello world")

    def test_preserves_line_numbers(self) -> None:
        entries = parse_env_text("# header\n\nFOO=bar\nBAZ=qux\n")
        self.assertEqual([(e.key, e.line) for e in entries], [("FOO", 3), ("BAZ", 4)])


if __name__ == "__main__":
    unittest.main()
