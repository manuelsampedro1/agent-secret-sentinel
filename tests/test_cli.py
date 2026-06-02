import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from agent_secret_sentinel.cli import main, scan_diff


LEAKY_DIFF = """diff --git a/src/config.py b/src/config.py
index 1111111..2222222 100644
--- a/src/config.py
+++ b/src/config.py
@@ -1,2 +1,4 @@
 DEBUG = False
+OPENAI_API_KEY = "sk-abcdefghijklmnopqrstuvwxyz123456"
+WEBHOOK_SECRET = "this-is-a-prod-secret-value"
"""


SAFE_DIFF = """diff --git a/docs/example.md b/docs/example.md
index 1111111..2222222 100644
--- a/docs/example.md
+++ b/docs/example.md
@@ -1,2 +1,3 @@
 # Example
+OPENAI_API_KEY=sk-example-not-real sentinel: allow-secret-example
"""


class SecretSentinelTests(unittest.TestCase):
    def test_detects_likely_secrets(self) -> None:
        result = scan_diff(LEAKY_DIFF)

        self.assertEqual(result.status, "fail")
        self.assertTrue(any(finding.reason == "OpenAI API key pattern" for finding in result.findings))
        self.assertTrue(any(finding.reason == "Generic secret assignment" for finding in result.findings))

    def test_allow_marker_suppresses_safe_examples(self) -> None:
        result = scan_diff(SAFE_DIFF)

        self.assertEqual(result.status, "pass")
        self.assertEqual(result.findings, [])

    def test_min_confidence_filters_medium_findings(self) -> None:
        diff = """diff --git a/.env.example b/.env.example
--- a/.env.example
+++ b/.env.example
@@ -1 +1,2 @@
+TOKEN=exampletokenvalue123
"""
        result = scan_diff(diff, min_confidence="high")

        self.assertEqual(result.status, "pass")

    def test_cli_json_returns_nonzero_for_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "leaky.diff"
            path.write_text(LEAKY_DIFF, encoding="utf-8")
            stream = StringIO()

            with redirect_stdout(stream):
                exit_code = main([str(path), "--format", "json"])

            payload = json.loads(stream.getvalue())

        self.assertEqual(exit_code, 1)
        self.assertEqual(payload["status"], "fail")
        self.assertGreaterEqual(len(payload["findings"]), 2)

    def test_empty_diff_returns_usage_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.diff"
            path.write_text("", encoding="utf-8")

            with redirect_stderr(StringIO()):
                exit_code = main([str(path)])

        self.assertEqual(exit_code, 2)


if __name__ == "__main__":
    unittest.main()

