import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from api.index import analyze_source, require_api_key

class ScannerTests(unittest.TestCase):
    def test_detects_multiple_risky_patterns(self):
        source = 'password = "this-is-a-long-secret-value"\neval(user_input)\nrequests.get(url, verify=False)'
        results = analyze_source(source)
        ids = {item.rule_id for item in results}
        self.assertIn("ZF001", ids)
        self.assertIn("ZF003", ids)
        self.assertIn("ZF006", ids)

    def test_ignores_blank_and_comment_lines(self):
        results = analyze_source("# eval(untrusted)\n\n# password = \"not-a-real-secret\"")
        self.assertEqual(results, [])

    def test_line_numbers_are_reported(self):
        results = analyze_source("safe = True\neval(user_input)")
        self.assertEqual(results[0].line, 2)

    def test_api_key_fails_closed_when_missing(self):
        old = os.environ.pop("ZEROFIND_API_KEY", None)
        try:
            with self.assertRaises(Exception) as ctx:
                require_api_key("Bearer " + "x" * 40)
            self.assertEqual(getattr(ctx.exception, "status_code", None), 503)
        finally:
            if old is not None:
                os.environ["ZEROFIND_API_KEY"] = old

if __name__ == "__main__":
    unittest.main()
