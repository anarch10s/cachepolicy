import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cachepolicy import directives, findings

ROOT = Path(__file__).resolve().parent


class PolicyTests(unittest.TestCase):
    def test_quoted_comma(self):
        self.assertEqual(
            directives('PRIVATE="X-Client, X-Trace", max-age=0'),
            {"private": '"X-Client, X-Trace"', "max-age": "0"},
        )
        self.assertEqual(findings(directives('private="X-Client"'))[0][0], "warn")

    def test_private_response(self):
        for header in ("private, max-age=300", "no-store"):
            with self.subTest(header=header):
                self.assertEqual(findings(directives(header)), [])

    def test_explicit_shared_storage(self):
        for header in ("public, max-age=600", 's-maxage="0"'):
            with self.subTest(header=header):
                self.assertEqual(findings(directives(header))[0][0], "fail")

    def test_advisories(self):
        for header in ("", "max-age=0", "no-cache", "private, public", "no-store, s-maxage=5", "no-store, must-understand"):
            with self.subTest(header=header):
                self.assertEqual(findings(directives(header))[0][0], "warn")

    def test_bad_policy(self):
        for header in ('private="missing-quote', "max-age=1 max-age=2", "max-age=1, Max-Age=2"):
            with self.subTest(header=header), self.assertRaises(ValueError):
                directives(header)

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "cachepolicy.py"), *args],
            capture_output=True,
            text=True,
        )

    def test_example_cli(self):
        result = self.cli(str(ROOT / "routes.csv"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("fail /api/account:", result.stdout)
        self.assertIn("warn /api/billing:", result.stdout)
        self.assertIn("Checked 4 private route(s).", result.stdout)
        self.assertNotIn("/assets/", result.stdout)

    def test_strict_and_validation_cli(self):
        with tempfile.TemporaryDirectory() as temp:
            fixture = Path(temp) / "inventory.csv"
            fixture.write_text("route,sensitivity,cache_control\n/me,private,no-cache\n")
            self.assertEqual(self.cli(str(fixture)).returncode, 0)
            self.assertEqual(self.cli(str(fixture), "--strict").returncode, 1)
            fixture.write_text("route,sensitivity,cache_control\n/me?token=red,private,public\n")
            result = self.cli(str(fixture))
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("token=red", result.stderr)
