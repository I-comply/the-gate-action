"""Tests for The Gate's checker (scanner/gate_check.py).

Every fake secret and personal-data value below is assembled at
runtime from pieces, so no complete fake value sits in this file —
the same trick AutoGitHubGuard's suite uses, and the reason this
repo passes its own Gate.
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ENGINE = REPO_ROOT / "scanner" / "gate_check.py"
MIT_TEXT = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")

BASE_README = (
    "# Demo Product\n\n"
    "A small demo product used by the tests.\n\n"
    "Licensed under the MIT License.\n"
)
APP_PY = "print('hello')\n"
# Two test functions, assembled so this file's own text never holds a
# contiguous fixture body the Gate's counter would miscount.
FIXTURE_TESTS = (
    "def " + "test_alpha():\n    assert True\n\n"
    "def " + "test_beta():\n    assert True\n"
)

FAKE_SECRETS = {
    "secret-openai_key": "sk-" + "A" * 24,
    "secret-github_token_classic": "ghp_" + "B" * 36,
    "secret-github_token": "gho_" + "C" * 36,
    "secret-github_fine_grained_pat": "github_pat_" + "D" * 22,
    "secret-private_key": "-----BEGIN " + "PRIVATE KEY-----",
    "secret-aws_access_key": "AKIA" + "E" * 16,
    "secret-slack_token": "xoxb-" + "1" * 12,
    "secret-google_api_key": "AIza" + "G" * 35,
}

FAKE_PII = {
    "personal-data-email": "jane" + "@" + "example" + ".com",
    "personal-data-ssn": "123" + "-45-" + "6789",
    "personal-data-us_phone": "415" + "-555-" + "0132",
}


class GateTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.tree = self.root / "tree"
        self.tree.mkdir()

    def write(self, name, text):
        path = self.tree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def base_tree(self):
        self.write("README.md", BASE_README)
        self.write("LICENSE", MIT_TEXT)
        self.write("app.py", APP_PY)

    def run_gate(self, tree=None, extra=()):
        json_out = self.root / "gate.json"
        md_out = self.root / "gate.md"
        proc = subprocess.run(
            [sys.executable, str(ENGINE),
             "--path", str(tree or self.tree),
             "--output-json", str(json_out),
             "--output-summary", str(md_out), *extra],
            capture_output=True, text=True)
        data = json.loads(json_out.read_text(encoding="utf-8"))
        return proc, data, md_out.read_text(encoding="utf-8")

    def checks(self, data):
        return {f["check"] for f in data["findings"]}


class TestCleanAndPresence(GateTestCase):
    def test_clean_tree_passes(self):
        self.base_tree()
        proc, data, _ = self.run_gate()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(data["verdict"], "PASS")
        self.assertEqual(data["findings"], [])

    def test_missing_licence_blocks(self):
        self.write("README.md", BASE_README)
        self.write("app.py", APP_PY)
        proc, data, _ = self.run_gate()
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(data["verdict"], "BLOCK")
        self.assertIn("licence-missing", self.checks(data))

    def test_missing_readme_flags(self):
        self.write("LICENSE", MIT_TEXT)
        self.write("app.py", APP_PY)
        proc, data, _ = self.run_gate()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(data["verdict"], "PASS WITH FLAGS")
        self.assertIn("readme-missing", self.checks(data))

    def test_licence_conflict_blocks(self):
        self.write("README.md", BASE_README)
        self.write("LICENSE",
                   "Copyright (c) 2026 A. Seller. All rights reserved.\n"
                   "No part of this product may be copied or shared.\n")
        self.write("app.py", APP_PY)
        proc, data, _ = self.run_gate()
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(data["verdict"], "BLOCK")
        self.assertIn("licence-conflict", self.checks(data))


class TestCountedClaims(GateTestCase):
    def counted_tree(self, readme):
        self.write("README.md", readme)
        self.write("LICENSE", MIT_TEXT)
        self.write("app.py", APP_PY)
        self.write("tests/test_demo.py", FIXTURE_TESTS)

    def test_correct_test_count_passes(self):
        self.counted_tree(
            "# Demo Product\n\nIt has 2 tests, all passing.\n\n"
            "Licensed under the MIT License.\n")
        proc, data, _ = self.run_gate()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(data["verdict"], "PASS")

    def test_wrong_test_count_flags(self):
        self.counted_tree(
            "# Demo Product\n\nIt has 99 tests, all passing.\n\n"
            "Licensed under the MIT License.\n")
        proc, data, _ = self.run_gate()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(data["verdict"], "PASS WITH FLAGS")
        self.assertIn("claim-count", self.checks(data))

    def test_wrong_file_count_flags(self):
        self.counted_tree(
            "# Demo Product\n\nShips as 99 files in total.\n\n"
            "Licensed under the MIT License.\n")
        proc, data, _ = self.run_gate()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(data["verdict"], "PASS WITH FLAGS")
        self.assertIn("claim-count", self.checks(data))

    def test_perf_claim_flags_once(self):
        self.counted_tree(
            "# Demo Product\n\nIt handles 10,000 files per second.\n\n"
            "Licensed under the MIT License.\n")
        proc, data, _ = self.run_gate()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(data["verdict"], "PASS WITH FLAGS")
        # The number inside a performance claim is judged by the perf
        # pass only — it must not also be "corrected" into a file count.
        self.assertEqual(len(data["findings"]), 1)
        self.assertIn("claim-unverifiable", self.checks(data))


class TestNamedAndVersionClaims(GateTestCase):
    def test_promised_file_absent_flags(self):
        self.write("README.md",
                   BASE_README + "\nRead the `manual.pdf` first.\n")
        self.write("LICENSE", MIT_TEXT)
        self.write("app.py", APP_PY)
        proc, data, _ = self.run_gate()
        self.assertEqual(data["verdict"], "PASS WITH FLAGS")
        self.assertIn("claim-missing-file", self.checks(data))

    def test_promised_module_absent_flags(self):
        self.write("README.md",
                   BASE_README +
                   "\nThis package includes the `frobnicate` helper.\n")
        self.write("LICENSE", MIT_TEXT)
        self.write("app.py", APP_PY)
        proc, data, _ = self.run_gate()
        self.assertEqual(data["verdict"], "PASS WITH FLAGS")
        self.assertIn("claim-missing-module", self.checks(data))

    def test_version_mismatch_flags(self):
        self.write("README.md",
                   "# Demo Product\n\nNow at version 9.9.9, our best "
                   "release yet.\n\nLicensed under the MIT License.\n")
        self.write("LICENSE", MIT_TEXT)
        self.write("app.py", APP_PY)
        self.write("VERSION", "1.2.3\n")
        proc, data, _ = self.run_gate()
        self.assertEqual(data["verdict"], "PASS WITH FLAGS")
        self.assertIn("claim-version", self.checks(data))

    def test_version_match_passes(self):
        self.write("README.md",
                   "# Demo Product\n\nNow at version 1.2.3, our best "
                   "release yet.\n\nLicensed under the MIT License.\n")
        self.write("LICENSE", MIT_TEXT)
        self.write("app.py", APP_PY)
        self.write("VERSION", "1.2.3\n")
        proc, data, _ = self.run_gate()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(data["verdict"], "PASS")


class TestCodeHalf(GateTestCase):
    def test_each_secret_pattern_blocks(self):
        for check, fake in FAKE_SECRETS.items():
            with self.subTest(check=check):
                self.base_tree()
                self.write("config.py", "VALUE = '" + fake + "'\n")
                proc, data, _ = self.run_gate()
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(data["verdict"], "BLOCK")
                self.assertIn(check, self.checks(data))
                (self.tree / "config.py").unlink()

    def test_each_personal_data_type_blocks(self):
        for check, fake in FAKE_PII.items():
            with self.subTest(check=check):
                self.base_tree()
                self.write("notes.txt", "contact: " + fake + "\n")
                proc, data, _ = self.run_gate()
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(data["verdict"], "BLOCK")
                self.assertIn(check, self.checks(data))
                (self.tree / "notes.txt").unlink()


class TestRedaction(GateTestCase):
    def test_redaction_holds_in_all_outputs(self):
        self.base_tree()
        secret = FAKE_SECRETS["secret-openai_key"]
        email = FAKE_PII["personal-data-email"]
        ssn = FAKE_PII["personal-data-ssn"]
        self.write("config.py", "KEY = '" + secret + "'\n")
        self.write("notes.txt", "mail " + email + " id " + ssn + "\n")
        json_out = self.root / "gate.json"
        md_out = self.root / "gate.md"
        proc = subprocess.run(
            [sys.executable, str(ENGINE), "--path", str(self.tree),
             "--output-json", str(json_out),
             "--output-summary", str(md_out)],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        json_text = json_out.read_text(encoding="utf-8")
        md_text = md_out.read_text(encoding="utf-8")
        for surface in (proc.stdout, proc.stderr, json_text, md_text):
            self.assertNotIn(secret, surface)
            self.assertNotIn(email, surface)
            self.assertNotIn(ssn, surface)
        data = json.loads(json_text)
        secret_findings = [f for f in data["findings"]
                           if f["check"].startswith("secret-")]
        self.assertEqual(len(secret_findings), 1)
        self.assertEqual(secret_findings[0]["preview"],
                         secret[:4] + "…")
        pii_findings = [f for f in data["findings"]
                        if f["check"].startswith("personal-data-")]
        self.assertEqual(len(pii_findings), 2)
        for item in pii_findings:
            self.assertNotIn("preview", item)


class TestVerdictSemantics(GateTestCase):
    def test_fail_on_block_false_still_reports_block(self):
        self.base_tree()
        self.write("config.py",
                   "KEY = '" + FAKE_SECRETS["secret-openai_key"] + "'\n")
        proc, data, _ = self.run_gate(extra=("--fail-on-block", "false"))
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(data["verdict"], "BLOCK")
        self.assertEqual(data["blockers"], 1)

    def test_missing_target_error_exit_3(self):
        proc, data, _ = self.run_gate(tree=self.root / "no-such-dir")
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(data["verdict"], "ERROR")


class TestPatternFidelity(GateTestCase):
    """Regression tests for verifier gap 1: the engine's patterns must
    match the Agent Release Gate source verbatim, flags included —
    re.IGNORECASE on the secret patterns, and the source us_phone
    pattern with its digit-boundary guards and optional +1 prefix."""

    def test_lowercase_aws_key_blocks(self):
        # Source compiles the AWS pattern with re.IGNORECASE, so a
        # fully lowercase key ID is caught there; the engine must
        # catch it too. Assembled at runtime so no complete fake
        # value sits in this file.
        self.base_tree()
        self.write("config.py", "KEY = '" + "aki" + "a" + "e" * 16 + "'\n")
        proc, data, _ = self.run_gate()
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(data["verdict"], "BLOCK")
        self.assertIn("secret-aws_access_key", self.checks(data))

    def test_us_phone_plus_one_prefix_blocks(self):
        # Source-positive case: the optional (?:\+?1[\s.-])? prefix.
        # The pattern's own match must span the whole "+1 …" string,
        # prefix included — not just the bare number after it.
        import importlib.util
        spec = importlib.util.spec_from_file_location("gate_check", ENGINE)
        engine = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(engine)
        phone = "+1 " + "415" + "-555-" + "0132"
        match = engine.PII_PATTERNS["us_phone"].search("call " + phone)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(0), phone)
        self.base_tree()
        self.write("notes.txt", "call: " + phone + "\n")
        proc, data, _ = self.run_gate()
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(data["verdict"], "BLOCK")
        self.assertIn("personal-data-us_phone", self.checks(data))

    def test_us_phone_trailing_digit_not_matched(self):
        # Source-negative case: the (?!\d) end guard means a phone
        # shape followed by a fifth trailing digit is NOT a match
        # (the pre-fix simplified pattern matched the first four).
        import importlib.util
        spec = importlib.util.spec_from_file_location("gate_check", ENGINE)
        engine = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(engine)
        not_a_phone = "415" + "-555-" + "0132" + "5"
        self.assertIsNone(
            engine.PII_PATTERNS["us_phone"].search(not_a_phone))
        self.base_tree()
        self.write("notes.txt", "ref: " + not_a_phone + "\n")
        proc, data, _ = self.run_gate()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(data["verdict"], "PASS")
        self.assertEqual(data["findings"], [])


class TestSelfScan(unittest.TestCase):
    def test_own_repo_tree_passes_its_own_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_out = Path(tmp) / "self.json"
            md_out = Path(tmp) / "self.md"
            proc = subprocess.run(
                [sys.executable, str(ENGINE), "--path", str(REPO_ROOT),
                 "--output-json", str(json_out),
                 "--output-summary", str(md_out)],
                capture_output=True, text=True)
            data = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(data["verdict"], "PASS",
                         json.dumps(data["findings"], indent=2))
        self.assertEqual(data["findings"], [])


if __name__ == "__main__":
    unittest.main()
