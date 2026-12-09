#!/usr/bin/env python3
"""The Gate — release-readiness check for AI-built products.

A deterministic, report-only checker built from the Gate Suite's own
runnable code, using the Python 3 standard library only. No network,
no API key, no LLM, and it never writes to the tree it scans.

Checks implemented (each names its source in the Gate Suite package):

Code half — from agent-release-gate/agent_release_gate.py
(scan_artifacts): eight secret patterns and three personal-data
patterns, matched over the tree. Caught values are never printed in
full: a secret is shown as a preview of at most 4 characters, and
personal data is reported by type only, with no value at all. (The
Gate's own v0 flaw — storing caught secrets in plaintext — is not
repeated here; redaction happens before anything is recorded.)

Claims half — from resident-gate/resident_gate.py (claims_pass and
count_tests): licence presence and licence/README agreement, counted
claims about tests and files measured against the real tree,
unverifiable performance claims, files and modules the README names
that are not in the tree, and version strings checked against the
product's own version source. "Modules" counts are not judged: the
Resident Gate has no exact static measure for them, and neither do
we.

Verdict words are the Resident Gate's own: PASS and PASS WITH FLAGS
exit 0, BLOCK exits 2, ERROR exits 3.

Not checked by this Action (named in every report, per the Gate's
rule that a record names what was not checked): the external scanner
legs (phantomkit / Gitleaks / Semgrep), the full agent-run Claims
Checker method, signed stamps, and any repair — this Action reports;
it never fixes.
"""

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

TOOL = "the-gate"
VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# Patterns ported verbatim from agent-release-gate/agent_release_gate.py
# (SECRET_PATTERNS and PII_PATTERNS — pattern bodies AND compile flags,
# including re.IGNORECASE on every secret pattern). Values are never
# stored or printed
# in full — see the redaction note in the module docstring.
# ---------------------------------------------------------------------------

SECRET_PATTERNS = {
    "openai_key": re.compile(r"sk-[a-zA-Z0-9\-_]{15,}", re.IGNORECASE),
    "github_token_classic": re.compile(r"ghp_[a-zA-Z0-9]{36}", re.IGNORECASE),
    "github_token": re.compile(r"gh[oasru]_[a-zA-Z0-9]{36,}", re.IGNORECASE),
    "github_fine_grained_pat": re.compile(r"github_pat_[a-zA-Z0-9_]{20,}",
                                          re.IGNORECASE),
    "private_key": re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
        re.IGNORECASE),
    "aws_access_key": re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}", re.IGNORECASE),
    "slack_token": re.compile(r"xox[baprs]-[a-zA-Z0-9\-]{10,}", re.IGNORECASE),
    "google_api_key": re.compile(r"AIza[0-9A-Za-z\-_]{35}", re.IGNORECASE),
}

PII_PATTERNS = {
    "email": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "us_phone": re.compile(
        r"(?<!\d)(?:\+?1[\s.-])?(?:\(\d{3}\)\s?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?!\d)"),
}

# ---------------------------------------------------------------------------
# Claims-half patterns ported verbatim from resident-gate/resident_gate.py
# ---------------------------------------------------------------------------

PROMISE_WORDS = re.compile(
    r"\b(include|includes|included|promise|promises|comes with|"
    r"provides|module|modules)\b", re.I)
BACKTICK = re.compile(r"`([^`]{1,60})`")
FILE_TOKEN = re.compile(r"^[\w\-]+\.[a-z0-9]{1,5}$")
COUNT_CLAIM = re.compile(r"(\d[\d,]*)\s+(tests?|test files|files|modules)\b",
                         re.I)
PERF_CLAIM = re.compile(
    r"(\d[\d,.]*)\s*(files per second|requests per second|% uptime|"
    r"percent uptime)", re.I)
VERSION_TOKEN = re.compile(r"\bv?(\d+\.\d+\.\d+)\b")

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".tox",
    ".mypy_cache", ".pytest_cache", "dist", "build", ".next", "vendor",
}

NOT_CHECKED = [
    "External scanner legs from the Combined Gate (phantomkit, Gitleaks, "
    "Semgrep): they need installed tools and, for Semgrep's auto config, "
    "the network — outside this Action's stdlib-only, offline design.",
    "The full Claims Checker method (claims-checker/SKILL.md): an "
    "agent-run, read-everything judgement pass. This Action runs only "
    "the deterministic claims checks the Resident Gate's code performs.",
    "Evidence-absence claim flags from the vibegate Gate chain "
    "(adoption / AI / live-data claims): described in CHAIN-REPORT.md; "
    "the chained code itself is not part of the Gate Suite package.",
    "Signed Gate stamps (signed-stamp/gate_stamp.py): sealing a record "
    "needs the checker's private key and OpenSSL — a separate, "
    "deliberate act, never a CI step.",
    "Repairs of any kind: the Resident Gate fixes under a signed "
    "contract; this Action is report-only by design.",
]


def is_binary(path, sample_size=8192):
    try:
        with open(path, "rb") as fh:
            return b"\x00" in fh.read(sample_size)
    except OSError:
        return True


def iter_files(root):
    """All files under root (used for counts and name sets). Follows
    the Resident Gate's rule — everything counts — with one stated
    adaptation for life as a GitHub Action: vendored and cache
    directories (the SKIP_DIRS set the code scan also skips, .git
    included) are not product content, so they are left out of the
    counts. Without this, a __pycache__ folder left behind by a test
    run would inflate the very counts the claims pass measures."""
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file():
            yield path


def iter_scannable(root, max_bytes):
    """Files the secret/PII scan reads: skips vendored and cache
    directories, binaries, and files over the size cap."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            try:
                if path.stat().st_size > max_bytes:
                    continue
            except OSError:
                continue
            if is_binary(path):
                continue
            yield path


def rel(root, path):
    return str(path.relative_to(root))


def finding(check, severity, file, line, detail, preview=None):
    item = {
        "check": check,
        "severity": severity,
        "file": file,
        "line": line,
        "detail": detail,
    }
    if preview is not None:
        item["preview"] = preview
    return item


# ---------------------------------------------------------------------------
# Code half — Agent Release Gate patterns over the tree
# ---------------------------------------------------------------------------

def scan_code(root, max_bytes):
    findings = []
    scanned = 0
    for path in iter_scannable(root, max_bytes):
        scanned += 1
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        name = rel(root, path)
        for lineno, line in enumerate(lines, start=1):
            for rule, pattern in SECRET_PATTERNS.items():
                match = pattern.search(line)
                if match:
                    # Redaction: at most the first 4 characters of the
                    # caught value are ever shown. The full value is
                    # never stored in any output.
                    findings.append(finding(
                        "secret-" + rule, "blocker", name, lineno,
                        "secret material matching the Gate's " + rule +
                        " pattern",
                        preview=match.group(0)[:4] + "…"))
            for kind, pattern in PII_PATTERNS.items():
                if pattern.search(line):
                    # Personal data is reported by type only — no
                    # part of the value is shown.
                    findings.append(finding(
                        "personal-data-" + kind, "blocker", name, lineno,
                        "personal data of type " + kind +
                        " (value never shown)"))
    findings.sort(key=lambda f: (f["file"], f["line"], f["check"]))
    return findings, scanned


# ---------------------------------------------------------------------------
# Claims half — ported from resident_gate.py (claims_pass / count_tests),
# report-only: where the Resident Gate repairs under contract, this
# Action only flags.
# ---------------------------------------------------------------------------

def count_tests(root):
    """Deterministic measure: test functions in test files."""
    n = 0
    for path in iter_files(root):
        name = path.name.lower()
        if (name.startswith("test_") or name.endswith("_test.py")
                or ".test." in name or ".spec." in name
                or "test" in path.parent.name.lower()):
            try:
                text = path.read_text(errors="replace")
            except OSError:
                continue
            n += len(re.findall(r"def test_", text))
            n += len(re.findall(r"^\s*(it|test)\s*\(", text, re.M))
    return n


def line_of(text, index):
    return text.count("\n", 0, index) + 1


def scan_claims(root):
    findings = []
    root_files = [p for p in root.iterdir() if p.is_file()]
    readmes = [p for p in root_files if p.name.lower().startswith("readme")]
    licences = [p for p in root_files
                if p.name.lower().startswith(("license", "licence", "copying"))]

    if not licences:
        findings.append(finding(
            "licence-missing", "blocker", "(product root)", None,
            "no licence file at the product root"))
    if not readmes:
        findings.append(finding(
            "readme-missing", "flag", "(product root)", None,
            "no README at the product root — the claims checks have "
            "nothing to check"))
        return findings

    readme_path = readmes[0]
    readme = readme_path.read_text(errors="replace")
    readme_name = readme_path.name

    # --- licence agreement (words vs the licence file itself) ---
    if licences:
        lic = licences[0].read_text(errors="replace").lower()
        lic_is_mit = "permission is hereby granted" in lic
        lic_is_proprietary = "all rights reserved" in lic and not lic_is_mit
        low = readme.lower()
        readme_open = ("mit" in low or "open source" in low
                       or "apache" in low or "gpl" in low)
        if readme_open and lic_is_proprietary:
            findings.append(finding(
                "licence-conflict", "blocker", readme_name, None,
                "licence conflict: the readme claims open terms but the "
                "licence file is proprietary"))

    # --- counted claims: tests / files (modules are not judged — no
    # exact static measure, per the Resident Gate) ---
    perf_spans = [m.span() for m in PERF_CLAIM.finditer(readme)]
    total_files = sum(1 for _ in iter_files(root))
    for m in COUNT_CLAIM.finditer(readme):
        if any(s <= m.start() < e for s, e in perf_spans):
            continue
        claimed = int(m.group(1).replace(",", ""))
        kind = m.group(2).lower()
        if kind.startswith("test"):
            measured = count_tests(root)
            note = "test functions counted in test files"
        elif kind == "files":
            measured = total_files
            note = "files counted in the product tree"
        else:
            continue
        if claimed != measured:
            findings.append(finding(
                "claim-count", "flag", readme_name, line_of(readme, m.start()),
                "claim mismatch: readme says %d %s; measured %d (%s)"
                % (claimed, kind, measured, note)))

    # --- unverifiable performance claims ---
    for m in PERF_CLAIM.finditer(readme):
        findings.append(finding(
            "claim-unverifiable", "flag", readme_name,
            line_of(readme, m.start()),
            "unverifiable claim: '%s' cannot be evidenced from the "
            "product's contents" % m.group(0)))

    # --- named-file / module presence ---
    existing_stems = set()
    existing_names = set()
    for path in iter_files(root):
        existing_names.add(path.name)
        existing_stems.add(path.stem)
    doc_promise = bool(PROMISE_WORDS.search(readme))
    candidates = set(BACKTICK.findall(readme))
    candidates |= set(re.findall(r"\*\*([^*]{1,60})\*\*", readme))
    for tok in sorted(candidates):
        tok = tok.strip()
        if FILE_TOKEN.match(tok):
            if tok not in existing_names:
                findings.append(finding(
                    "claim-missing-file", "flag", readme_name, None,
                    "promised file absent: `%s` is named in the readme "
                    "but is not in the product" % tok))
        elif doc_promise and re.match(r"^[a-z][\w\-]*$", tok):
            if tok not in existing_stems and tok not in existing_names:
                findings.append(finding(
                    "claim-missing-module", "flag", readme_name, None,
                    "promised module absent: `%s` is named in the readme "
                    "but is not in the product" % tok))

    # --- version truth ---
    truth = None
    version_file = root / "VERSION"
    if version_file.exists():
        text = version_file.read_text(errors="replace").strip()
        truth = text.split()[0] if text else None
    if truth is None and (root / "package.json").exists():
        try:
            truth = json.loads(
                (root / "package.json").read_text()).get("version")
        except (json.JSONDecodeError, OSError):
            truth = None
    if truth:
        wrong = {v for v in VERSION_TOKEN.findall(readme) if v != truth}
        for v in sorted(wrong):
            findings.append(finding(
                "claim-version", "flag", readme_name, None,
                "version mismatch: readme says %s; the product's "
                "version source says %s" % (v, truth)))

    return findings


# ---------------------------------------------------------------------------
# Verdict, evidence hash, reports
# ---------------------------------------------------------------------------

def verdict_for(findings):
    if any(f["severity"] == "blocker" for f in findings):
        return "BLOCK", 2
    if findings:
        return "PASS WITH FLAGS", 0
    return "PASS", 0


def evidence_hash(verdict, findings):
    """SHA-256 over the canonical record of verdict + (already
    redacted) findings — the Agent Release Gate's evidence-hash idea,
    binding the verdict to exactly what was found."""
    canonical = json.dumps(
        {"verdict": verdict, "findings": findings},
        sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def render_summary(result):
    verdict = result["verdict"]
    icon = {"PASS": "✅", "PASS WITH FLAGS": "⚠️", "BLOCK": "❌"}.get(
        verdict, "❔")
    lines = [
        "## The Gate — %s %s" % (verdict, icon),
        "",
        "Release-readiness check for AI-built products: secrets and "
        "personal data in the code, and the README's claims checked "
        "against the real tree. Report-only — nothing was changed.",
        "",
        "- Files scanned for secrets / personal data: %d"
        % result["files_scanned"],
        "- Blockers: %d" % result["blockers"],
        "- Flags: %d" % result["flags"],
        "- Evidence hash (SHA-256 over verdict + findings): `%s`"
        % result["evidence_sha256"],
        "",
    ]
    if result["findings"]:
        lines += [
            "| Severity | Check | File | Line | Detail | Preview |",
            "|---|---|---|---|---|---|",
        ]
        for f in result["findings"]:
            lines.append("| %s | %s | %s | %s | %s | %s |" % (
                f["severity"], f["check"], f["file"],
                f["line"] if f["line"] is not None else "—",
                f["detail"], f.get("preview", "—")))
        lines.append("")
    else:
        lines += ["No blockers. No flags. Every check the Gate runs "
                  "came back clean.", ""]
    lines += ["### Not checked by this Action", ""]
    for item in NOT_CHECKED:
        lines.append("- " + item)
    lines += [
        "",
        "Verdicts: **PASS** — nothing found. **PASS WITH FLAGS** — "
        "no blockers, but claims in the README do not match the tree; "
        "read the flags. **BLOCK** — at least one blocker (secret, "
        "personal data, missing or conflicting licence); do not ship "
        "until it is fixed and the Gate runs again.",
    ]
    return "\n".join(lines) + "\n"


def run(path, max_file_size_kb):
    root = Path(path)
    if not root.is_dir():
        return None
    max_bytes = max_file_size_kb * 1024
    code_findings, scanned = scan_code(root, max_bytes)
    claims_findings = scan_claims(root)
    findings = sorted(
        code_findings + claims_findings,
        key=lambda f: (0 if f["severity"] == "blocker" else 1,
                       f["check"], f["file"]))
    verdict, exit_code = verdict_for(findings)
    result = {
        "tool": TOOL,
        "version": VERSION,
        "scanned_path": str(root),
        "verdict": verdict,
        "exit_code": exit_code,
        "files_scanned": scanned,
        "blockers": sum(1 for f in findings if f["severity"] == "blocker"),
        "flags": sum(1 for f in findings if f["severity"] == "flag"),
        "findings": findings,
        "not_checked": NOT_CHECKED,
    }
    result["evidence_sha256"] = evidence_hash(verdict, findings)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="The Gate — release-readiness check (report-only).")
    parser.add_argument("--path", default=".",
                        help="Directory tree to check (default: .)")
    parser.add_argument("--fail-on-block", default="true",
                        choices=["true", "false"],
                        help="Exit 2 when the verdict is BLOCK "
                             "(default: true). The verdict itself is "
                             "reported either way.")
    parser.add_argument("--max-file-size-kb", type=int, default=1024,
                        help="Skip files larger than this in the "
                             "secret/personal-data scan (default: 1024)")
    parser.add_argument("--output-json", default=None,
                        help="Write the JSON record to this path")
    parser.add_argument("--output-summary", default=None,
                        help="Write the Markdown summary to this path")
    args = parser.parse_args(argv)

    result = run(args.path, args.max_file_size_kb)
    if result is None:
        print("The Gate — ERROR: %s is not a directory" % args.path,
              file=sys.stderr)
        error = {
            "tool": TOOL, "version": VERSION, "scanned_path": args.path,
            "verdict": "ERROR", "exit_code": 3, "files_scanned": 0,
            "blockers": 0, "flags": 0, "findings": [],
            "not_checked": NOT_CHECKED,
        }
        error["evidence_sha256"] = evidence_hash("ERROR", [])
        if args.output_json:
            Path(args.output_json).write_text(
                json.dumps(error, indent=2) + "\n", encoding="utf-8")
        if args.output_summary:
            Path(args.output_summary).write_text(
                "## The Gate — ERROR\n\n`%s` is not a directory; "
                "nothing was checked.\n" % args.path, encoding="utf-8")
        return 3

    summary = render_summary(result)
    print(summary)
    if args.output_json:
        Path(args.output_json).write_text(
            json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.output_summary:
        Path(args.output_summary).write_text(summary, encoding="utf-8")

    if result["verdict"] == "BLOCK" and args.fail_on_block == "false":
        return 0
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
