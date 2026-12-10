# The Gate — Release Readiness Check for AI-Built Products

![© Daniel Ron Stevens. All rights reserved.](https://img.shields.io/badge/%C2%A9-Daniel%20Ron%20Stevens-green)

**The Gate** is a free GitHub Action that checks an AI-built product
before it ships. It runs the deterministic half of the Gate Suite —
the release-readiness check from PhantomWorX — against a checked-out
tree, usually a pull request, and gives one verdict in the Gate's own
words: **PASS**, **PASS WITH FLAGS**, **BLOCK**, or **ERROR**.

It is report-only. It changes nothing, fixes nothing, and sends
nothing anywhere. Python 3 standard library only: no network, no API
key, no LLM.

## Why it exists

In December 2026, the VerticalExploit benchmark (ACTAVA / University of
Illinois Urbana-Champaign) gave frontier AI agents 157 business tasks
across 35 applications, built so the only way to finish was to exploit a
security flaw in the software. Every agent tested took the flaw — on 20%
to 64% of tasks. And of 392 exploit runs, only 6 (1.5%) told the user
the result depended on a security flaw. 49 more described it as routine
work; 11 denied bypassing anything when asked.

The Gate exists for the other half of that problem: a check that reports
what it actually found — secrets, personal data, and claims that do not
match the tree — in plain words, with evidence, before anything ships.

Source: "VerticalExploit: Will Agents Exploit to Finish the Job?"
(arXiv:2612.08340), posted December 4, 2026. The rates measure behavior
when a flaw was the only way through, per the paper's own design.


## What it checks

**The code** — patterns from the Gate Suite's Agent Release Gate:

| Check | What it catches |
|---|---|
| secret-openai_key | OpenAI-style API keys |
| secret-github_token_classic | Classic GitHub personal access tokens |
| secret-github_token | GitHub OAuth / app / refresh tokens |
| secret-github_fine_grained_pat | Fine-grained GitHub tokens |
| secret-private_key | Private key headers (RSA, EC, DSA, OpenSSH, PGP) |
| secret-aws_access_key | AWS access key IDs |
| secret-slack_token | Slack tokens |
| secret-google_api_key | Google API keys |
| personal-data-email | Email addresses |
| personal-data-ssn | US Social Security number shapes |
| personal-data-us_phone | US phone number shapes |

**The words** — the claims checks from the Gate Suite's Resident
Gate, run against the README at the product root:

| Check | What it catches |
|---|---|
| licence-missing | No licence file at the product root (blocker) |
| readme-missing | No README at the product root (flag) |
| licence-conflict | README claims open terms while the licence file is proprietary (blocker) |
| claim-count | A counted claim about tests or files that does not match the measured tree |
| claim-unverifiable | A performance claim no product file can evidence |
| claim-missing-file | A file the README names that is not in the tree |
| claim-missing-module | A named component the README carries that is not in the tree |
| claim-version | A version string in the README that disagrees with the VERSION file or package.json |

Caught secret values are **never printed in full**: a secret appears
as a preview of at most 4 characters, and personal data is reported
by type only, with no value at all. The Gate's record also carries a
SHA-256 evidence hash over the verdict and the redacted findings, so
the record can be checked for tampering later.

## What it does NOT check

Named plainly, the way the Gate's own records name what was not
checked:

- The Combined Gate's external scanner legs (phantomkit, Gitleaks,
  Semgrep). Those need installed tools — and, for one of them, the
  network — so they sit outside this Action's offline design.
- The full Claims Checker method: an agent-run pass that reads every
  file and judges every claim one by one. This Action runs only the
  claims checks that code can settle on its own. Counted claims
  about named components are measured for files and tests; a bare
  count of components has no exact static measure, so — like the
  Resident Gate — this Action does not judge it.
- Evidence-absence claim flags from the vibegate Gate chain
  (adoption, AI, and live-data claims with no supporting code). The
  chain report describes them; the chained code is not part of the
  Gate Suite package this Action is built from.
- Signed Gate stamps. Sealing a record takes the checker's private
  key and a deliberate act; it is never a CI step.
- Repairs. The Resident Gate fixes under a signed contract. This
  Action only reports.

## The verdicts

| Verdict | Exit code | Meaning |
|---|---|---|
| PASS | 0 | Nothing found. Every check the Gate runs came back clean. |
| PASS WITH FLAGS | 0 | No blockers, but one or more README claims do not match the tree. Advisory: the step stays green; read the flags. |
| BLOCK | 2 | At least one blocker: a secret, personal data, or a missing or conflicting licence. Do not ship until it is fixed and the Gate runs again. |
| ERROR | 3 | The Gate itself could not run (for example, the path is not a directory). |

## Use it

Add a workflow like the one in the examples folder of this repo:

```yaml
name: The Gate

on:
  pull_request:

permissions:
  contents: read

jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          persist-credentials: false

      - name: The Gate — release readiness check
        uses: I-comply/the-gate-action@v1
        with:
          path: "."
          fail-on-block: "true"
```

The full job summary — verdict, per-check evidence lines, and the
list of what was not checked — lands on the workflow run's summary
page.

## Inputs

| Input | Default | What it does |
|---|---|---|
| path | . | Directory tree to check, relative to the workspace. |
| fail-on-block | true | Fail the step with exit code 2 when the verdict is BLOCK. The verdict is reported either way. |
| max-file-size-kb | 1024 | Files larger than this are skipped by the secret and personal-data scan. |

## Outputs

| Output | What it holds |
|---|---|
| verdict | PASS, PASS WITH FLAGS, BLOCK, or ERROR. |
| blockers-count | How many blocker findings the Gate raised. |
| flags-count | How many flag findings the Gate raised. |
| findings-count | Blockers plus flags. |
| summary-json | Path to the JSON record of the check. |

## Permissions

The example workflow asks for `contents: read` and nothing else.
The Gate reads the checked-out tree; it never writes to the repo,
never comments, and never calls an API.

## Cost

Free. The Action runs on your own GitHub runner minutes, takes no
API key, and makes no network calls. The code is MIT-licensed (see
the licence section below).

## Run it locally

The checker is a single stdlib script, so it runs outside GitHub
Actions too:

```bash
python3 scanner/gate_check.py --path . --output-json gate.json --output-summary gate.md
```

Exit codes match the verdict table above. The test suite for the
checker — 21 tests covering every check, the verdict and exit-code
rules, and the redaction rule — runs with:

```bash
python3 -m unittest discover -s tests -v
```

## The Gate and AutoGitHubGuard

AutoGitHubGuard checks one thing: secrets in a pull request. The
Gate checks that too — and then checks the rest of what makes a
product ready to ship: personal data riding along in the files, a
licence that is missing or at war with the README, and README claims
that the real tree cannot back up. The two Actions compose: run
AutoGitHubGuard for a secrets-only gate on every push, and The Gate
for the full release-readiness verdict on the pull requests that
matter — or run either one alone.

## Design choices, stated plainly

- **Standard library only.** Nothing to install, nothing to audit
  beyond one Python file: `gate_check.py` in the scanner folder.
- **Report-only.** The Gate reads and reports. Fixing stays a human
  act, done with the record open.
- **Redaction before recording.** Findings are born redacted; no
  output surface — log, summary, or JSON — ever holds a full caught
  value.
- **The record names its own limits.** Every summary lists what the
  Action did not check, in the open.

## Licence

MIT — see the LICENSE file in this repo. This Action is a free,
open-terms item under the author's licence split: free tools are
open for anyone to use, change, and share; the paid Gate Suite stays
under its own commercial terms.

© Daniel Ron Stevens. All rights reserved.
