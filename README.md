# DevSecOps Pipeline

![Overview](screenshots/overview.png)

A **local pipeline** that checks a repository before it ships: syntax and lint, tests, a secret scan, static analysis of Python code, Dockerfile checks, dependency pinning, a known-vulnerability audit, and a minimal bill of materials. A **policy gate** fails the build on any unwaived high or critical finding or a failing test. Waivers name one finding, an owner, a reason and an expiry date; an expired waiver blocks again.

It runs on your machine. No CI service, no hosted scanner and no credentials are needed, except that the dependency audit queries a public vulnerability database.

> **Samples are intentionally weak.** `samples/vulnerable_app` contains unsafe code and a fake token so the gate has something to fail on. Never deploy it. Its token is listed in `.gitleaks.toml` as a documented example.

## Problem statement
Security checks that run only before a release are found late, and checks that run in a hosted service are hard to test and need access. A small pipeline that anyone can run locally, with a clear gate and a time-limited exception process, lets a team find problems early and decide exceptions on the record.

## Objectives
- Run each stage the same way on every repository, and report what was skipped and why.
- Gate on high and critical findings and on failing tests; report medium and low without blocking.
- Make exceptions explicit: a fingerprint, an owner, a reason, and an expiry date that is checked on every run.
- Produce a JSON, Markdown and HTML report for each run.

## Stages
| Stage | What it checks | Blocks on |
|---|---|---|
| lint | Python syntax; bare `except:` | syntax error (high) |
| secrets | private key blocks; AWS key and GitHub token formats; credentials assigned literal values | key block (critical), token formats (high) |
| sast | `eval`/`exec`, `os.system`, `shell=True`, `pickle.load`, `yaml.load` without SafeLoader, TLS verification off, MD5/SHA-1 | high rules |
| iac | Dockerfile: unpinned base image, remote `ADD`, secret-like `ENV`, no non-root `USER` | secret-like ENV (high) |
| dependency_pinning | unpinned or `>=` requirements | never (warn) |
| tests | runs `pytest` when `test_*.py` files exist | any failing test |
| dependency_audit | `pip-audit` against each requirements file | any known vulnerability (high) |
| sbom | list of pinned components in a minimal JSON | never |

Gate values: `pass`, `fail`, or `incomplete` (a stage errored, for example the audit could not reach its database).

## Architecture
```mermaid
flowchart LR
  R[Repository folder] --> S1[lint]
  R --> S2[secrets]
  R --> S3[sast]
  R --> S4[iac]
  R --> S5[pinning]
  R --> S6[tests]
  R --> S7[dependency audit]
  R --> S8[SBOM]
  W[Waivers with expiry] --> G{Policy gate}
  S1 & S2 & S3 & S4 & S5 & S6 & S7 & S8 --> G
  G --> RP[JSON, Markdown, HTML report]
```

## Technology stack
Python 3.13 standard library (`ast`, `re`, `subprocess`), pydantic (declared, not used for validation), pytest, pip-audit, Playwright (Edge channel, E2E only), gitleaks (run as a separate check on this repository).

## Installation
```powershell
cd 19-devsecops-pipeline
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
```

## Usage
```powershell
python -m devsecops.cli samples/clean_app --name clean-sample --out reports        # gate pass, exit 0
python -m devsecops.cli samples/vulnerable_app --name vulnerable-sample --out reports  # gate fail, exit 1
python -m devsecops.cli . --name self --out reports --exclude samples/vulnerable_app --skip-audit
```
Options: `--waivers FILE`, `--exclude PREFIX` (repeatable), `--skip-tests`, `--skip-audit` (no network), `--as-of YYYY-MM-DD`.

Waiver file example:
```json
{"waivers": [{"fingerprint": "SAST-001:legacy/calc.py", "owner": "lead.engineer", "reason": "Tracked in ticket; sandboxed", "expires": "2027-03-31"}]}
```

Exit codes: 0 gate pass, 1 gate fail, 2 usage error or incomplete run.

## Testing
```powershell
pip install -r samples/clean_app/requirements.txt  # the clean sample's own tests import httpx
python -m pytest -q                                    # each check, waivers, exclusions, gate, CLI (the browser test is skipped by default)
$env:DEVSECOPS_E2E="1"; python -m pytest tests/e2e -q  # browser: report renders, gate shown, layout at 375 px
# Verified 2026-12-05: 1 passed with the gate enabled (Microsoft Edge channel).
python -m pip_audit -r requirements.txt
gitleaks dir . --config .gitleaks.toml
```

## Actual test results
Executed 2026-12-04; full detail in [reports/test-results.md](reports/test-results.md).
- **17 unit tests passed**; **1 browser E2E passed** (gated by `DEVSECOPS_E2E`).
- Clean sample: gate pass, all stages pass including the audit (no known vulnerabilities).
- Vulnerable sample: gate fail with 9 blocking findings: 7 from static stages and 2 known vulnerabilities in pinned `flask 1.0.2` (pip-audit listed each twice; de-duplicated).
- This repository (self-check, excluding the vulnerable sample): gate pass; 3 warnings (requirements not pinned, one test fixture flagged).
- gitleaks with the documented allowlist: no leaks.

## Security considerations
- The pipeline reads files; it changes nothing in the repository it checks.
- Waivers expire and cannot be silently extended: an expired waiver blocks and is reported.
- Reports contain code locations and matched text, so keep them with the repository's access rules.
- Pattern and AST checks find known shapes. Passing them is not a security review.

## Known limitations
- Secret detection is pattern-based: it misses unknown token formats and secrets built at run time.
- SAST covers a small set of Python rules; it does not track data flow across files.
- Dependency audit needs network access; the SBOM lists only pinned requirements, not the full transitive tree.
- The exclude list and the checker's file scope are global to a run; the code resets them afterwards.
- The Docker checks are line-based and do not parse every Dockerfile instruction.

## Future improvements
A transitive dependency SBOM, data-flow-aware SAST for one framework, a baseline file so only new findings block, and a pre-commit hook that runs the fast stages.

## Repository layout
`devsecops/` (`checks`, `pipeline`, `cli`) · `samples/` (`clean_app`, `vulnerable_app`) · `tests/` (+`tests/e2e`) · `reports/` · `screenshots/` · `.gitleaks.toml` · `SECURITY.md` · `CHANGELOG.md` · `LICENSE`
