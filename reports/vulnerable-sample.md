# Pipeline report: vulnerable-sample

Date 2026-12-04. Gate: **fail**.

## Stages

| Stage | Status | Detail |
|---|---|---|
| lint | pass | 0 finding(s) |
| secrets | fail | 1 finding(s) |
| sast | fail | 5 finding(s) |
| iac | fail | 4 finding(s) |
| dependency_pinning | warn | 2 finding(s) |
| tests | skipped | no test_*.py files found |
| dependency_audit | fail | 2 known vulnerabilities |
| sbom | pass | 1 pinned component(s) |

## Blocking findings

- high SEC-003 app.py:8 - possible secret: GitHub token format
- high SAST-002 app.py:12 - subprocess.run(shell=True) passes text to a shell
- high SAST-003 app.py:16 - pickle.loads() can execute code from untrusted data
- high SAST-004 app.py:20 - yaml.load() without SafeLoader
- high SAST-001 app.py:24 - eval() runs arbitrary code
- high SAST-005 app.py:28 - TLS certificate verification disabled
- high IAC-003 Dockerfile:3 - secret-like value set with ENV is stored in the image
- high DEP-100 requirements.txt - flask 1.0.2 has PYSEC-2023-62: fixed in 2.2.5, 2.3.2
- high DEP-100 requirements.txt - flask 1.0.2 has PYSEC-2026-2151: fixed in 3.1.3

## Waived findings

None.

## All findings

| Severity | Rule | Location | Message |
|---|---|---|---|
| high | SEC-003 | app.py:8 | possible secret: GitHub token format |
| high | SAST-002 | app.py:12 | subprocess.run(shell=True) passes text to a shell |
| high | SAST-003 | app.py:16 | pickle.loads() can execute code from untrusted data |
| high | SAST-004 | app.py:20 | yaml.load() without SafeLoader |
| high | SAST-001 | app.py:24 | eval() runs arbitrary code |
| high | SAST-005 | app.py:28 | TLS certificate verification disabled |
| medium | IAC-001 | Dockerfile:1 | base image 'python:latest' is not pinned to a version |
| medium | IAC-002 | Dockerfile:2 | ADD fetches a remote URL at build time; use COPY or a checked download |
| high | IAC-003 | Dockerfile:3 | secret-like value set with ENV is stored in the image |
| medium | IAC-004 | Dockerfile:1 | no non-root USER set; the container runs as root |
| low | DEP-001 | requirements.txt:1 | 'requests>=2.0' allows any newer version; pin with == |
| medium | DEP-002 | requirements.txt:2 | 'pyyaml' is unpinned |
| high | DEP-100 | requirements.txt | flask 1.0.2 has PYSEC-2023-62: fixed in 2.2.5, 2.3.2 |
| high | DEP-100 | requirements.txt | flask 1.0.2 has PYSEC-2026-2151: fixed in 3.1.3 |

## Limits

- Pattern and AST checks find known shapes; they do not prove the absence of other flaws.
- Dependency audit needs network access to the vulnerability database; an error is reported, not hidden.
- The SBOM lists pinned requirements only, not transitive dependencies.
