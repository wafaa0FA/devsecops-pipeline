# Pipeline report: self

Date 2026-12-04. Gate: **pass**.

## Stages

| Stage | Status | Detail |
|---|---|---|
| lint | pass | 0 finding(s) |
| secrets | warn | 1 finding(s) |
| sast | pass | 0 finding(s) |
| iac | pass | 0 finding(s) |
| dependency_pinning | warn | 4 finding(s) |
| tests | pass | 17 passed, 1 skipped in 1.88s |
| dependency_audit | skipped | skipped by option |
| sbom | pass | 2 pinned component(s) |

## Blocking findings

None.

## Waived findings

None.

## All findings

| Severity | Rule | Location | Message |
|---|---|---|---|
| medium | SEC-004 | tests/test_checks.py:39 | possible secret: credential assigned a literal value |
| low | DEP-001 | requirements-dev.txt:2 | 'pytest>=8' allows any newer version; pin with == |
| medium | DEP-002 | requirements-dev.txt:3 | 'pip-audit' is unpinned |
| low | DEP-001 | requirements-dev.txt:4 | 'playwright>=1.45' allows any newer version; pin with == |
| low | DEP-001 | requirements.txt:1 | 'pydantic>=2.7,<3' allows any newer version; pin with == |

## Limits

- Pattern and AST checks find known shapes; they do not prove the absence of other flaws.
- Dependency audit needs network access to the vulnerability database; an error is reported, not hidden.
- The SBOM lists pinned requirements only, not transitive dependencies.
