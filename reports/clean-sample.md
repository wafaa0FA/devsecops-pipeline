# Pipeline report: clean-sample

Date 2026-12-04. Gate: **pass**.

## Stages

| Stage | Status | Detail |
|---|---|---|
| lint | pass | 0 finding(s) |
| secrets | pass | 0 finding(s) |
| sast | pass | 0 finding(s) |
| iac | pass | 0 finding(s) |
| dependency_pinning | pass | 0 finding(s) |
| tests | pass | 2 passed in 0.11s |
| dependency_audit | pass | 0 known vulnerabilities |
| sbom | pass | 2 pinned components |

## Blocking findings

None.

## Waived findings

None.

## All findings

| Severity | Rule | Location | Message |
|---|---|---|---|
| - | - | - | None |

## Limits

- Pattern and AST checks find known shapes; they do not prove the absence of other flaws.
- Dependency audit needs network access to the vulnerability database; an error is reported, not hidden.
- The SBOM lists pinned requirements only, not transitive dependencies.
