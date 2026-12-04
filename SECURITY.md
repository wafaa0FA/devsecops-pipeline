# Security Policy

## Scope
A local, read-only checker for repositories. It changes no files in the repository it checks.

## Reporting
Open an issue, or contact the owner privately. Do not post real secrets or real findings publicly; rotate any credential the scanner reports.

## Controls in this build
- Read-only file access; reports written to a separate folder.
- Waivers require owner, reason and expiry; expired waivers block.
- Samples are labelled as intentionally weak.

## Known gaps
Pattern and AST checks are incomplete; no authentication; the dependency audit depends on an external database; reports can contain sensitive code locations.
