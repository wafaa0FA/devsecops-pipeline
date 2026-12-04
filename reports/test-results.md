# Test results - DevSecOps Pipeline 0.1.0

Environment: Windows 11 (10.0.26300), Python 3.13.17, pip-audit (network access to its database), Edge via Playwright, gitleaks. Date: 2026-12-04.

## Checks
| Check | Command | Result |
|---|---|---|
| Unit tests | `python -m pytest -q` | 17 passed, 1 skipped (browser test gated) |
| Browser E2E | `DEVSECOPS_E2E=1 python -m pytest tests/e2e -q` | 1 passed: gate and stage table render, findings present, no script errors, no horizontal overflow at 375 px |
| Clean sample | `python -m devsecops.cli samples/clean_app --name clean-sample` | gate pass, exit 0; dependency audit pass |
| Vulnerable sample | `python -m devsecops.cli samples/vulnerable_app --name vulnerable-sample` | gate fail, exit 1; 9 blocking (secrets 1, sast 5, iac 1, dependency audit 2 unique vulnerabilities in flask 1.0.2; pip-audit listed each twice) |
| Self-check | `python -m devsecops.cli . --name self --exclude samples/vulnerable_app --skip-audit` | gate pass, exit 0; 3 warnings (requirements not pinned; a test fixture flagged as a credential) |
| Secret scan | `gitleaks dir . --config .gitleaks.toml` | no leaks found |
| Dependency audit (this project) | `pip-audit -r requirements.txt` | No known vulnerabilities found |

## Defects found and fixed during development
1. **Missed private key in a `.pem` file**: the secret scan only read a list of extensions. Now every readable text file under 1 MB is scanned; a test covers it.
2. **Self-check flagged its own fixture**: the test contained a literal key header. The fixture is built at run time.
3. **Duplicate dependency findings**: one vulnerability reported twice. Deduplicated.
4. **Line 0 shown as a location**: dependency findings showed `:0`. Locations without a line now show the file only.
5. **Misleading stage status**: a stage with only medium findings showed "pass". Now "warn"; the gate is unchanged.

## Not tested
Other languages and frameworks, very large repositories, a real CI system, transitive dependency resolution, a pre-commit hook, clean-machine install, and an offline run of the audit stage (it needs network access).
