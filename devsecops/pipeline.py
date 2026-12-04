"""Pipeline orchestration, policy gate and reports.

Gate rule: the pipeline fails when any test stage fails, or when any unwaived finding is high or critical.
Waivers name a fingerprint (rule + path), an owner, a reason and an expiry date. An expired waiver is ignored and
reported as its own finding, so an old exception cannot quietly keep a build green.
"""
from __future__ import annotations

import html
import json
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path

from . import checks
from .checks import Finding

BLOCKING = {"critical", "high"}


def load_waivers(path: Path | None, today: date) -> tuple[dict[str, dict], list[Finding]]:
    if path is None or not path.exists():
        return {}, []
    data = json.loads(path.read_text(encoding="utf-8"))
    active, expired = {}, []
    for w in data.get("waivers", []):
        fp, owner, reason, expires = w.get("fingerprint", ""), w.get("owner", ""), w.get("reason", ""), w.get("expires", "")
        if not (fp and owner and reason and expires):
            expired.append(Finding("WAIVE-000", "medium", str(path.name), 0, f"incomplete waiver for {fp or '?'}"))
            continue
        if date.fromisoformat(expires) < today:
            expired.append(Finding("WAIVE-001", "medium", str(path.name), 0,
                                   f"waiver for {fp} expired on {expires}; the finding blocks again"))
            continue
        active[fp] = w
    return active, expired


def run_tests(root: Path, timeout: int = 180) -> dict:
    if not any(root.rglob("test_*.py")):
        return {"stage": "tests", "status": "skipped", "detail": "no test_*.py files found"}
    try:
        p = subprocess.run([sys.executable, "-m", "pytest", "-q", "--no-header", "-p", "no:cacheprovider"],
                           cwd=root, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"stage": "tests", "status": "error", "detail": f"timed out after {timeout}s"}
    tail = (p.stdout.strip().splitlines() or [""])[-1]
    return {"stage": "tests", "status": "pass" if p.returncode == 0 else "fail", "detail": tail}


def run_audit(req: Path, timeout: int = 180) -> dict:
    if shutil.which(sys.executable) is None:
        return {"stage": "dependency_audit", "status": "error", "detail": "python not found"}
    try:
        p = subprocess.run([sys.executable, "-m", "pip_audit", "-r", str(req), "--format", "json", "--progress-spinner", "off"],
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"stage": "dependency_audit", "status": "error", "detail": "timed out", "findings": []}
    if p.returncode not in (0, 1):
        return {"stage": "dependency_audit", "status": "error", "detail": (p.stderr.strip().splitlines() or ["failed"])[-1], "findings": []}
    try:
        data = json.loads(p.stdout or "{}")
    except json.JSONDecodeError:
        return {"stage": "dependency_audit", "status": "error", "detail": "unreadable output", "findings": []}
    findings, seen = [], set()
    for dep in data.get("dependencies", []):
        for v in dep.get("vulns", []):
            msg = f"{dep['name']} {dep['version']} has {v['id']}: fixed in {', '.join(v.get('fix_versions', [])) or 'no fix listed'}"
            if msg not in seen:
                seen.add(msg)
                findings.append(Finding("DEP-100", "high", req.name, 0, msg))
    status = "fail" if findings else "pass"
    return {"stage": "dependency_audit", "status": status, "detail": f"{len(findings)} known vulnerabilities", "findings": findings}


def run_pipeline(root: Path, out_dir: Path, name: str, waivers_path: Path | None = None, today: date | None = None,
                 skip_tests: bool = False, skip_audit: bool = False, exclude: list[str] | None = None) -> dict:
    checks.EXCLUDED[:] = exclude or []
    try:
        return _run(root, out_dir, name, waivers_path, today, skip_tests, skip_audit)
    finally:
        checks.EXCLUDED[:] = []


def _run(root: Path, out_dir: Path, name: str, waivers_path: Path | None, today: date | None,
         skip_tests: bool, skip_audit: bool) -> dict:
    today = today or date.today()
    root = root.resolve()
    stage_results = []
    findings: list[Finding] = []

    def static(stage: str, fn):
        found = fn(root)
        findings.extend(found)
        if any(f.severity in BLOCKING for f in found):
            status = "fail"
        elif found:
            status = "warn"   # non-blocking findings are reported, not gated
        else:
            status = "pass"
        stage_results.append({"stage": stage, "status": status, "detail": f"{len(found)} finding(s)"})

    static("lint", checks.lint)
    static("secrets", checks.secrets)
    static("sast", checks.sast)
    static("iac", checks.iac)
    static("dependency_pinning", checks.dependency_pinning)

    if skip_tests:
        stage_results.append({"stage": "tests", "status": "skipped", "detail": "skipped by option"})
    else:
        stage_results.append(run_tests(root))

    if skip_audit:
        stage_results.append({"stage": "dependency_audit", "status": "skipped", "detail": "skipped by option"})
    else:
        reqs = list(checks.files(root, "requirements*.txt"))
        if not reqs:
            stage_results.append({"stage": "dependency_audit", "status": "skipped", "detail": "no requirements file"})
        else:
            for req in reqs:
                res = run_audit(req)
                findings.extend(res.pop("findings", []))
                stage_results.append(res)

    out_dir.mkdir(parents=True, exist_ok=True)
    sbom_doc = checks.sbom(root, out_dir / f"{name}.sbom.json")
    stage_results.append({"stage": "sbom", "status": "pass", "detail": f"{len(sbom_doc['components'])} pinned component(s)"})

    waivers, waiver_problems = load_waivers(waivers_path, today)
    findings.extend(waiver_problems)
    waived, blocking = [], []
    for f in findings:
        if f.fingerprint in waivers and f.severity in BLOCKING:
            waived.append({**f.as_dict(), "waiver": waivers[f.fingerprint]})
        elif f.severity in BLOCKING:
            blocking.append(f)

    test_failed = any(s["stage"] == "tests" and s["status"] == "fail" for s in stage_results)
    stage_errors = [s for s in stage_results if s["status"] == "error"]
    gate = "fail" if (blocking or test_failed) else "pass"
    if stage_errors and gate == "pass":
        gate = "incomplete"

    result = {"name": name, "root": root.name, "date": today.isoformat(), "stages": stage_results,
              "findings": [f.as_dict() for f in findings], "waived": waived,
              "blocking": [f.as_dict() for f in blocking], "gate": gate,
              "counts": {s: sum(1 for f in findings if f.severity == s) for s in ("critical", "high", "medium", "low")}}
    (out_dir / f"{name}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (out_dir / f"{name}.md").write_text(to_markdown(result), encoding="utf-8")
    (out_dir / f"{name}.html").write_text(to_html(result), encoding="utf-8")
    return result


def loc(f: dict) -> str:
    return f"{f['path']}:{f['line']}" if f["line"] else f["path"]


def to_markdown(r: dict) -> str:
    L = [f"# Pipeline report: {r['name']}", "", f"Date {r['date']}. Gate: **{r['gate']}**.", "",
         "## Stages", "", "| Stage | Status | Detail |", "|---|---|---|"]
    L += [f"| {s['stage']} | {s['status']} | {s['detail']} |".replace("|---", "| ---") for s in r["stages"]]
    L += ["", "## Blocking findings", ""]
    L += [f"- {f['severity']} {f['rule']} {loc(f)} - {f['message']}" for f in r["blocking"]] or ["None."]
    L += ["", "## Waived findings", ""]
    L += [f"- {w['rule']} {w['path']} waived by {w['waiver']['owner']} until {w['waiver']['expires']}: {w['waiver']['reason']}" for w in r["waived"]] or ["None."]
    L += ["", "## All findings", "", "| Severity | Rule | Location | Message |", "|---|---|---|---|"]
    L += [f"| {f['severity']} | {f['rule']} | {loc(f)} | {f['message'].replace('|', '/')} |" for f in r["findings"]] or ["| - | - | - | None |"]
    L += ["", "## Limits", "",
          "- Pattern and AST checks find known shapes; they do not prove the absence of other flaws.",
          "- Dependency audit needs network access to the vulnerability database; an error is reported, not hidden.",
          "- The SBOM lists pinned requirements only, not transitive dependencies.", ""]
    return "\n".join(L)


def to_html(r: dict) -> str:
    e = html.escape
    rows = "".join(f"<tr><td>{e(s['stage'])}</td><td class='{e(s['status'])}'>{e(s['status'])}</td><td>{e(s['detail'])}</td></tr>" for s in r["stages"])
    finds = "".join(f"<tr><td class='{e(f['severity'])}'>{e(f['severity'])}</td><td>{e(f['rule'])}</td>"
                    f"<td><code>{e(loc(f))}</code></td><td>{e(f['message'])}</td></tr>" for f in r["findings"])
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Pipeline report</title>
<style>
body {{ font:15px/1.5 system-ui, sans-serif; margin:0; padding:16px; color:#1d2330; background:#f6f7f9; }}
h1 {{ font-size:1.3rem; }} h2 {{ font-size:1.05rem; margin-top:22px; }}
.tw {{ overflow-x:auto; max-width:100%; background:#fff; border:1px solid #9aa3b2; border-radius:8px; padding:8px; }}
table {{ width:100%; border-collapse:collapse; font-size:.86rem; }}
th, td {{ text-align:left; padding:4px 6px; border-bottom:1px solid #d5d9e0; vertical-align:top; overflow-wrap:anywhere; }}
.gate-pass, .pass {{ color:#3f6212; font-weight:600; }} .gate-fail, .fail, .critical, .high {{ color:#b42318; font-weight:600; }}
.medium, .warn {{ color:#b45309; font-weight:600; }} .error, .incomplete {{ color:#8b1a1a; font-weight:600; }} .skipped, .low {{ color:#5b6475; }}
code {{ font-size:.8rem; overflow-wrap:anywhere; }}
</style></head><body>
<h1>Pipeline report: {e(r['name'])}</h1>
<p>Date {e(r['date'])}. Gate: <span class="gate-{e(r['gate'])}">{e(r['gate'])}</span>. Blocking findings: {len(r['blocking'])}. Waived: {len(r['waived'])}.</p>
<h2>Stages</h2><div class="tw"><table><thead><tr><th>Stage</th><th>Status</th><th>Detail</th></tr></thead><tbody>{rows}</tbody></table></div>
<h2>Findings</h2><div class="tw"><table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Message</th></tr></thead><tbody>{finds or "<tr><td colspan=4>None</td></tr>"}</tbody></table></div>
</body></html>
"""
