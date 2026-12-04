import json
from datetime import date
from pathlib import Path

import pytest

from devsecops import checks
from devsecops.cli import main
from devsecops.pipeline import load_waivers, run_pipeline

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


def write(tmp, name, text):
    p = tmp / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def rules(findings):
    return sorted({f.rule for f in findings})


def test_sast_flags_the_known_shapes(tmp_path):
    write(tmp_path, "a.py", "import subprocess, pickle, yaml, requests, hashlib\n"
          "subprocess.run('x', shell=True)\neval('1')\npickle.loads(b'')\nyaml.load('a: 1')\n"
          "requests.get('https://x', verify=False)\nhashlib.md5(b'')\n")
    assert rules(checks.sast(tmp_path)) == ["SAST-001", "SAST-002", "SAST-003", "SAST-004", "SAST-005", "SAST-006"]


def test_safe_yaml_and_list_subprocess_are_not_flagged(tmp_path):
    write(tmp_path, "a.py", "import subprocess, yaml\nsubprocess.run(['ls'], shell=False)\n"
          "yaml.load('a: 1', Loader=yaml.SafeLoader)\n")
    assert checks.sast(tmp_path) == []


def test_secrets_detect_formats_and_ignore_plain_text(tmp_path):
    write(tmp_path, "c.py", 'k = "AKIA' + "A" * 16 + '"\n' + 'password = "hunter2hunter2"\n')
    write(tmp_path, "d.txt", "no secrets here\n")
    got = checks.secrets(tmp_path)
    assert {f.rule for f in got} == {"SEC-002", "SEC-004"}


def test_private_key_is_critical(tmp_path):
    header = "-----BEGIN RSA " + "PRIVATE KEY-----"  # built at run time so this file holds no key header
    write(tmp_path, "k.pem", header + chr(10))
    assert any(f.rule == "SEC-001" for f in checks.secrets(tmp_path))


def test_lint_reports_syntax_error_and_bare_except(tmp_path):
    write(tmp_path, "bad.py", "def f(:\n")
    write(tmp_path, "ok.py", "try:\n    pass\nexcept:\n    pass\n")
    got = {f.rule for f in checks.lint(tmp_path)}
    assert got == {"LINT-001", "LINT-002"}


def test_dockerfile_rules(tmp_path):
    write(tmp_path, "Dockerfile", "FROM python:latest\nADD https://x.test/a /a\nENV API_TOKEN=abc\n")
    got = rules(checks.iac(tmp_path))
    assert got == ["IAC-001", "IAC-002", "IAC-003", "IAC-004"]


def test_pinned_dockerfile_with_user_is_clean(tmp_path):
    write(tmp_path, "Dockerfile", "FROM python:3.13-slim\nUSER appuser\nCOPY . /app\n")
    assert checks.iac(tmp_path) == []


def test_pinning_levels(tmp_path):
    write(tmp_path, "requirements.txt", "a==1.0\nb>=2\nc\n")
    got = {f.rule for f in checks.dependency_pinning(tmp_path)}
    assert got == {"DEP-001", "DEP-002"}


def test_exclusions_apply_to_every_check(tmp_path):
    write(tmp_path, "skip/a.py", "eval('1')\n")
    write(tmp_path, "keep/b.py", "eval('1')\n")
    checks.EXCLUDED[:] = ["skip"]
    try:
        assert [f.path for f in checks.sast(tmp_path)] == ["keep/b.py"]
    finally:
        checks.EXCLUDED[:] = []


def test_waiver_suppresses_only_its_fingerprint(tmp_path):
    src = tmp_path / "proj"
    write(src, "a.py", "eval('1')\n")
    waiver = write(tmp_path, "w.json", json.dumps({"waivers": [
        {"fingerprint": "SAST-001:a.py", "owner": "lead", "reason": "legacy calc, tracked", "expires": "2027-01-01"}]}))
    r = run_pipeline(src, tmp_path / "out", "w", waiver, date(2026, 12, 4), skip_tests=True, skip_audit=True)
    assert r["gate"] == "pass" and len(r["waived"]) == 1 and r["blocking"] == []


def test_expired_waiver_blocks_again_and_is_reported(tmp_path):
    src = tmp_path / "proj"
    write(src, "a.py", "eval('1')\n")
    waiver = write(tmp_path, "w.json", json.dumps({"waivers": [
        {"fingerprint": "SAST-001:a.py", "owner": "lead", "reason": "old", "expires": "2026-01-01"}]}))
    r = run_pipeline(src, tmp_path / "out", "w", waiver, date(2026, 12, 4), skip_tests=True, skip_audit=True)
    assert r["gate"] == "fail"
    assert any(f["rule"] == "WAIVE-001" for f in r["findings"])


def test_incomplete_waiver_is_reported_not_applied(tmp_path):
    waiver = write(tmp_path, "w.json", json.dumps({"waivers": [{"fingerprint": "SAST-001:a.py", "owner": "", "reason": "x", "expires": "2030-01-01"}]}))
    active, problems = load_waivers(waiver, date(2026, 12, 4))
    assert active == {} and problems[0].rule == "WAIVE-000"


def test_failing_tests_fail_the_gate(tmp_path):
    write(tmp_path, "test_x.py", "def test_bad():\n    assert False\n")
    r = run_pipeline(tmp_path, tmp_path / "out", "t", None, date(2026, 12, 4), skip_audit=True)
    assert [s["status"] for s in r["stages"] if s["stage"] == "tests"] == ["fail"]
    assert r["gate"] == "fail"


def test_vulnerable_sample_fails_and_clean_sample_passes(tmp_path):
    bad = run_pipeline(SAMPLES / "vulnerable_app", tmp_path / "out", "bad", None, date(2026, 12, 4), skip_audit=True)
    good = run_pipeline(SAMPLES / "clean_app", tmp_path / "out", "good", None, date(2026, 12, 4), skip_audit=True)
    assert bad["gate"] == "fail" and len(bad["blocking"]) >= 6
    assert good["gate"] == "pass" and good["blocking"] == []


def test_cli_exit_codes(tmp_path):
    assert main([str(SAMPLES / "vulnerable_app"), "--name", "v", "--out", str(tmp_path), "--skip-audit"]) == 1
    assert main([str(SAMPLES / "clean_app"), "--name", "c", "--out", str(tmp_path), "--skip-audit"]) == 0
    assert main([str(tmp_path / "missing"), "--name", "x", "--out", str(tmp_path)]) == 2
