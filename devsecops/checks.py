"""Checks used by the pipeline stages. Each check returns Finding objects; none of them changes the code it reads.

Severities: critical | high | medium | low. Fingerprints (rule + relative path) let a waiver target one finding
without depending on line numbers, which move when code changes.
"""
from __future__ import annotations

import ast
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "__pycache__", "node_modules", ".pytest_cache", "reports"}
# Relative path prefixes excluded from every check (set per run by the pipeline, e.g. intentionally weak samples).
EXCLUDED: list[str] = []


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    message: str

    @property
    def fingerprint(self) -> str:
        return f"{self.rule}:{self.path}"

    def as_dict(self) -> dict:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint
        return d


def files(root: Path, pattern: str):
    for p in sorted(root.rglob(pattern)):
        rp = p.relative_to(root).as_posix()
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if any(rp == ex or rp.startswith(ex.rstrip("/") + "/") for ex in EXCLUDED):
            continue
        if p.is_file():
            yield p


def rel(root: Path, p: Path) -> str:
    return p.relative_to(root).as_posix()


# ---- lint: syntax and bare except
def lint(root: Path) -> list[Finding]:
    out = []
    for p in files(root, "*.py"):
        src = p.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(src, filename=str(p))
        except SyntaxError as exc:
            out.append(Finding("LINT-001", "high", rel(root, p), exc.lineno or 0, f"syntax error: {exc.msg}"))
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler) and node.type is None:
                out.append(Finding("LINT-002", "low", rel(root, p), node.lineno, "bare 'except:' hides errors"))
    return out


# ---- secrets: patterns for common credential formats
SECRET_PATTERNS = [
    ("SEC-001", "critical", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "private key block"),
    ("SEC-002", "high", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id format"),
    ("SEC-003", "high", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "GitHub token format"),
    ("SEC-004", "medium", re.compile(r"""(?i)\b(password|passwd|secret|api[_-]?key|token)\b\s*[:=]\s*['"][^'"\s]{8,}['"]"""),
     "credential assigned a literal value"),
]


def secrets(root: Path) -> list[Finding]:
    out = []
    for p in files(root, "*"):
        if not p.is_file() or p.stat().st_size > 1024 * 1024:
            continue  # large files are skipped; binary files fail to decode and are skipped below
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for rule, sev, pat, label in SECRET_PATTERNS:
                if pat.search(line):
                    out.append(Finding(rule, sev, rel(root, p), n, f"possible secret: {label}"))
    return out


# ---- SAST: AST rules
def _call_name(node: ast.Call) -> str:
    f = node.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        base = f.value.id if isinstance(f.value, ast.Name) else ""
        return f"{base}.{f.attr}" if base else f.attr
    return ""


def sast(root: Path) -> list[Finding]:
    out = []
    for p in files(root, "*.py"):
        try:
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
        except SyntaxError:
            continue
        r = rel(root, p)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node)
            kw = {k.arg: k.value for k in node.keywords if k.arg}
            if name in ("eval", "exec"):
                out.append(Finding("SAST-001", "high", r, node.lineno, f"{name}() runs arbitrary code"))
            elif name in ("os.system",):
                out.append(Finding("SAST-002", "high", r, node.lineno, "os.system() runs a shell command"))
            elif name.startswith("subprocess.") and _is_true(kw.get("shell")):
                out.append(Finding("SAST-002", "high", r, node.lineno, f"{name}(shell=True) passes text to a shell"))
            elif name in ("pickle.load", "pickle.loads"):
                out.append(Finding("SAST-003", "high", r, node.lineno, f"{name}() can execute code from untrusted data"))
            elif name in ("yaml.load",) and not _safe_loader(kw):
                out.append(Finding("SAST-004", "high", r, node.lineno, "yaml.load() without SafeLoader"))
            elif name.split(".")[-1] in ("get", "post", "put", "request", "Client", "AsyncClient") and _is_false(kw.get("verify")):
                out.append(Finding("SAST-005", "high", r, node.lineno, "TLS certificate verification disabled"))
            elif name in ("hashlib.md5", "hashlib.sha1"):
                out.append(Finding("SAST-006", "low", r, node.lineno, f"{name}() is weak for security purposes"))
    return out


def _is_true(node) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _safe_loader(kw) -> bool:
    loader = kw.get("Loader")
    if loader is None:
        return False
    name = loader.attr if isinstance(loader, ast.Attribute) else getattr(loader, "id", "")
    return name in ("SafeLoader", "CSafeLoader")


# ---- IaC: Dockerfile hygiene
def iac(root: Path) -> list[Finding]:
    out = []
    for p in files(root, "Dockerfile"):
        lines = p.read_text(encoding="utf-8").splitlines()
        r = rel(root, p)
        has_user = False
        for n, raw in enumerate(lines, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            up = line.upper()
            if up.startswith("FROM "):
                image = line.split()[1]
                if ":" not in image.split("/")[-1] or image.endswith(":latest"):
                    out.append(Finding("IAC-001", "medium", r, n, f"base image '{image}' is not pinned to a version"))
            elif up.startswith("USER "):
                has_user = line.split()[1] not in ("root", "0")
            elif up.startswith("ADD ") and re.search(r"https?://", line):
                out.append(Finding("IAC-002", "medium", r, n, "ADD fetches a remote URL at build time; use COPY or a checked download"))
            elif up.startswith("ENV ") and re.search(r"(?i)(password|secret|token|api_key)", line):
                out.append(Finding("IAC-003", "high", r, n, "secret-like value set with ENV is stored in the image"))
        if not has_user:
            out.append(Finding("IAC-004", "medium", r, 1, "no non-root USER set; the container runs as root"))
    return out


# ---- dependencies: pinning
def dependency_pinning(root: Path) -> list[Finding]:
    out = []
    for p in files(root, "requirements*.txt"):
        r = rel(root, p)
        for n, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            line = raw.split("#")[0].strip()
            if not line or line.startswith("-"):
                continue
            if "==" in line:
                continue
            if ">=" in line:
                out.append(Finding("DEP-001", "low", r, n, f"'{line}' allows any newer version; pin with =="))
            else:
                out.append(Finding("DEP-002", "medium", r, n, f"'{line}' is unpinned"))
    return out


def pinned_components(root: Path) -> list[dict]:
    comps = []
    for p in files(root, "requirements*.txt"):
        for raw in p.read_text(encoding="utf-8").splitlines():
            line = raw.split("#")[0].strip()
            if "==" in line:
                name, version = line.split("==", 1)
                comps.append({"name": name.strip(), "version": version.strip(), "source": rel(root, p)})
    return comps


def sbom(root: Path, out_path: Path) -> dict:
    doc = {"bomFormat": "CycloneDX-like", "specVersion": "1.5-minimal", "components": pinned_components(root),
           "note": "Components are the pinned requirements found in the repository, not a full transitive tree."}
    out_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return doc
