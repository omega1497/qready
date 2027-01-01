"""Filesystem scanner: source code, config files, key material, certificates, dependency manifests."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .models import Finding
from .policy import _infer_key_size
from .rules import ALL_EXT, RULES, CODE_EXT, DEPENDENCY_HINTS
from . import certs, textprep
from .sshconfig import is_ssh_config_path, scan_ssh_config

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env", "__pycache__",
    "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", "vendor", "target", ".idea",
}
NOISE_DIRS = {".git", ".hg", ".svn", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", ".idea"}
MAX_FILE_BYTES = 1_000_000
MAX_LINE = 2000
KEY_EXT = {".pem", ".crt", ".cer", ".der", ".key", ".pub"}
KEY_NAMES = re.compile(r"^(id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|ssh_host_\w+_key(\.pub)?|authorized_keys)$")
TEST_HINT = re.compile(r"(^|[\\/])(tests?|testing|spec|__tests__|fixtures?|examples?|demo)([\\/]|$)|_test\.|\.test\.|test_", re.I)

MANIFESTS = {"requirements.txt", "pyproject.toml", "setup.py", "setup.cfg", "Pipfile",
             "package.json", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "Cargo.toml"}


def is_test_path(path: str) -> bool:
    return bool(TEST_HINT.search(path))


def new_coverage() -> dict:
    """What a scan did not look at. Filled by scan_path, shown in the reports."""
    return {"files_scanned": 0, "folders": [], "too_large": [], "long_lines": [], "unreadable": [], "links": [],
            "other_types": {}, "marked_non_security": 0}


def iter_files(root: Path, coverage: dict | None = None):
    cov = coverage if coverage is not None else new_coverage()
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        skipped = [d for d in dirnames if d in SKIP_DIRS or d.startswith(".")]
        cov["folders"] += [(Path(dirpath) / d).relative_to(root).as_posix() for d in skipped if d not in NOISE_DIRS]
        dirnames[:] = sorted(d for d in dirnames if d not in skipped)
        for name in sorted(filenames):
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            try:
                if p.is_symlink():
                    cov["links"].append(rel)
                    continue
                if p.stat().st_size > MAX_FILE_BYTES:
                    cov["too_large"].append(rel)
                    continue
            except OSError:
                cov["unreadable"].append(rel)
                continue
            yield p


def _read_text(p: Path) -> str | None:
    try:
        data = p.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def scan_text(text: str, rel: str, ext: str, coverage: dict | None = None) -> list[Finding]:
    findings: list[Finding] = []
    source = "code" if ext in CODE_EXT else "config"
    test = is_test_path(rel)
    seen: set[tuple[str, int]] = set()
    resolved: dict[int, list[str]] = {}
    original = textprep.split_lines(text)
    if ext == ".py":
        lines, resolved, marked = textprep.prepare_python(text)
        if coverage is not None:
            coverage["marked_non_security"] += marked
    else:
        lines = textprep.split_lines(textprep.strip_comments(text, ext))
    rules = [r for r in RULES if ext in r.extensions]
    too_long = False

    def add(key, lineno, match, **kw):
        if (key, lineno) in seen:
            return
        seen.add((key, lineno))
        findings.append(Finding(source=source, location=rel, line=lineno, snippet=original[lineno - 1].strip()[:160],
                                rule_id=key, is_test=test, extra={"match": match}, **kw))

    for lineno, line in enumerate(lines, 1):
        if len(line) > MAX_LINE:
            too_long = True
            continue
        if source == "config":
            for version in textprep.tls_versions(line):
                add("tls-version-" + version.lower(), lineno, version, algorithm=version, primitive="protocol",
                    status="broken", note="Outdated protocol version. Allow TLS 1.2 and TLS 1.3 only.")
        line = textprep.strip_exclusions(line, source == "config")
        # Names resolved through imports: `from hashlib import md5 as h; h(x)` is matched as `hashlib.md5`.
        candidates = [line, *dict.fromkeys(resolved.get(lineno, ()))]
        for rule in rules:
            hits = [m.group(0) for c in candidates for m in rule.pattern.finditer(c)]
            if hits:
                add(rule.id, lineno, " ".join(dict.fromkeys(hits)), algorithm=rule.algorithm,
                    primitive=rule.primitive, status=rule.status, note=rule.note)
    if too_long and coverage is not None:
        coverage["long_lines"].append(rel)
    return findings


def without_source(f: Finding) -> dict:
    """A finding as a dict without the source line, for files that leave the customer's computer."""
    d = f.to_dict()
    d["extra"] = {k: v for k, v in f.extra.items() if k != "match"}
    if "match" in f.extra:
        d["key_size"] = f.key_size or _infer_key_size(f.algorithm, f"{f.algorithm} {f.snippet}")
        d["snippet"] = f.extra["match"]
    return d


def scan_dependencies(p: Path, rel: str) -> list[Finding]:
    text = _read_text(p)
    if not text:
        return []
    names: set[str] = set()
    if p.name == "package.json":
        try:
            data = json.loads(text)
            for k in ("dependencies", "devDependencies", "peerDependencies"):
                names.update((data.get(k) or {}).keys())
        except (json.JSONDecodeError, AttributeError):
            pass
    else:
        lowered = text.lower()
        for dep in DEPENDENCY_HINTS:
            if re.search(r"(^|[\s\"'=:/<>@\[])" + re.escape(dep) + r"([\s\"'=<>~!;:\],@/]|$)", lowered, re.M):
                names.add(dep)
    out = []
    for name in sorted(names):
        hint = DEPENDENCY_HINTS.get(name.lower())
        if not hint:
            continue
        good = "post-quantum" in hint
        out.append(Finding(
            algorithm="library:" + name, primitive="library",
            status="quantum-safe" if good else "review",
            source="dependency", location=rel, note=hint, is_test=is_test_path(rel),
        ))
    return out


def _config_ext(p: Path) -> str:
    """nginx and Apache sites often have no extension, or end like a domain name."""
    ext = p.suffix.lower()
    if ext not in ALL_EXT and ext not in KEY_EXT and p.parent.name in ("sites-available", "sites-enabled"):
        return ".conf"
    return ext


def scan_path(root: str | Path, coverage: dict | None = None) -> list[Finding]:
    root = Path(root)
    base = root if root.is_dir() else root.parent
    cov = coverage if coverage is not None else new_coverage()
    findings: list[Finding] = []
    for p in iter_files(root, cov):
        rel = str(p.relative_to(base)) if p != base else p.name
        ext = _config_ext(p)
        known = False
        if p.name in MANIFESTS:
            known = True
            findings.extend(scan_dependencies(p, rel))
        if is_ssh_config_path(p):
            text = _read_text(p)
            if text is None:
                cov["unreadable"].append(rel)
                continue
            findings.extend(scan_ssh_config(text, rel, is_test_path(rel)))
            cov["files_scanned"] += 1
            continue
        if ext in KEY_EXT or KEY_NAMES.match(p.name):
            findings.extend(certs.scan_key_file(p, rel, is_test_path(rel)))
            cov["files_scanned"] += 1
            continue
        if ext in ALL_EXT:
            text = _read_text(p)
            if text is None:
                cov["unreadable"].append(rel)
                continue
            known = True
            findings.extend(scan_text(text, rel, ext, cov))
        if known:
            cov["files_scanned"] += 1
        else:
            kind = ext or "no extension"
            cov["other_types"][kind] = cov["other_types"].get(kind, 0) + 1
    return findings
