"""Filesystem scanner: source code, config files, key material, certificates, dependency manifests."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .models import Finding
from .rules import RULES, CODE_EXT, DEPENDENCY_HINTS
from . import certs
from .sshconfig import is_ssh_config_path, scan_ssh_config

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env", "__pycache__",
    "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", "vendor", "target", ".idea",
}
MAX_FILE_BYTES = 1_000_000
KEY_EXT = {".pem", ".crt", ".cer", ".der", ".key", ".pub"}
KEY_NAMES = re.compile(r"^(id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|ssh_host_\w+_key(\.pub)?|authorized_keys)$")
TEST_HINT = re.compile(r"(^|[\\/])(tests?|testing|spec|__tests__|fixtures?|examples?|demo)([\\/]|$)|_test\.|\.test\.|test_", re.I)

MANIFESTS = {"requirements.txt", "pyproject.toml", "setup.py", "setup.cfg", "Pipfile",
             "package.json", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "Cargo.toml"}


def is_test_path(path: str) -> bool:
    return bool(TEST_HINT.search(path))


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for name in filenames:
            p = Path(dirpath) / name
            try:
                if p.is_symlink() or p.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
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


def scan_text(text: str, rel: str, ext: str) -> list[Finding]:
    findings: list[Finding] = []
    source = "code" if ext in CODE_EXT else "config"
    test = is_test_path(rel)
    seen: set[tuple[str, int]] = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:
            continue
        for rule in RULES:
            if ext not in rule.extensions:
                continue
            if rule.pattern.search(line):
                key = (rule.id, lineno)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(Finding(
                    algorithm=rule.algorithm, primitive=rule.primitive, status=rule.status,
                    source=source, location=rel, line=lineno, snippet=line.strip()[:160],
                    rule_id=rule.id, note=rule.note, is_test=test,
                ))
    return findings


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


def scan_path(root: str | Path) -> list[Finding]:
    root = Path(root)
    base = root if root.is_dir() else root.parent
    findings: list[Finding] = []
    for p in iter_files(root):
        rel = str(p.relative_to(base)) if p != base else p.name
        ext = p.suffix.lower()
        if p.name in MANIFESTS:
            findings.extend(scan_dependencies(p, rel))
        if is_ssh_config_path(p):
            text = _read_text(p)
            if text:
                findings.extend(scan_ssh_config(text, rel, is_test_path(rel)))
            continue
        if ext in KEY_EXT or KEY_NAMES.match(p.name):
            findings.extend(certs.scan_key_file(p, rel, is_test_path(rel)))
            continue
        if ext in {r for rule in RULES for r in rule.extensions}:
            text = _read_text(p)
            if text:
                findings.extend(scan_text(text, rel, ext))
    return findings
