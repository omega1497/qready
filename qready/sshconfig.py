"""Parse OpenSSH sshd_config / ssh_config files for algorithm settings relevant to quantum readiness."""
from __future__ import annotations

import fnmatch
import re
import shlex
from pathlib import PurePath

from .models import Finding
from .sshprobe import PQ_RECOMMENDATION, HOSTKEY_NOTE, classify_weak, hostkey_family, is_kex_marker, is_pq_kex

CONFIG_NAMES = {"sshd_config", "ssh_config"}
CONFIG_DIRS = {"sshd_config.d", "ssh_config.d"}

# keyword (lower-case) -> algorithm kind used by classify_weak
ALG_DIRECTIVES = {
    "kexalgorithms": "kex",
    "ciphers": "cipher",
    "macs": "mac",
    "hostkeyalgorithms": "hostkey",
    "pubkeyacceptedalgorithms": "hostkey",
    "pubkeyacceptedkeytypes": "hostkey",
    "hostbasedacceptedalgorithms": "hostkey",
    "hostbasedacceptedkeytypes": "hostkey",
    "casignaturealgorithms": "hostkey",
}
KEYFILE_DIRECTIVES = {"hostkey", "identityfile"}
_KEYFILE_RE = re.compile(r"(?:^|[_\-./])(rsa|dsa|ecdsa|ed25519|ed448)(?:[_\-.]|$)", re.I)
_LINE_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)(.*)$")


def is_ssh_config_path(path) -> bool:
    """True for files named sshd_config / ssh_config or *.conf inside sshd_config.d / ssh_config.d."""
    p = PurePath(str(path).replace("\\", "/"))
    if p.name in CONFIG_NAMES:
        return True
    return p.suffix.lower() == ".conf" and p.parent.name in CONFIG_DIRS


def _strip_comment(line: str) -> str:
    s = line.strip()
    if s.startswith("#"):
        return ""
    # OpenSSH >= 9.x accepts trailing comments; be lenient and drop " # ..." outside quotes.
    out, quote = [], None
    for i, ch in enumerate(s):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and (i == 0 or s[i - 1].isspace()):
            break
        out.append(ch)
    return "".join(out).strip()


def _args(value: str) -> list[str]:
    try:
        return shlex.split(value)
    except ValueError:
        return value.split()


def _keyfile_family(path: str) -> str | None:
    name = PurePath(path.replace("\\", "/")).name
    m = _KEYFILE_RE.search(name)
    if not m:
        return None
    return hostkey_family({"rsa": "ssh-rsa", "dsa": "ssh-dss", "ecdsa": "ecdsa", "ed25519": "ed25519",
                           "ed448": "ed448"}[m.group(1).lower()])


def scan_ssh_config(text: str, rel: str, is_test: bool) -> list[Finding]:
    findings: list[Finding] = []

    def add(**kw):
        findings.append(Finding(source="config", location=rel, is_test=is_test, **kw))

    for lineno, raw in enumerate(text.splitlines(), 1):
        if len(raw) > 4000:
            continue
        line = _strip_comment(raw)
        m = _LINE_RE.match(line) if line else None
        if not m:
            continue
        keyword, value = m.group(1).lower(), m.group(2).strip()
        snippet = line[:160]
        # Match / Host blocks need no special handling: directives inside them are scanned like any other.

        if keyword in ALG_DIRECTIVES:
            kind = ALG_DIRECTIVES[keyword]
            args = _args(value)
            if not args:
                continue
            spec = ",".join(args)
            prefix = spec[0] if spec[0] in "+-^" else ""
            names = [n.strip() for n in spec[len(prefix):].split(",") if n.strip()]

            if prefix == "-":
                # Removing algorithms from the default list. Only a concern if PQ KEX gets removed.
                if kind == "kex":
                    removed_pq = [n for n in names if any(fnmatch.fnmatch(pq, n.lower()) for pq in
                                                          ("mlkem768x25519-sha256", "sntrup761x25519-sha512",
                                                           "sntrup761x25519-sha512@openssh.com"))]
                    if removed_pq:
                        add(algorithm="ECDH (classical SSH key exchange only)", primitive="key-agree",
                            status="quantum-vulnerable", line=lineno, snippet=snippet, rule_id="sshcfg-kex-no-pq",
                            note="Hybrid post-quantum key exchange explicitly removed from the defaults. "
                                 + PQ_RECOMMENDATION)
                continue

            if kind == "kex" and not prefix:
                real = [n for n in names if not is_kex_marker(n)]
                pq = [n for n in real if is_pq_kex(n)]
                if pq:
                    add(algorithm="ML-KEM (hybrid SSH key exchange)" if any("mlkem" in n.lower() for n in pq)
                        else "sntrup761 (hybrid SSH key exchange)", primitive="kem", status="quantum-safe",
                        line=lineno, snippet=snippet, rule_id="sshcfg-kex-pq",
                        note="Hybrid post-quantum key exchange configured. Good.")
                elif real:
                    add(algorithm="ECDH (classical SSH key exchange only)", primitive="key-agree",
                        status="quantum-vulnerable", line=lineno, snippet=snippet, rule_id="sshcfg-kex-no-pq",
                        note="Explicit KexAlgorithms list without hybrid post-quantum key exchange. "
                             + PQ_RECOMMENDATION)

            for n in names:
                c = classify_weak(kind, n)
                if c:
                    status, primitive, note = c
                    add(algorithm=n, primitive=primitive, status=status, line=lineno, snippet=snippet,
                        rule_id=f"sshcfg-weak-{kind}", note="Explicitly enabled: " + note)

        elif keyword in KEYFILE_DIRECTIVES:
            args = _args(value)
            if not args:
                continue
            fam = _keyfile_family(args[0])
            if not fam or fam == "PQ":
                continue
            if fam == "DSA":
                add(algorithm="DSA", primitive="signature", status="broken", line=lineno, snippet=snippet,
                    rule_id="sshcfg-keyfile", note="DSA keys are obsolete (1024 bit, SHA-1). Remove them.")
                continue
            label = {"Ed25519": "EdDSA (Ed25519 key)", "Ed448": "EdDSA (Ed448 key)"}.get(fam, fam + " (key)")
            add(algorithm=label, primitive="signature", status="quantum-vulnerable", line=lineno,
                snippet=snippet, rule_id="sshcfg-keyfile", note=HOSTKEY_NOTE)
    return findings
