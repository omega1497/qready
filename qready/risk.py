"""Risk prioritisation, readiness score and rule-based migration guidance."""
from __future__ import annotations

from collections import defaultdict

from .models import Finding

BASE = {"broken": 90, "quantum-vulnerable": 70, "weakened": 30, "review": 20, "quantum-safe": 0}
PENALTY = {"broken": 5, "quantum-vulnerable": 3, "weakened": 1}

REMEDIATION = {
    "RSA": "Key exchange/encryption: move to hybrid ML-KEM-768 (e.g. X25519MLKEM768 in TLS). "
           "Signatures/JWT (RS256/PS256): plan ML-DSA-65 once your libraries and CA support it; "
           "until then use RSA-3072+ and make the algorithm configurable (crypto-agility).",
    "ECDSA": "Plan migration to ML-DSA-65 (FIPS 204) in hybrid mode with ECDSA; wrap signing behind one interface so the algorithm can be swapped.",
    "EdDSA": "Plan migration to ML-DSA or SLH-DSA. For SSH, OpenSSH 10+ defaults to hybrid mlkem768x25519 key exchange; host keys still need a PQC plan.",
    "ECDH": "Highest priority ('store now, decrypt later'): switch key exchange to hybrid X25519MLKEM768 (OpenSSL 3.5+, Go 1.24+, BoringSSL, liboqs).",
    "DH": "Replace finite-field DH with hybrid ML-KEM key exchange.",
    "DSA": "Remove DSA entirely; it is deprecated today. Use ML-DSA (or ECDSA/Ed25519 as an interim step).",
    "diffie-hellman-group1-sha1": "Remove from KexAlgorithms; use mlkem768x25519-sha256 (OpenSSH 9.9+).",
    "diffie-hellman-group14-sha1": "Remove from KexAlgorithms; use mlkem768x25519-sha256 (OpenSSH 9.9+).",
    "diffie-hellman-group-exchange-sha1": "Remove from KexAlgorithms; use mlkem768x25519-sha256 (OpenSSH 9.9+).",
    "ssh-rsa": "Disable SHA-1 RSA signatures; use rsa-sha2-256/512 now and plan PQC host keys.",
    "3des-cbc": "Remove; use aes256-gcm@openssh.com or chacha20-poly1305@openssh.com.",
    "MD5": "Replace with SHA-256/SHA-3 immediately (already broken, independent of quantum).",
    "SHA-1": "Replace with SHA-256/SHA-3 immediately (already broken for signatures).",
    "DES/3DES": "Replace with AES-256-GCM.",
    "RC4": "Replace with AES-256-GCM or ChaCha20-Poly1305.",
    **dict.fromkeys(("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"),
                    "Disable this protocol version; allow TLS 1.2 and TLS 1.3 only."),
    "AES-ECB": "Use an authenticated mode: AES-256-GCM.",
    "AES-128": "Upgrade to AES-256 for data that must stay confidential beyond ~2035.",
}


def family(algorithm: str) -> str:
    a = algorithm.split(" ")[0]
    return a


def prioritise(findings: list[Finding]) -> list[Finding]:
    for f in findings:
        score = BASE.get(f.status, 20)
        if f.status in ("broken", "quantum-vulnerable"):
            if f.primitive in ("key-agree", "kem", "pke"):
                score += 10          # harvest-now-decrypt-later exposure
            if f.source in ("tls", "key-material", "certificate"):
                score += 8           # deployed, not just referenced
            if f.extra.get("private"):
                score += 10          # private key sitting in the repo
        if f.source == "dependency":
            score = min(score, 25)
        if f.is_test:
            score -= 40
        f.priority = max(0, min(100, score))
    findings.sort(key=lambda f: (-f.priority, f.location, f.line or 0))
    return findings


def readiness_score(findings: list[Finding]) -> tuple[int, str]:
    """0-100, higher is better. Counts unique (algorithm, file) pairs outside test code."""
    seen = set()
    penalty = 0
    for f in findings:
        if f.is_test or f.status not in PENALTY:
            continue
        key = (family(f.algorithm), f.location)
        if key in seen:
            continue
        seen.add(key)
        penalty += PENALTY[f.status]
    score = round(100 / (1 + penalty / 20))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 50 else "D" if score >= 25 else "F"
    return score, grade


def summarise(findings: list[Finding]) -> dict:
    by_status = defaultdict(int)
    for f in findings:
        by_status[f.status] += 1
    groups: dict[str, dict] = {}
    for f in findings:
        if f.status in ("quantum-safe",) or f.source == "dependency":
            continue
        fam = family(f.algorithm)
        g = groups.setdefault(fam, {"algorithm": fam, "status": f.status, "count": 0, "files": set(),
                                    "max_priority": 0, "test_only": True,
                                    "remediation": REMEDIATION.get(fam, "Review usage and plan a quantum-safe replacement.")})
        g["count"] += 1
        g["files"].add(f.location)
        g["max_priority"] = max(g["max_priority"], f.priority)
        g["test_only"] = g["test_only"] and f.is_test
        if BASE.get(f.status, 0) > BASE.get(g["status"], 0):
            g["status"] = f.status
    plan = sorted(groups.values(), key=lambda g: (-g["max_priority"], -g["count"]))
    for g in plan:
        g["files"] = sorted(g["files"])
    score, grade = readiness_score(findings)
    return {"score": score, "grade": grade, "by_status": dict(by_status), "plan": plan,
            "total": len(findings)}
