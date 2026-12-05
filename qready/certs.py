"""Parse certificates and key files to identify algorithm and key size."""
from __future__ import annotations

import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, ed25519, ed448, dh

from .models import Finding

PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", re.S)
SSH_PUB = re.compile(r"^(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp\d+|sk-\S+)\s+\S+", re.M)

SSH_ALGOS = {
    "ssh-rsa": ("RSA", "signature"),
    "ssh-dss": ("DSA", "signature"),
    "ssh-ed25519": ("EdDSA", "signature"),
}


def describe_key(key) -> tuple[str, str, int | None]:
    """Return (algorithm, primitive, key_size) for a public or private key object."""
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return "RSA", "pke", key.key_size
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return f"ECDSA ({key.curve.name})", "signature", key.curve.key_size
    if isinstance(key, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
        return "DSA", "signature", key.key_size
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        return "EdDSA (Ed25519)", "signature", 256
    if isinstance(key, (ed448.Ed448PublicKey, ed448.Ed448PrivateKey)):
        return "EdDSA (Ed448)", "signature", 448
    if isinstance(key, (dh.DHPublicKey, dh.DHPrivateKey)):
        return "DH", "key-agree", key.key_size
    return type(key).__name__, "unknown", None


def status_for(algorithm: str, key_size: int | None) -> str:
    a = algorithm.upper()
    if a.startswith("DSA") or (a.startswith("RSA") and key_size and key_size < 2048):
        return "broken"
    if any(a.startswith(x) for x in ("RSA", "ECDSA", "EDDSA", "DH")):
        return "quantum-vulnerable"
    if "ML-DSA" in a or "ML-KEM" in a or "SLH-DSA" in a:
        return "quantum-safe"
    return "review"


def cert_finding(cert: x509.Certificate, location: str, is_test: bool, source="certificate") -> Finding:
    algo, prim, size = describe_key(cert.public_key())
    try:
        sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else ""
    except Exception:  # unsupported algorithm
        sig_hash = ""
    status = status_for(algo, size)
    if sig_hash in ("md5", "sha1"):
        status = "broken"
    subject = cert.subject.rfc4514_string()
    try:
        not_after = cert.not_valid_after_utc.date().isoformat()
    except AttributeError:
        not_after = cert.not_valid_after.date().isoformat()
    return Finding(
        algorithm=algo, primitive=prim, status=status, source=source, location=location,
        key_size=size, is_test=is_test,
        snippet=f"subject={subject}; signature-hash={sig_hash or 'n/a'}; expires={not_after}",
        note="Certificate key is quantum-vulnerable; plan hybrid/PQC certificates once your CA supports ML-DSA."
        if status == "quantum-vulnerable" else "",
        extra={"subject": subject, "signature_hash": sig_hash, "not_after": not_after},
    )


def scan_key_file(p: Path, rel: str, is_test: bool) -> list[Finding]:
    try:
        data = p.read_bytes()
    except OSError:
        return []
    findings: list[Finding] = []

    blocks = [m.group(0) for m in PEM_BLOCK.finditer(data)]
    for block in blocks:
        label = PEM_BLOCK.match(block).group(1).decode()
        try:
            if "CERTIFICATE" in label and "REQUEST" not in label:
                findings.append(cert_finding(x509.load_pem_x509_certificate(block), rel, is_test))
                continue
            if "PRIVATE KEY" in label:
                if "OPENSSH" in label:
                    key = serialization.load_ssh_private_key(block, password=None)
                else:
                    key = serialization.load_pem_private_key(block, password=None)
                src = "key-material"
            elif "PUBLIC KEY" in label:
                key = serialization.load_pem_public_key(block)
                src = "key-material"
            else:
                continue
            algo, prim, size = describe_key(key)
            findings.append(Finding(
                algorithm=algo, primitive=prim, status=status_for(algo, size), source=src,
                location=rel, key_size=size, is_test=is_test,
                snippet=f"{label} ({size or '?'} bit)",
                note="PRIVATE KEY stored in repository - move to a secret manager / HSM."
                if "PRIVATE" in label else "",
                extra={"private": "PRIVATE" in label},
            ))
        except (ValueError, TypeError, Exception):
            # encrypted or unsupported key: report as unknown private key material
            if "PRIVATE" in label:
                findings.append(Finding(
                    algorithm="unknown (encrypted/unsupported)", primitive="unknown", status="review",
                    source="key-material", location=rel, is_test=is_test, snippet=label,
                    note="Private key material stored in repository.", extra={"private": True},
                ))

    if not blocks:
        # DER certificate?
        if p.suffix.lower() in (".der", ".cer", ".crt"):
            try:
                findings.append(cert_finding(x509.load_der_x509_certificate(data), rel, is_test))
                return findings
            except Exception:
                pass
        text = data.decode("utf-8", errors="replace")
        for m in SSH_PUB.finditer(text):
            kind = m.group(1)
            if kind.startswith("ecdsa"):
                algo, prim = "ECDSA (" + kind.split("-")[-1] + ")", "signature"
            else:
                algo, prim = SSH_ALGOS.get(kind, (kind, "signature"))
            size = None
            try:
                key = serialization.load_ssh_public_key(m.group(0).encode())
                algo, prim, size = describe_key(key)
            except Exception:
                pass
            findings.append(Finding(
                algorithm=algo, primitive=prim, status=status_for(algo, size), source="key-material",
                location=rel, key_size=size, is_test=is_test, snippet=f"SSH public key {kind}",
            ))
    return findings
