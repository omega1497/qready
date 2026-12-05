"""Check a live TLS endpoint: protocol, cipher, certificate key and hybrid post-quantum key exchange."""
from __future__ import annotations

import os
import socket
import ssl

from cryptography import x509

from .models import Finding
from .certs import cert_finding, describe_key
from .pqprobe import probe_pq_kex

# Issuer names of TLS-inspecting proxies / antivirus products. If the certificate we receive was
# issued by one of these, we are not seeing the real server certificate.
INTERCEPTION_MARKERS = (
    "egress gateway", "zscaler", "netskope", "fortinet", "fortigate", "palo alto", "blue coat",
    "bluecoat", "sophos", "forcepoint", "websense", "cisco umbrella", "mcafee web gateway",
    "kaspersky", "avast", "avg web", "eset ssl", "bitdefender", "mitmproxy", "charles proxy",
    "fiddler", "burp", "proxy", "ssl inspection", "tls inspection",
)


def interception_suspected(cert: x509.Certificate) -> str | None:
    issuer = cert.issuer.rfc4514_string().lower()
    for m in INTERCEPTION_MARKERS:
        if m in issuer:
            return f"certificate issued by '{cert.issuer.rfc4514_string()}' (looks like a TLS-inspecting proxy)"
    return None


def proxy_env() -> bool:
    return any(os.environ.get(k) for k in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"))


def handshake(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    """Raw facts about one endpoint. Raises OSError/ssl.SSLError on failure."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # inspect only; nothing is sent over this connection
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            version = tls.version() or "unknown"
            cipher_name, _, bits = tls.cipher() or ("unknown", None, None)
            der = tls.getpeercert(binary_form=True)
    cert = x509.load_der_x509_certificate(der)
    algo, _, size = describe_key(cert.public_key())
    try:
        not_after = cert.not_valid_after_utc
    except AttributeError:
        not_after = cert.not_valid_after
    try:
        sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else ""
    except Exception:
        sig_hash = ""
    return {"version": version, "cipher": cipher_name, "bits": bits, "cert": cert,
            "cert_algorithm": algo, "cert_key_size": size, "cert_sig_hash": sig_hash,
            "cert_issuer": cert.issuer.rfc4514_string(), "cert_not_after": not_after,
            "intercepted": interception_suspected(cert)}


def check_tls(host: str, port: int = 443, timeout: float = 8.0) -> list[Finding]:
    location = f"{host}:{port}"
    try:
        h = handshake(host, port, timeout)
    except (OSError, ssl.SSLError, ValueError) as e:
        return [Finding(algorithm="n/a", primitive="protocol", status="review", source="tls",
                        location=location, note=f"Could not connect: {e}")]
    if h["intercepted"]:
        return [Finding(algorithm="n/a (intercepted)", primitive="protocol", status="review", source="tls",
                        location=location, snippet=h["cert_issuer"],
                        note="RESULT NOT VALID: " + h["intercepted"] + ". Run the scan from a network "
                             "without TLS inspection.", extra={"intercepted": True})]

    pq = probe_pq_kex(host, port, timeout)
    findings: list[Finding] = []
    old = h["version"] in ("SSLv3", "TLSv1", "TLSv1.1")
    findings.append(Finding(
        algorithm=h["version"], primitive="protocol", status="broken" if old else "review", source="tls",
        location=location, snippet=f"cipher={h['cipher']} ({h['bits']} bit)",
        note="Outdated TLS version - disable." if old else "", extra={"cipher": h["cipher"], "bits": h["bits"]},
    ))
    if pq["result"] == "supported":
        findings.append(Finding(algorithm="ML-KEM (hybrid key exchange)", primitive="kem",
                                status="quantum-safe", source="tls", location=location, snippet=pq["detail"],
                                note="Hybrid post-quantum key exchange supported. Good."))
    elif pq["result"] == "not-supported":
        findings.append(Finding(algorithm="ECDH (classical key exchange only)", primitive="key-agree",
                                status="quantum-vulnerable", source="tls", location=location, snippet=pq["detail"],
                                note="No hybrid PQC key exchange (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024): traffic is exposed to 'store now, decrypt later'. "
                                     "Enable X25519MLKEM768 (OpenSSL 3.5+, recent nginx/Caddy, most CDNs)."))
    findings.append(cert_finding(h["cert"], location, False, source="tls"))
    return findings
