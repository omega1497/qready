"""Check a live TLS endpoint: protocol version, cipher, and certificate key algorithm."""
from __future__ import annotations

import socket
import ssl

from cryptography import x509

from .models import Finding
from .certs import cert_finding


def check_tls(host: str, port: int = 443, timeout: float = 8.0) -> list[Finding]:
    location = f"{host}:{port}"
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we inspect, not trust; never used to send data
    findings: list[Finding] = []
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                version = tls.version() or "unknown"
                cipher_name, _, bits = tls.cipher() or ("unknown", None, None)
                der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as e:
        return [Finding(algorithm="n/a", primitive="protocol", status="review", source="tls",
                        location=location, note=f"Could not connect: {e}")]

    proto_status = "broken" if version in ("SSLv3", "TLSv1", "TLSv1.1") else "review"
    findings.append(Finding(
        algorithm=version, primitive="protocol", status=proto_status, source="tls", location=location,
        snippet=f"cipher={cipher_name} ({bits} bit)",
        note=("Outdated TLS version - disable." if proto_status == "broken" else
              "Key-exchange group not visible to this check. Verify hybrid PQC with "
              "`openssl s_client -connect HOST:443 -groups X25519MLKEM768` (OpenSSL 3.5+); if it fails, "
              "the endpoint uses classical ECDHE, which is exposed to 'store now, decrypt later'."),
        extra={"cipher": cipher_name, "bits": bits},
    ))
    if der:
        findings.append(cert_finding(x509.load_der_x509_certificate(der), location, False, source="tls"))
    return findings
