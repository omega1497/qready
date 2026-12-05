"""Probe an SSH server's algorithm offer, including hybrid post-quantum key exchange.

We exchange identification strings (RFC 4253 sec. 4.2) and read the server's first binary packet,
its SSH_MSG_KEXINIT (RFC 4253 sec. 7.1), which lists every algorithm the server is willing to use.
We never send our own KEXINIT, never perform a key exchange and never authenticate: the connection
is closed right after the server's algorithm lists have been read.
"""
from __future__ import annotations

import socket
import struct
import time

from . import __version__
from .models import Finding

SSH_MSG_KEXINIT = 20
MAX_PACKET = 256 * 1024          # cap for a single binary packet
MAX_BANNER_BYTES = 64 * 1024     # cap for identification line + pre-banner lines
MAX_LINE = 8192

PQ_KEX_NAMES = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
)

# Pseudo-algorithms that appear in kex_algorithms but are protocol extension markers, not real KEX.
KEX_MARKERS = ("ext-info-", "kex-strict-", "kex-strict-s-", "kex-strict-c-")

PQ_RECOMMENDATION = ("Enable hybrid post-quantum key exchange: OpenSSH 9.9+ / 10 with "
                     "KexAlgorithms mlkem768x25519-sha256 (default in OpenSSH 10). Without it, recorded "
                     "SSH sessions are exposed to 'store now, decrypt later'.")
HOSTKEY_NOTE = ("Host key signatures are broken by Shor's algorithm. No post-quantum SSH host key algorithm "
                "is standardised yet; keep an inventory and plan migration to ML-DSA once available.")


# ---------------------------------------------------------------------------------------------
# Algorithm classification (shared with sshconfig.py)
# ---------------------------------------------------------------------------------------------

def is_pq_kex(name: str) -> bool:
    n = name.lower()
    return "mlkem" in n or "sntrup" in n


def is_kex_marker(name: str) -> bool:
    n = name.lower()
    return any(n.startswith(m) for m in KEX_MARKERS)


def classify_weak(kind: str, name: str) -> tuple[str, str, str] | None:
    """Return (status, primitive, note) for a weak/broken SSH algorithm, else None.

    kind: 'kex' | 'hostkey' | 'cipher' | 'mac'
    """
    n = name.lower()
    if kind == "kex":
        if (n.startswith("diffie-hellman-") and n.endswith("-sha1")) or (n.startswith("gss-") and "sha1" in n):
            return ("broken", "key-agree",
                    "SHA-1 based Diffie-Hellman key exchange (group1 is also only 1024 bit). Remove it.")
        return None
    if kind == "hostkey":
        if n in ("ssh-rsa", "ssh-rsa-cert-v01@openssh.com"):
            return ("broken", "signature",
                    "ssh-rsa uses SHA-1 signatures. Use rsa-sha2-256/512 (or Ed25519) instead.")
        if n.startswith("ssh-dss"):
            return ("broken", "signature", "DSA (ssh-dss) is obsolete (1024 bit, SHA-1). Remove it.")
        return None
    if kind == "cipher":
        if n == "none":
            return ("broken", "block-cipher", "Unencrypted SSH transport. Remove 'none'.")
        if n.startswith("arcfour"):
            return ("broken", "stream-cipher", "RC4 (arcfour) is broken. Use chacha20-poly1305 or AES-GCM.")
        if n.startswith(("3des", "des-", "blowfish", "cast128", "idea")) or n == "des":
            return ("broken", "block-cipher",
                    "Obsolete 64-bit block cipher. Use chacha20-poly1305@openssh.com or aes256-gcm@openssh.com.")
        if n.endswith("-cbc") or "-cbc@" in n or n == "rijndael-cbc@lysator.liu.se":
            return ("review", "block-cipher",
                    "CBC mode in SSH is susceptible to plaintext-recovery attacks. Prefer AES-GCM or "
                    "chacha20-poly1305.")
        return None
    if kind == "mac":
        if n.startswith("hmac-md5"):
            return ("review", "mac", "HMAC-MD5 is outdated. Use hmac-sha2-256-etm@openssh.com / hmac-sha2-512-etm.")
        if n.startswith("hmac-sha1"):
            return ("review", "mac", "HMAC-SHA1 is outdated. Use hmac-sha2-256-etm@openssh.com / hmac-sha2-512-etm.")
        if n.startswith(("hmac-ripemd160", "umac-64")):
            return ("review", "mac", "Weak/short MAC. Use hmac-sha2-256-etm@openssh.com or umac-128-etm.")
        return None
    return None


def hostkey_family(name: str) -> str | None:
    """Map an SSH host/public key algorithm name to its key family."""
    n = name.lower()
    if "mldsa" in n or "ml-dsa" in n or "slh-dsa" in n or "slhdsa" in n:
        return "PQ"
    if n.startswith("ssh-rsa") or n.startswith("rsa-sha2-") or n.startswith("x509v3-rsa") or n == "rsa":
        return "RSA"
    if "ecdsa" in n:
        return "ECDSA"
    if "ed25519" in n:
        return "Ed25519"
    if "ed448" in n:
        return "Ed448"
    if n.startswith("ssh-dss") or n == "dsa":
        return "DSA"
    return None


# ---------------------------------------------------------------------------------------------
# Wire protocol
# ---------------------------------------------------------------------------------------------

class _Reader:
    def __init__(self, sock, deadline: float):
        self.sock = sock
        self.deadline = deadline
        self.buf = b""

    def _fill(self) -> None:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("timed out")
        self.sock.settimeout(remaining)
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ConnectionError("connection closed by server")
        self.buf += chunk

    def readline(self, limit: int) -> bytes:
        while b"\n" not in self.buf:
            if len(self.buf) > limit:
                raise ValueError("identification line too long")
            self._fill()
        line, _, self.buf = self.buf.partition(b"\n")
        if len(line) > limit:
            raise ValueError("identification line too long")
        return line.rstrip(b"\r")

    def read(self, n: int) -> bytes:
        while len(self.buf) < n:
            self._fill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def read_banner(reader: _Reader) -> str:
    total = 0
    while True:
        line = reader.readline(MAX_LINE)
        total += len(line) + 1
        if line.startswith(b"SSH-"):
            banner = line.decode("utf-8", errors="replace")
            proto = banner.split("-", 2)[1] if banner.count("-") >= 2 else ""
            if proto not in ("2.0", "1.99"):
                raise ValueError(f"unsupported SSH protocol version in banner {banner!r}")
            return banner
        if total > MAX_BANNER_BYTES:
            raise ValueError("no SSH identification string received")


def _name_list(payload: bytes, i: int) -> tuple[list[str], int]:
    if i + 4 > len(payload):
        raise ValueError("truncated KEXINIT")
    (n,) = struct.unpack("!I", payload[i:i + 4])
    i += 4
    if i + n > len(payload):
        raise ValueError("truncated KEXINIT name-list")
    raw = payload[i:i + n].decode("ascii", errors="replace")
    return ([x for x in raw.split(",") if x], i + n)


def parse_kexinit(payload: bytes) -> dict:
    """Parse an SSH_MSG_KEXINIT payload (starting with the message number)."""
    if not payload or payload[0] != SSH_MSG_KEXINIT:
        raise ValueError(f"expected KEXINIT (20), got message {payload[0] if payload else 'none'}")
    i = 1 + 16  # message number + cookie
    lists = []
    for _ in range(6):  # kex, hostkey, enc c2s, enc s2c, mac c2s, mac s2c (compression/lang not needed)
        names, i = _name_list(payload, i)
        lists.append(names)
    kex, hostkeys, enc_cs, enc_sc, mac_cs, mac_sc = lists
    return {"kex": kex, "hostkeys": hostkeys,
            "ciphers": _merge(enc_cs, enc_sc), "macs": _merge(mac_cs, mac_sc)}


def _merge(a: list[str], b: list[str]) -> list[str]:
    out = list(a)
    out.extend(x for x in b if x not in out)
    return out


def read_packet(reader: _Reader) -> bytes:
    """Read one unencrypted binary packet and return its payload."""
    header = reader.read(5)
    packet_length, padding_length = struct.unpack("!IB", header)
    if packet_length > MAX_PACKET or packet_length < 5:
        raise ValueError(f"implausible packet length {packet_length}")
    if padding_length >= packet_length:
        raise ValueError(f"invalid padding length {padding_length}")
    rest = reader.read(packet_length - 1)
    return rest[:packet_length - 1 - padding_length]


def probe_ssh(host: str, port: int = 22, timeout: float = 8.0) -> dict:
    out = {"result": "error", "banner": "", "kex": [], "hostkeys": [], "ciphers": [], "macs": [],
           "pq_kex": "unknown", "pq_algorithms": [], "detail": ""}
    deadline = time.monotonic() + timeout
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(f"SSH-2.0-qready_{__version__}\r\n".encode("ascii"))
            reader = _Reader(sock, deadline)
            out["banner"] = read_banner(reader)
            algs = parse_kexinit(read_packet(reader))
    except (OSError, ConnectionError, ValueError, struct.error) as e:
        out["detail"] = str(e) or e.__class__.__name__
        return out
    out.update(algs)
    pq = [k for k in algs["kex"] if is_pq_kex(k)]
    out["pq_algorithms"] = pq
    out["pq_kex"] = "supported" if pq else "not-supported"
    out["result"] = "ok"
    out["detail"] = ("hybrid PQ key exchange offered: " + ", ".join(pq)) if pq else "no hybrid PQ key exchange offered"
    return out


# ---------------------------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------------------------

def check_ssh(host: str, port: int = 22, timeout: float = 8.0) -> list[Finding]:
    location = f"{host}:{port}"
    r = probe_ssh(host, port, timeout)
    if r["result"] != "ok":
        return [Finding(algorithm="n/a", primitive="protocol", status="review", source="ssh",
                        location=location, snippet=r["banner"], note=f"Could not read SSH algorithms: {r['detail']}",
                        extra={"banner": r["banner"]})]
    findings: list[Finding] = []
    banner_extra = {"banner": r["banner"]}
    real_kex = [k for k in r["kex"] if not is_kex_marker(k)]
    if r["pq_algorithms"]:
        pq = r["pq_algorithms"]
        note = "Hybrid post-quantum SSH key exchange offered. Good."
        if not any("mlkem" in k.lower() for k in pq):
            note += " Only sntrup761 (not NIST-standardised); also enable mlkem768x25519-sha256 (OpenSSH 9.9+)."
        findings.append(Finding(algorithm="ML-KEM (hybrid SSH key exchange)" if any("mlkem" in k.lower() for k in pq) else "sntrup761 (hybrid SSH key exchange)", primitive="kem",
                                status="quantum-safe", source="ssh", location=location,
                                snippet="kex: " + ", ".join(pq), note=note, rule_id="ssh-kex",
                                extra=dict(banner_extra, pq_algorithms=pq)))
    else:
        findings.append(Finding(algorithm="ECDH (classical SSH key exchange only)", primitive="key-agree",
                                status="quantum-vulnerable", source="ssh", location=location,
                                snippet=("kex: " + ", ".join(real_kex))[:160], note=PQ_RECOMMENDATION, rule_id="ssh-kex",
                                extra=dict(banner_extra, kex=real_kex)))

    for kind, names in (("kex", real_kex), ("hostkey", r["hostkeys"]), ("cipher", r["ciphers"]), ("mac", r["macs"])):
        for name in names:
            c = classify_weak(kind, name)
            if c:
                status, primitive, note = c
                findings.append(Finding(algorithm=name, primitive=primitive, status=status, source="ssh",
                                        location=location, snippet=f"{kind}: {name}", note=note,
                                        rule_id=f"ssh-weak-{kind}", extra=dict(banner_extra)))

    families: dict[str, list[str]] = {}
    for name in r["hostkeys"]:
        fam = hostkey_family(name)
        if fam:
            families.setdefault(fam, []).append(name)
    for fam, names in families.items():
        if fam == "DSA":
            continue  # already reported as broken above
        if fam == "PQ":
            findings.append(Finding(algorithm="PQ host key", primitive="signature", status="quantum-safe",
                                    source="ssh", location=location, snippet="hostkey: " + ", ".join(names),
                                    note="Post-quantum host key algorithm offered.", extra=dict(banner_extra)))
            continue
        label = {"Ed25519": "EdDSA (Ed25519 host key)", "Ed448": "EdDSA (Ed448 host key)"}.get(fam, fam + " (host key)")
        findings.append(Finding(algorithm=label, primitive="signature", status="quantum-vulnerable", source="ssh",
                                location=location, snippet="hostkey: " + ", ".join(names), note=HOSTKEY_NOTE,
                                rule_id="ssh-hostkey", extra=dict(banner_extra)))
    return findings
