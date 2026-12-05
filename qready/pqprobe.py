"""Probe whether a TLS server supports hybrid post-quantum key exchange (X25519MLKEM768).

Works with any Python/OpenSSL version: we send a hand-built TLS 1.3 ClientHello that offers
ONLY the X25519MLKEM768 group (0x11EC) with an empty key_share list. A server that supports it
must answer with a HelloRetryRequest selecting 0x11EC; a server that does not will abort with a
handshake_failure alert (or fall back to TLS 1.2). No key material is generated or sent.
"""
from __future__ import annotations

import os
import socket
import struct

GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
          0x6399: "X25519Kyber768Draft00", 0x001D: "x25519", 0x0017: "secp256r1", 0x0018: "secp384r1"}
# All standardised hybrid ML-KEM groups. BSI TR-02102-2 (2026-01) intends to recommend the SecP* variants; browsers use X25519MLKEM768.
HYBRID_GROUPS = [0x11EC, 0x11EB, 0x11ED]
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


def _ext(ext_type: int, data: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(data)) + data


def build_client_hello(host: str, groups: list[int]) -> bytes:
    sni = host.encode("idna")
    exts = b"".join([
        _ext(0x0000, struct.pack("!HBH", len(sni) + 3, 0, len(sni)) + sni),             # server_name
        _ext(0x000A, struct.pack("!H", 2 * len(groups)) + b"".join(struct.pack("!H", g) for g in groups)),
        _ext(0x000D, bytes.fromhex("0012" "0403 0804 0401 0503 0805 0501 0806 0601 0807".replace(" ", ""))),
        _ext(0x002B, bytes.fromhex("020304")),                                           # supported_versions: TLS1.3
        _ext(0x002D, bytes.fromhex("0101")),                                             # psk_key_exchange_modes
        _ext(0x0033, b"\x00\x00"),                                                       # key_share: empty
    ])
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
            + bytes.fromhex("0006130113021303") + b"\x01\x00"
            + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def parse_server_response(data_iter) -> dict:
    """data_iter(n) -> bytes. Returns {'result': supported|not-supported|error, 'detail': ...}."""
    header = data_iter(5)
    rtype, _, length = header[0], header[1:3], struct.unpack("!H", header[3:5])[0]
    payload = data_iter(length)
    if rtype == 0x15:
        return {"result": "not-supported", "detail": f"alert {payload[1] if len(payload) > 1 else '?'}"}
    if rtype != 0x16 or not payload or payload[0] != 0x02:
        return {"result": "error", "detail": f"unexpected record type {rtype}"}
    p = payload[4:]
    random = p[2:34]
    sid_len = p[34]
    i = 35 + sid_len + 2 + 1  # session id, cipher suite, compression
    ext_total = struct.unpack("!H", p[i:i + 2])[0]
    i += 2
    end = i + ext_total
    tls13, group = False, None
    while i + 4 <= end:
        etype, elen = struct.unpack("!HH", p[i:i + 4])
        edata = p[i + 4:i + 4 + elen]
        if etype == 0x002B and edata == b"\x03\x04":
            tls13 = True
        if etype == 0x0033 and len(edata) >= 2:
            group = struct.unpack("!H", edata[:2])[0]
        i += 4 + elen
    if not tls13:
        return {"result": "not-supported", "detail": "server fell back to TLS 1.2"}
    name = GROUPS.get(group, hex(group) if group is not None else "none")
    ok = group in (0x11EC, 0x11EB, 0x11ED)
    return {"result": "supported" if ok else "not-supported",
            "detail": f"{'HelloRetryRequest' if random == HRR_RANDOM else 'ServerHello'} selected {name}"}


def probe_pq_kex(host: str, port: int = 443, timeout: float = 8.0, groups: list[int] | None = None) -> dict:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(build_client_hello(host, groups or HYBRID_GROUPS))
            return parse_server_response(lambda n: _recv_exact(sock, n))
    except (OSError, ConnectionError, struct.error, IndexError) as e:
        return {"result": "error", "detail": str(e)}
