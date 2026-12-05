import os
import socket
import struct
import threading

import pytest

from qready.scanner import scan_path
from qready.sshconfig import is_ssh_config_path, scan_ssh_config
from qready.sshprobe import check_ssh, parse_kexinit, probe_ssh

MODERN = {
    "kex": ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ext-info-s",
            "kex-strict-s-v00@openssh.com"],
    "hostkeys": ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"],
    "ciphers": ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"],
    "macs": ["hmac-sha2-256-etm@openssh.com"],
}
CLASSIC = {
    "kex": ["curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group16-sha512"],
    "hostkeys": ["rsa-sha2-512", "ssh-ed25519"],
    "ciphers": ["aes256-gcm@openssh.com", "aes128-ctr"],
    "macs": ["hmac-sha2-512"],
}
WEAK = {
    "kex": ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1", "ecdh-sha2-nistp256"],
    "hostkeys": ["ssh-rsa", "ssh-dss"],
    "ciphers": ["3des-cbc", "arcfour128", "aes128-cbc", "aes128-ctr"],
    "macs": ["hmac-md5", "hmac-sha1-96", "hmac-sha2-256"],
}


def _namelist(names):
    raw = ",".join(names).encode()
    return struct.pack("!I", len(raw)) + raw


def build_kexinit(algs):
    payload = bytes([20]) + os.urandom(16)
    payload += _namelist(algs["kex"]) + _namelist(algs["hostkeys"])
    payload += _namelist(algs["ciphers"]) * 2 + _namelist(algs["macs"]) * 2
    payload += _namelist(["none"]) * 2 + _namelist([]) * 2 + b"\x00" + b"\x00\x00\x00\x00"
    pad = 8 - ((len(payload) + 5) % 8)
    if pad < 4:
        pad += 8
    return struct.pack("!IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad


@pytest.fixture
def ssh_server():
    socks = []

    def start(data, pre_lines=b"", read_client=True):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        socks.append(s)

        def run():
            conn, _ = s.accept()
            try:
                conn.sendall(pre_lines)
                if read_client:
                    conn.settimeout(2)
                    try:
                        conn.recv(256)
                    except OSError:
                        pass
                conn.sendall(data)
                conn.settimeout(2)
                try:
                    conn.recv(256)  # wait until the client closes
                except OSError:
                    pass
            finally:
                conn.close()
        threading.Thread(target=run, daemon=True).start()
        return s.getsockname()[1]
    yield start
    for s in socks:
        s.close()


BANNER = b"SSH-2.0-OpenSSH_10.0\r\n"


def test_probe_pq_supported(ssh_server):
    port = ssh_server(BANNER + build_kexinit(MODERN), pre_lines=b"Welcome to the box\r\nauthorised use only\r\n")
    r = probe_ssh("127.0.0.1", port, timeout=3)
    assert r["result"] == "ok", r
    assert r["banner"] == "SSH-2.0-OpenSSH_10.0"
    assert r["pq_kex"] == "supported"
    assert r["pq_algorithms"] == ["mlkem768x25519-sha256", "sntrup761x25519-sha512"]
    assert r["hostkeys"] == MODERN["hostkeys"]
    assert r["ciphers"] == MODERN["ciphers"]
    assert r["macs"] == MODERN["macs"]


def test_check_pq_supported(ssh_server):
    port = ssh_server(BANNER + build_kexinit(MODERN))
    fs = check_ssh("127.0.0.1", port)
    assert all(f.source == "ssh" and f.location == f"127.0.0.1:{port}" for f in fs)
    kex = [f for f in fs if f.primitive == "kem"]
    assert kex and kex[0].status == "quantum-safe"
    hostkey = {f.algorithm for f in fs if f.rule_id == "ssh-hostkey"}
    assert hostkey == {"RSA (host key)", "ECDSA (host key)", "EdDSA (Ed25519 host key)"}
    assert not [f for f in fs if f.status == "broken"]
    # ext-info / kex-strict markers are not reported as algorithms
    assert not [f for f in fs if "ext-info" in f.algorithm or "kex-strict" in f.algorithm]


def test_check_no_pq(ssh_server):
    port = ssh_server(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n" + build_kexinit(CLASSIC))
    r = probe_ssh("127.0.0.1", port, timeout=3)
    assert r["pq_kex"] == "not-supported" and r["pq_algorithms"] == []
    port = ssh_server(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n" + build_kexinit(CLASSIC))
    fs = check_ssh("127.0.0.1", port)
    kex = [f for f in fs if f.rule_id == "ssh-kex"]
    assert len(kex) == 1 and kex[0].status == "quantum-vulnerable"
    assert "mlkem768x25519-sha256" in kex[0].note and "9.9" in kex[0].note


def test_check_weak_algorithms(ssh_server):
    port = ssh_server(BANNER + build_kexinit(WEAK))
    fs = check_ssh("127.0.0.1", port)
    status = {f.algorithm: f.status for f in fs}
    for name in ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1",
                 "ssh-rsa", "ssh-dss", "3des-cbc", "arcfour128"):
        assert status.get(name) == "broken", name
    assert status["aes128-cbc"] == "review"
    assert status["hmac-md5"] == "review" and status["hmac-sha1-96"] == "review"
    for ok in ("aes128-ctr", "hmac-sha2-256", "ecdh-sha2-nistp256"):
        assert ok not in status
    assert status["RSA (host key)"] == "quantum-vulnerable"
    assert "DSA (host key)" not in status


def test_probe_garbage(ssh_server):
    port = ssh_server(b"HTTP/1.1 400 Bad Request\r\n\r\n", read_client=False)
    r = probe_ssh("127.0.0.1", port, timeout=3)
    assert r["result"] == "error" and r["pq_kex"] == "unknown"


def test_probe_closes_early(ssh_server):
    port = ssh_server(BANNER + build_kexinit(MODERN)[:30])
    r = probe_ssh("127.0.0.1", port, timeout=3)
    assert r["result"] == "error" and r["pq_kex"] == "unknown"
    assert r["banner"] == "SSH-2.0-OpenSSH_10.0"


def test_probe_huge_length(ssh_server):
    port = ssh_server(BANNER + struct.pack("!IB", 50_000_000, 4) + b"\x14" * 64)
    r = probe_ssh("127.0.0.1", port, timeout=3)
    assert r["result"] == "error" and "packet length" in r["detail"]


def test_probe_wrong_message(ssh_server):
    payload = b"\x15" + b"\x00" * 20
    port = ssh_server(BANNER + struct.pack("!IB", len(payload) + 5, 4) + payload + b"\x00" * 4)
    r = probe_ssh("127.0.0.1", port, timeout=3)
    assert r["result"] == "error" and "KEXINIT" in r["detail"]


def test_probe_timeout(ssh_server):
    port = ssh_server(b"SSH-2.0-slow")  # no newline, never finishes the banner
    r = probe_ssh("127.0.0.1", port, timeout=0.5)
    assert r["result"] == "error"


def test_check_ssh_connection_refused():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    fs = check_ssh("127.0.0.1", port, timeout=1)
    assert len(fs) == 1 and fs[0].status == "review" and fs[0].source == "ssh"


def test_parse_kexinit_truncated():
    with pytest.raises(ValueError):
        parse_kexinit(bytes([20]) + b"\x00" * 16 + b"\x00\x00\x00\xff" + b"abc")


# ---------------------------------------------------------------- sshd_config

SSHD = """\
# KexAlgorithms diffie-hellman-group1-sha1   <- commented out, must be ignored
Port 22
HostKey /etc/ssh/ssh_host_rsa_key
HostKey /etc/ssh/ssh_host_ed25519_key
hostkey /etc/ssh/ssh_host_dsa_key
KEXALGORITHMS curve25519-sha256,diffie-hellman-group14-sha1   # trailing comment
Ciphers +3des-cbc
MACs=-hmac-md5,hmac-sha1
HostKeyAlgorithms ^ssh-rsa
Match User legacy
    PubkeyAcceptedKeyTypes +ssh-dss
"""


def _by(fs):
    out = {}
    for f in fs:
        out.setdefault(f.algorithm, []).append(f)
    return out


def test_sshd_config_parsing():
    fs = scan_ssh_config(SSHD, "etc/ssh/sshd_config", False)
    assert all(f.source == "config" and f.location == "etc/ssh/sshd_config" for f in fs)
    by = _by(fs)
    assert "diffie-hellman-group1-sha1" not in by  # comment
    assert by["ECDH (classical SSH key exchange only)"][0].status == "quantum-vulnerable"
    assert by["ECDH (classical SSH key exchange only)"][0].line == 6
    assert by["diffie-hellman-group14-sha1"][0].status == "broken"
    assert by["3des-cbc"][0].status == "broken"        # "+" adds to the defaults
    assert "hmac-md5" not in by and "hmac-sha1" not in by  # "-" removes them
    assert by["ssh-rsa"][0].status == "broken"         # "^" prepends
    assert by["ssh-dss"][0].line == 11                 # Match block is scanned
    assert by["RSA (key)"][0].status == "quantum-vulnerable"
    assert by["EdDSA (Ed25519 key)"][0].status == "quantum-vulnerable"
    assert by["DSA"][0].status == "broken"


def test_sshd_config_pq_and_defaults():
    fs = scan_ssh_config("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n", "sshd_config", False)
    assert [f.status for f in fs] == ["quantum-safe"]
    # "+" / "^" keep the (PQ-capable) defaults: not flagged as missing PQ
    assert scan_ssh_config("KexAlgorithms +ecdh-sha2-nistp521\n", "sshd_config", False) == []
    # removing PQ from the defaults is flagged
    fs = scan_ssh_config("KexAlgorithms -mlkem768x25519-sha256,sntrup*\n", "sshd_config", True)
    assert len(fs) == 1 and fs[0].status == "quantum-vulnerable" and fs[0].is_test


def test_is_ssh_config_path():
    assert is_ssh_config_path("etc/ssh/sshd_config")
    assert is_ssh_config_path("ssh_config")
    assert is_ssh_config_path("/etc/ssh/sshd_config.d/50-cloud.conf")
    assert not is_ssh_config_path("etc/nginx/nginx.conf")
    assert not is_ssh_config_path("sshd_config.bak")


def test_scan_path_extensionless_sshd_config(tmp_path):
    d = tmp_path / "etc" / "ssh"
    (d / "sshd_config.d").mkdir(parents=True)
    (d / "sshd_config").write_text("KexAlgorithms curve25519-sha256\nCiphers aes256-gcm@openssh.com,arcfour\n")
    (d / "sshd_config.d" / "10-pq.conf").write_text("KexAlgorithms mlkem768x25519-sha256\n")
    fs = scan_path(tmp_path)
    locs = {(f.location.replace("\\", "/"), f.algorithm, f.status) for f in fs}
    assert ("etc/ssh/sshd_config", "ECDH (classical SSH key exchange only)", "quantum-vulnerable") in locs
    assert ("etc/ssh/sshd_config", "arcfour", "broken") in locs
    assert ("etc/ssh/sshd_config.d/10-pq.conf", "ML-KEM (hybrid SSH key exchange)", "quantum-safe") in locs
    # generic regex rules are not applied on top (no duplicate ML-KEM finding for the .conf file)
    assert len([f for f in fs if f.location.endswith("10-pq.conf")]) == 1
    # scanning the single file directly also works
    assert scan_path(d / "sshd_config")
