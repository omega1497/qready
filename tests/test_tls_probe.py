import datetime as dt
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from qready.pqprobe import probe_pq_kex, build_client_hello
from qready.tls import interception_suspected, check_tls
from qready.index import read_domains, summarise


def _cert(cn="localhost", issuer_cn=None, org=None):
    k = ec.generate_private_key(ec.SECP256R1())
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn or cn)]
    if org:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    now = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(x509.Name(attrs)).public_key(k.public_key()).serial_number(1)
         .not_valid_before(now).not_valid_after(now + dt.timedelta(days=1)).sign(k, hashes.SHA256()))
    return k, c


@pytest.fixture
def tls_server(tmp_path):
    k, c = _cert()
    (tmp_path / "c.pem").write_bytes(c.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption()))

    def start(groups=None, connections=1):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
        if groups:
            ctx.set_ecdh_curve(groups)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(connections)

        def run():
            for _ in range(connections):
                conn, _ = s.accept()
                try:
                    t = ctx.wrap_socket(conn, server_side=True)
                    t.close()
                except Exception:
                    conn.close()
        threading.Thread(target=run, daemon=True).start()
        return s.getsockname()[1]
    return start


def _server_has_mlkem():
    v = ssl.OPENSSL_VERSION_INFO
    return v >= (3, 5)


@pytest.mark.skipif(not _server_has_mlkem(), reason="needs OpenSSL 3.5+ for an ML-KEM test server")
def test_probe_detects_pq_support(tls_server):
    r = probe_pq_kex("127.0.0.1", tls_server())
    assert r["result"] == "supported", r
    assert "X25519MLKEM768" in r["detail"]


def test_probe_detects_classical_only(tls_server):
    r = probe_pq_kex("127.0.0.1", tls_server(groups="prime256v1"))
    assert r["result"] == "not-supported", r


def test_probe_unreachable():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert probe_pq_kex("127.0.0.1", port, timeout=2)["result"] == "error"


def test_client_hello_shape():
    ch = build_client_hello("example.com", [0x11EC])
    assert ch[0] == 0x16 and ch[5] == 0x01
    assert b"example.com" in ch and b"\x11\xec" in ch


def test_interception_detection():
    _, proxy = _cert(cn="www.example.com", issuer_cn="Egress Gateway Issuing CA", org="Corp")
    _, zs = _cert(cn="www.example.com", issuer_cn="Zscaler Intermediate Root CA")
    _, real = _cert(cn="www.example.com", issuer_cn="R11", org="Let's Encrypt")
    assert interception_suspected(proxy) and interception_suspected(zs)
    assert interception_suspected(real) is None


@pytest.mark.skipif(not _server_has_mlkem(), reason="needs OpenSSL 3.5+")
def test_check_tls_end_to_end(tls_server):
    port = tls_server(connections=2)
    f = check_tls("127.0.0.1", port)
    algos = {x.algorithm for x in f}
    assert "TLSv1.3" in algos
    assert any(a.startswith("ML-KEM") for a in algos)
    assert any(a.startswith("ECDSA") for a in algos)


def test_index_helpers(tmp_path):
    p = tmp_path / "d.csv"
    p.write_text("company,domain,sector\nA AG,https://www.a.de/,Tech\nB SE,b.de,\n")
    rows = read_domains(p)
    assert [r["domain"] for r in rows] == ["www.a.de", "b.de"]
    p2 = tmp_path / "d.txt"
    p2.write_text("# list\nx.de\ny.de\n")
    assert len(read_domains(p2)) == 2
    res = [
        {"reachable": "yes", "intercepted": "no", "pq_kex": "supported", "tls_version": "TLSv1.3",
         "cert_algorithm": "ECDSA (secp256r1)", "cert_key_size": 256, "days_to_expiry": 10},
        {"reachable": "yes", "intercepted": "no", "pq_kex": "not-supported", "tls_version": "TLSv1.2",
         "cert_algorithm": "RSA", "cert_key_size": 2048, "days_to_expiry": 200},
        {"reachable": "no", "intercepted": "", "pq_kex": "", "tls_version": "", "cert_algorithm": "",
         "cert_key_size": "", "days_to_expiry": ""},
    ]
    s = summarise(res)
    assert s["measured"] == 2 and s["pq_kex_supported"] == 1 and s["pq_kex_supported_pct"] == 50
    assert s["cert_algorithms"] == {"ECDSA": 1, "RSA": 1} and s["expiring_30d"] == 1


def test_old_client_tls_inference(monkeypatch):
    import qready.index as idx
    monkeypatch.setattr(idx, "CLIENT_TLS13", False)
    monkeypatch.setattr(idx, "handshake", lambda *a, **k: {
        "version": "TLSv1.2", "cipher": "X", "bits": 128, "cert_algorithm": "RSA", "cert_key_size": 2048,
        "cert_sig_hash": "sha256", "cert_issuer": "CN=R", "intercepted": None,
        "cert_not_after": dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=90)})
    monkeypatch.setattr(idx, "probe_pq_kex", lambda *a, **k: {"result": "supported", "detail": "HRR"})
    assert idx.survey_one({"company": "A", "domain": "a.de", "sector": ""})["tls_version"] == "TLSv1.3 (from probe)"
    monkeypatch.setattr(idx, "probe_pq_kex", lambda *a, **k: {"result": "not-supported", "detail": "alert 40"})
    assert idx.survey_one({"company": "A", "domain": "a.de", "sector": ""})["tls_version"].startswith("unknown")


def test_tls13_only_server_still_probed(monkeypatch):
    import qready.index as idx
    def fail(*a, **k):
        raise ssl.SSLError("tlsv1 alert protocol version")
    monkeypatch.setattr(idx, "handshake", fail)
    monkeypatch.setattr(idx, "probe_pq_kex", lambda *a, **k: {"result": "supported", "detail": "HRR"})
    r = idx.survey_one({"company": "A", "domain": "a.de", "sector": ""})
    assert r["reachable"] == "yes (probe only)" and r["pq_kex"] == "supported"
    s = idx.summarise([r])
    assert s["pq_measured"] == 1 and s["pq_kex_supported"] == 1 and s["measured"] == 0


def test_probe_offers_all_hybrid_groups():
    from qready.pqprobe import build_client_hello, HYBRID_GROUPS
    ch = build_client_hello("example.com", HYBRID_GROUPS)
    for g in (b"\x11\xec", b"\x11\xeb", b"\x11\xed"):
        assert g in ch


def test_parse_secp256_hybrid_counts_as_supported():
    import struct
    from qready.pqprobe import parse_server_response, HRR_RANDOM
    exts = struct.pack("!HH", 0x002B, 2) + b"\x03\x04" + struct.pack("!HH", 0x0033, 2) + b"\x11\xeb"
    body = b"\x03\x03" + HRR_RANDOM + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x02" + struct.pack("!I", len(body))[1:] + body
    rec = b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs
    buf = [rec]
    def take(n):
        d, buf[0] = buf[0][:n], buf[0][n:]
        return d
    r = parse_server_response(take)
    assert r["result"] == "supported" and "SecP256r1MLKEM768" in r["detail"]
