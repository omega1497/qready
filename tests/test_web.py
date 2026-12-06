"""Tests for the optional web checker. No network: DNS and survey_one are replaced."""
import sys
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from web import app as webapp  # noqa: E402

OK_RESULT = {
    "company": "example.com", "domain": "example.com", "sector": "", "reachable": "yes",
    "tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "pq_kex": "supported",
    "pq_detail": "HelloRetryRequest selected X25519MLKEM768", "cert_algorithm": "ECDSA",
    "cert_key_size": 256, "cert_sig_hash": "sha256", "cert_issuer": "CN=Test CA",
    "cert_expires": "2027-03-01", "days_to_expiry": 86, "intercepted": "no", "error": "",
}


@pytest.fixture
def client(monkeypatch):
    calls = []

    def fake_survey(row, timeout=8.0):
        calls.append((row["domain"], timeout))
        return dict(OK_RESULT, domain=row["domain"])

    monkeypatch.setattr(webapp.qindex, "survey_one", fake_survey)
    monkeypatch.setattr(webapp, "resolve_ips", lambda host: ["93.184.215.14"])
    webapp.limiter.reset()
    c = TestClient(webapp.app)
    c.calls = calls
    yield c
    webapp.limiter.reset()


def post(client, domain, consent=True, **kw):
    data = {"domain": domain}
    if consent:
        data["consent"] = "yes"
    return client.post("/check", data=data, **kw)


def test_form_page(client):
    r = client.get("/")
    assert r.status_code == 200
    assert 'action="/check"' in r.text and 'name="consent"' in r.text
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store"


def test_klarnis_branding(client):
    r = client.get("/")
    assert "<title>Quantum-Readiness-Check – Domain-Check von Klarnis</title>" in r.text
    assert "</svg>Klarnis</a>" in r.text
    assert "Erstellt mit" in r.text and "qready</a>, dem Open-Source-Scanner von Klarnis" in r.text
    assert f'href="{webapp.SITE}/#impressum"' in r.text


def test_check_supported(client):
    r = post(client, "https://Example.com/some/path")
    assert r.status_code == 200
    assert "Post-Quanten-Schlüsselaustausch: Ja" in r.text
    assert "ECDSA 256" in r.text and "TLSv1.3" in r.text
    assert client.calls == [("example.com", webapp.SOCKET_TIMEOUT)]


def test_check_not_supported(client, monkeypatch):
    monkeypatch.setattr(webapp.qindex, "survey_one",
                        lambda row, timeout=8.0: dict(OK_RESULT, pq_kex="not-supported", tls_version="TLSv1.2",
                                                      cert_algorithm="RSA", cert_key_size=2048))
    r = post(client, "example.com")
    assert r.status_code == 200
    assert "Post-Quanten-Schlüsselaustausch: Nein" in r.text
    assert "RSA 2048" in r.text and "TLS 1.3 nötig" in r.text


def test_unreachable_and_intercepted(client, monkeypatch):
    monkeypatch.setattr(webapp.qindex, "survey_one",
                        lambda row, timeout=8.0: dict(OK_RESULT, reachable="no", error="refused"))
    assert "nicht erreichbar" in post(client, "example.com").text
    monkeypatch.setattr(webapp.qindex, "survey_one",
                        lambda row, timeout=8.0: dict(OK_RESULT, intercepted="yes"))
    assert "TLS-Inspection-Proxy" in post(client, "example.com").text


def test_output_is_escaped(client, monkeypatch):
    monkeypatch.setattr(webapp.qindex, "survey_one",
                        lambda row, timeout=8.0: dict(OK_RESULT, cert_issuer="CN=<script>alert(1)</script>"))
    r = post(client, "example.com")
    assert "<script>" not in r.text and "&lt;script&gt;" in r.text


def test_consent_required(client):
    r = post(client, "example.com", consent=False)
    assert r.status_code == 400 and client.calls == []


@pytest.mark.parametrize("bad", [
    "", "localhost", "foo.localhost", "printer.local", "db.internal", "127.0.0.1", "10.0.0.1",
    "169.254.169.254", "[::1]", "::1", "example.com:8443", "user@example.com", "exa mple.com",
    "-bad.example.com", "nodot", "example.123", "a" * 64 + ".com", "example..com", "0x7f000001",
])
def test_rejects_bad_domains(client, bad):
    r = post(client, bad)
    assert r.status_code == 400
    assert client.calls == []


@pytest.mark.parametrize("ips", [
    ["127.0.0.1"], ["10.1.2.3"], ["192.168.0.10"], ["172.16.5.5"], ["169.254.169.254"], ["100.64.0.1"],
    ["0.0.0.0"], ["::1"], ["fe80::1"], ["fd00::1"], ["::ffff:10.0.0.1"], ["64:ff9b::a00:1"],
    ["93.184.215.14", "10.0.0.1"],  # one private record is enough to refuse
])
def test_rejects_domains_resolving_to_private_ips(client, monkeypatch, ips):
    monkeypatch.setattr(webapp, "resolve_ips", lambda host: ips)
    r = post(client, "rebind.example.org")
    assert r.status_code == 400
    assert client.calls == []


def test_dns_failure(client, monkeypatch):
    def boom(host):
        raise OSError("no such host")
    monkeypatch.setattr(webapp, "resolve_ips", boom)
    r = post(client, "does-not-exist.example.org")
    assert r.status_code == 400 and "DNS" in r.text


def test_idn_domain_is_accepted(client):
    r = post(client, "bücher.de")
    assert r.status_code == 200
    assert client.calls[0][0] == "xn--bcher-kva.de"


def test_public_ip_classification():
    assert webapp.is_public_ip("93.184.215.14")
    assert webapp.is_public_ip("2606:4700::1111")
    for a in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::ffff:127.0.0.1", "2002:7f00:1::1", "224.0.0.1"):
        assert not webapp.is_public_ip(a), a


def test_rate_limit(client, monkeypatch):
    monkeypatch.setattr(webapp, "limiter", webapp.RateLimiter(2, 60))
    assert post(client, "example.com").status_code == 200
    assert post(client, "example.com").status_code == 200
    r = post(client, "example.com")
    assert r.status_code == 429
    assert len(client.calls) == 2


def test_rate_limiter_window():
    rl = webapp.RateLimiter(1, 10)
    assert rl.allow("a", now=0) and not rl.allow("a", now=5)
    assert rl.allow("b", now=5)
    assert rl.allow("a", now=11)


def test_timeout(client, monkeypatch):
    import time
    monkeypatch.setattr(webapp, "TOTAL_TIMEOUT", 0.2)
    monkeypatch.setattr(webapp.qindex, "survey_one", lambda row, timeout=8.0: time.sleep(1) or OK_RESULT)
    r = post(client, "example.com")
    assert r.status_code == 504


def test_body_too_large(client):
    r = client.post("/check", data={"domain": "a" * 5000, "consent": "yes"})
    assert r.status_code == 413


def test_healthz(client):
    assert client.get("/healthz").text == "ok"
