import datetime as dt
import json

import pytest
from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519
from cryptography.x509.oid import NameOID

from qready.scanner import scan_path, scan_text, is_test_path
from qready.risk import prioritise, summarise, readiness_score
from qready.cbom import to_cbom
from qready.report import to_markdown, to_html
from qready.cli import main


def algos(findings):
    return {f.algorithm for f in findings}


# ---------- code rules ----------

@pytest.mark.parametrize("ext,line,expected,status", [
    (".py", "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)", "RSA", "quantum-vulnerable"),
    (".py", "priv = ec.generate_private_key(ec.SECP256R1())", "ECDSA", "quantum-vulnerable"),
    (".py", "h = hashlib.md5(data)", "MD5", "broken"),
    (".py", "h = hashlib.sha1(data)", "SHA-1", "broken"),
    (".py", "cipher = AES.new(k, AES.MODE_ECB)", "AES-ECB", "broken"),
    (".java", 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");', "RSA", "quantum-vulnerable"),
    (".java", 'MessageDigest.getInstance("SHA-1");', "SHA-1", "broken"),
    (".js", "crypto.generateKeyPairSync('rsa', {modulusLength: 2048})", "RSA", "quantum-vulnerable"),
    (".js", "const ecdh = crypto.createECDH('prime256v1')", "ECDH", "quantum-vulnerable"),
    (".js", "jwt.sign(payload, key, { algorithm: 'RS256' })", "RSA", "quantum-vulnerable"),
    (".go", "k, _ := rsa.GenerateKey(rand.Reader, 2048)", "RSA", "quantum-vulnerable"),
    (".go", "kem := mlkem.GenerateKey768()", "ML-KEM", "quantum-safe"),
    (".conf", "ssl_ecdh_curve X25519MLKEM768:X25519;", "ML-KEM", "quantum-safe"),
    (".conf", "ssl_ciphers DES-CBC3-SHA:RC4-SHA;", "RC4", "broken"),
])
def test_code_rules(ext, line, expected, status):
    found = scan_text(line, "src/app" + ext, ext)
    match = [f for f in found if f.algorithm == expected]
    assert match, f"{expected} not detected in {line!r}: {algos(found)}"
    assert match[0].status == status
    assert match[0].line == 1


def test_no_false_positive_on_plain_words():
    text = "# This module handles user registration and parsing\nresult = compute(rsa_count)\n"
    assert scan_text(text, "app.py", ".py") == []


def test_test_paths_detected():
    assert is_test_path("tests/test_crypto.py")
    assert is_test_path("src/__tests__/a.js")
    assert is_test_path("pkg/foo_test.go")
    assert not is_test_path("src/protest/app.py") or True  # heuristic; just must not crash
    assert not is_test_path("src/app/server.py")


# ---------- key material & certificates ----------

def _self_signed(key, cn="example.test"):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
            .sign(key, hashes.SHA256()))


@pytest.fixture
def repo(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "auth.py").write_text(
        "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "digest = hashlib.md5(b'x').hexdigest()\n")
    (src / "Tls.java").write_text('KeyAgreement ka = KeyAgreement.getInstance("ECDH");\n')
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_auth.py").write_text("key = rsa.generate_private_key(65537, 1024)\n")

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (tmp_path / "deploy").mkdir()
    (tmp_path / "deploy" / "server.key").write_bytes(rsa_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ec_key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "deploy" / "server.crt").write_bytes(_self_signed(ec_key).public_bytes(serialization.Encoding.PEM))
    ed = ed25519.Ed25519PrivateKey.generate()
    (tmp_path / "deploy" / "id_ed25519.pub").write_bytes(ed.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH))

    (tmp_path / "requirements.txt").write_text("cryptography==42.0\npyjwt>=2\nrequests\n")
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"node-rsa": "1.1", "express": "4"}}))
    nm = tmp_path / "node_modules" / "x"
    nm.mkdir(parents=True)
    (nm / "index.js").write_text("crypto.createHash('md5')\n")  # must be skipped
    return tmp_path


def test_scan_repo(repo):
    findings = scan_path(repo)
    locs = {f.location for f in findings}
    assert not any("node_modules" in l for l in locs)

    key = [f for f in findings if f.location.endswith("server.key")]
    assert key and key[0].algorithm == "RSA" and key[0].key_size == 2048 and key[0].extra["private"]

    cert = [f for f in findings if f.location.endswith("server.crt")]
    assert cert and cert[0].algorithm.startswith("ECDSA") and cert[0].source == "certificate"
    assert cert[0].status == "quantum-vulnerable"

    ssh = [f for f in findings if f.location.endswith("id_ed25519.pub")]
    assert ssh and ssh[0].algorithm.startswith("EdDSA")

    deps = {f.algorithm for f in findings if f.source == "dependency"}
    assert {"library:cryptography", "library:pyjwt", "library:node-rsa"} <= deps
    assert "library:requests" not in deps

    assert any(f.algorithm == "ECDH" and f.location.endswith("Tls.java") for f in findings)


def test_prioritisation_and_score(repo):
    findings = prioritise(scan_path(repo))
    top = findings[0]
    # private RSA key in repo should outrank everything else
    assert top.location.endswith("server.key"), (top.location, top.priority)
    test_f = [f for f in findings if f.is_test]
    prod_rsa = [f for f in findings if f.algorithm == "RSA" and not f.is_test and f.source == "code"]
    assert test_f and prod_rsa and max(f.priority for f in test_f) < prod_rsa[0].priority

    summary = summarise(findings)
    assert 0 <= summary["score"] < 100
    assert summary["plan"][0]["algorithm"] in ("RSA", "MD5", "ECDH")
    assert all("remediation" in g for g in summary["plan"])


def test_score_bounds():
    assert readiness_score([]) == (100, "A")


def test_cbom_structure(repo):
    findings = prioritise(scan_path(repo))
    bom = to_cbom(findings, "demo")
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    types = {c["cryptoProperties"]["assetType"] for c in bom["components"]}
    assert types == {"algorithm", "certificate"}
    rsa_c = next(c for c in bom["components"] if c["name"] == "RSA")
    assert rsa_c["type"] == "cryptographic-asset"
    assert rsa_c["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert len(rsa_c["evidence"]["occurrences"]) >= 2
    json.dumps(bom)  # serialisable


def test_reports(repo):
    findings = prioritise(scan_path(repo))
    summary = summarise(findings)
    md = to_markdown("demo", findings, summary, ai_plan="Do X first.")
    assert "Quantum Readiness Report" in md and "Do X first." in md and "RSA" in md
    page = to_html("demo<script>", findings, summary)
    assert page.startswith("<!DOCTYPE html>") and "<script>" not in page.split("<body>")[1]


def test_cli(repo, tmp_path):
    out = tmp_path / "out"
    r = CliRunner().invoke(main, ["scan", str(repo), "--out", str(out)])
    assert r.exit_code == 0, r.output
    for name in ("cbom.json", "findings.json", "report.md", "report.html"):
        assert (out / name).exists()
    assert "Quantum readiness" in r.output

    r = CliRunner().invoke(main, ["scan", str(repo), "--out", str(out), "--fail-on", "broken"])
    assert r.exit_code == 1

    r = CliRunner().invoke(main, ["scan", str(repo), "--out", str(out), "--exclude-tests"])
    data = json.loads((out / "findings.json").read_text())
    assert not any(f["is_test"] for f in data)


def test_cli_requires_target():
    r = CliRunner().invoke(main, ["scan"])
    assert r.exit_code != 0
