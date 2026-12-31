import json

import pytest
from click.testing import CliRunner

from qready.cli import main
from qready.models import Finding
from qready.uspolicy import VERDICTS, RULES, assess_us, assess_all, group, summary, to_html, to_markdown


def F(algorithm, key_size=None, snippet="", source="config", is_test=False, location="a.conf"):
    return Finding(algorithm=algorithm, primitive="unknown", status="review", source=source, location=location,
                   line=1, snippet=snippet, key_size=key_size, is_test=is_test)


def test_rules_well_formed():
    assert len({r[0] for r in RULES}) == len(RULES)
    assert all(r[3] in VERDICTS and r[5] and r[6] for r in RULES)


@pytest.mark.parametrize("algorithm,size,verdict", [
    ("RSA", 1024, "replace-now"), ("RSA", 2048, "transition-2030"), ("RSA", 4096, "transition-2030"),
    ("RSA (key)", None, "transition-2030"), ("DSA", None, "replace-now"),
    ("ECDSA (secp256r1)", 256, "transition-2030"), ("ECDSA (secp192r1)", 192, "replace-now"),
    ("EdDSA (Ed25519 key)", None, "transition-2030"), ("DH", None, "transition-2030"),
    ("ECDH (classical key exchange only)", None, "transition-2030"),
    ("diffie-hellman-group14-sha1", None, "replace-now"), ("diffie-hellman-group14-sha256", None, "transition-2030"),
    ("MD5", None, "replace-now"), ("SHA-1", None, "replace-now"), ("DES/3DES", None, "replace-now"),
    ("3des-cbc", None, "replace-now"), ("RC4", None, "replace-now"), ("AES-ECB", None, "replace-now"),
    ("hmac-sha1", None, "review"), ("AES-128", None, "acceptable"), ("AES-256", None, "acceptable"),
    ("ML-KEM (hybrid SSH key exchange)", None, "acceptable"), ("sntrup761 (hybrid SSH key exchange)", None, "review"),
    ("ML-DSA", None, "acceptable"), ("SLH-DSA", None, "acceptable"),
    ("TLSv1", None, "replace-now"), ("TLSv1.1", None, "replace-now"),
    ("TLSv1.2", None, "acceptable"), ("TLSv1.3", None, "acceptable"),
    ("n/a (intercepted)", None, "review"), ("somethingelse", None, "review"),
])
def test_verdicts(algorithm, size, verdict):
    assert assess_us(F(algorithm, size))["verdict"] == verdict


def test_cnsa_needs_the_large_parameter_sets():
    assert assess_us(F("ML-KEM", snippet="X25519MLKEM768"))["cnsa2"] is False
    assert assess_us(F("ML-KEM", snippet="ML-KEM-1024"))["cnsa2"] is True
    assert assess_us(F("ML-DSA", snippet="ML-DSA-65"))["cnsa2"] is False
    assert assess_us(F("ML-DSA", snippet="ML-DSA-87"))["cnsa2"] is True
    assert assess_us(F("AES-128"))["cnsa2"] is False


def test_summary_excludes_tests_and_dependencies_and_groups_key_exchange_first():
    a = assess_all([F("RSA", 2048), F("ECDH"), F("MD5", is_test=True), F("library:rsa", source="dependency")])
    assert summary(a)["counts"] == {"replace-now": 0, "transition-2030": 2, "review": 0, "acceptable": 0}
    assert [g["algorithm"] for g in group(a)] == ["MD5", "ECDH", "RSA"]


def test_reports_escape_untrusted_text():
    a = assess_all([F("MD5", location="<script>x|y.py")])
    assert "<script>" not in to_html("<script>", 10, a)
    assert "x\\|y.py" in to_markdown("t", a)


def test_cli_us_reports_contain_no_german_deadlines(tmp_path):
    r = CliRunner().invoke(main, ["scan", "examples/demo-mittelstand", "--policy", "us", "--out", str(tmp_path)])
    assert r.exit_code == 0, r.output
    data = json.loads((tmp_path / "us-policy.json").read_text(encoding="utf-8"))
    assert data["summary"]["counts"]["replace-now"] > 0
    assert (tmp_path / "us-report.html").exists()
    for f in tmp_path.iterdir():
        text = f.read_text(encoding="utf-8")
        assert "TR-02102" not in text and "qready:frist" not in text, f.name


def test_private_key_file_is_urgent():
    a = assess_us(F("RSA", 4096, snippet="PRIVATE KEY (4096 bit)", source="key-material"))
    assert (a["rule"], a["verdict"]) == ("private-key-file", "replace-now")
    assert assess_us(F("RSA", 4096, snippet="PUBLIC KEY", source="key-material"))["verdict"] == "transition-2030"
