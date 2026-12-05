import datetime as dt

import pytest

from qready.models import Finding
from qready.policy import (POLICIES, VERDICTS, apply_policy, assess, policy_markdown_de, policy_summary)


def F(algorithm, primitive="unknown", status="review", source="code", key_size=None, snippet="", extra=None,
      location="src/app.py", line=1, is_test=False):
    return Finding(algorithm=algorithm, primitive=primitive, status=status, source=source, location=location,
                   line=line, snippet=snippet, key_size=key_size, extra=extra or {}, is_test=is_test)


def verdict(f):
    return assess(f)["verdict"]


# ---------- rule table sanity ----------

def test_rule_table_is_well_formed():
    ids = set()
    for r in POLICIES["bsi"]:
        assert r["verdict"] in VERDICTS
        assert r["id"] not in ids
        ids.add(r["id"])
        assert isinstance(r["verified"], bool)
        assert r["note_de"] and r["note_en"] and r["reference"]
        if r["verdict"] in ("acceptable-until-2031", "acceptable-until-2035"):
            assert r["deadline"] == "20%s-12-31" % r["verdict"][-2:]


# ---------- RSA ----------

def test_rsa_2048_vs_3072_certificate():
    small = F("RSA", "pke", source="certificate", key_size=2048, extra={"signature_hash": "sha256"})
    big = F("RSA", "pke", source="certificate", key_size=3072, extra={"signature_hash": "sha256"})
    a_small, a_big = assess(small), assess(big)
    assert a_small["verdict"] == "not-recommended"
    assert "Tab. 1.2/2.2" in a_small["reference"] and "Tab. 14" in a_small["reference"]
    assert a_big["verdict"] == "acceptable-until-2035"      # certificate key = signature
    assert a_big["deadline"] == "2035-12-31"
    assert a_big["verified"] is True


def test_rsa_3072_key_exchange_until_2031():
    a = assess(F("RSA", "pke", source="key-material", key_size=4096))
    assert a["verdict"] == "acceptable-until-2031"
    assert a["deadline"] == "2031-12-31"


def test_rsa_1024():
    assert verdict(F("RSA", "pke", source="key-material", key_size=1024)) == "not-recommended"


def test_rsa_key_size_inferred_from_snippet():
    a = assess(F("RSA", "pke", snippet="key = rsa.generate_private_key(public_exponent=65537, key_size=2048)"))
    assert a["key_size"] == 2048 and a["key_size_source"] == "inferred"
    assert a["verdict"] == "not-recommended"


def test_rsa_unknown_size_gets_condition_note():
    a = assess(F("RSA", "pke", snippet="KeyPairGenerator.getInstance(\"RSA\")"))
    assert a["verdict"] == "acceptable-until-2031"
    assert "3000" in a["note_de"]


def test_jwt_rs256_pkcs1v15_not_recommended():
    assert verdict(F("RSA", "pke", snippet="jwt.sign(payload, key, { algorithm: 'RS256' })")) == "not-recommended"
    assert verdict(F("RSA", "pke", snippet="jwt.sign(payload, key, { algorithm: 'PS256' })")) == \
        "acceptable-until-2035"


# ---------- ECC ----------

def test_ecdsa_p256_certificate():
    a = assess(F("ECDSA (secp256r1)", "signature", source="certificate", key_size=256))
    assert a["verdict"] == "acceptable-until-2035"
    assert a["rule"] == "ecdsa"


def test_ecdsa_brainpool():
    a = assess(F("ECDSA (brainpoolP384r1)", "signature", source="certificate", key_size=384))
    assert a["verdict"] == "acceptable-until-2035"
    assert a["rule"] == "ecdsa-brainpool"
    assert "B.3" in a["reference"]


def test_ecdsa_p224_too_small_and_secp256k1_unlisted():
    assert verdict(F("ECDSA (secp224r1)", "signature", source="certificate", key_size=224)) == "not-recommended"
    assert verdict(F("ECDSA", "signature", snippet="SigningKey.generate(curve=SECP256k1)")) == "unknown"


def test_ecdh_classical_and_x25519():
    assert verdict(F("ECDH", "key-agree", snippet="crypto.createECDH('prime256v1')")) == "acceptable-until-2031"
    x = assess(F("ECDH", "key-agree", snippet="X25519PrivateKey.generate()"))
    assert x["verdict"] == "unknown" and x["deadline"] == "2031-12-31"
    tls = F("ECDH (classical key exchange only)", "key-agree", source="tls", location="example.com:443",
            snippet="HelloRetryRequest selected X25519")
    assert verdict(tls) == "acceptable-until-2031"


def test_eddsa_not_listed():
    assert verdict(F("EdDSA (Ed25519)", "signature", source="key-material", key_size=256)) == "unknown"


# ---------- hashes / symmetric ----------

@pytest.mark.parametrize("alg", ["MD5", "SHA-1"])
def test_md5_sha1_not_recommended(alg):
    a = assess(F(alg, "hash", "broken"))
    assert a["verdict"] == "not-recommended"
    assert "Tab. 4.1" in a["reference"]


def test_certificate_signed_with_sha1():
    f = F("RSA", "pke", source="certificate", key_size=4096, extra={"signature_hash": "sha1"})
    assert verdict(f) == "not-recommended"


def test_sha256_recommended():
    assert verdict(F("SHA-256", "hash")) == "recommended"


def test_aes_128_and_256():
    a128 = assess(F("AES-128", "block-cipher", "weakened", snippet="aes-128-gcm"))
    a256 = assess(F("AES-256", "block-cipher", "quantum-safe", snippet="aes-256-gcm"))
    assert a128["verdict"] == "recommended" and "AES-256" in a128["note_de"]
    assert a256["verdict"] == "recommended"
    assert "Tab. 3.1" in a256["reference"]


def test_legacy_symmetric():
    assert verdict(F("DES/3DES", "block-cipher", "broken", snippet="DES3.new(k)")) == "not-recommended"
    assert verdict(F("RC4", "stream-cipher", "broken")) == "not-recommended"
    assert verdict(F("AES-ECB", "block-cipher", "broken")) == "not-recommended"
    assert verdict(F("aes256-cbc", "block-cipher", source="ssh")) == "not-recommended"


def test_text_rules_do_not_leak_across_families():
    # certificate subject mentions "ecb" and "des-" but this is an RSA certificate
    f = F("RSA", "pke", source="certificate", key_size=3072,
          snippet="subject=CN=ecb.europa.eu,O=des-org; signature-hash=sha256", extra={"signature_hash": "sha256"})
    assert assess(f)["rule"] == "rsa-signature"


# ---------- post-quantum ----------

def test_mlkem_hybrid_tls():
    f = F("ML-KEM (hybrid key exchange)", "kem", "quantum-safe", source="tls", location="example.com:443",
          snippet="ServerHello selected X25519MLKEM768")
    a = assess(f)
    assert a["verdict"] == "recommended"
    assert a["verified"] is False          # X25519 component not in the BSI lists
    g = F("ML-KEM (hybrid key exchange)", "kem", "quantum-safe", source="tls",
          snippet="ServerHello selected SecP256r1MLKEM768")
    b = assess(g)
    assert b["verdict"] == "recommended" and b["verified"] is True
    assert "TR-02102-2" in b["reference"]


def test_mlkem_standalone_and_512_and_kyber():
    assert verdict(F("ML-KEM", "kem", snippet="kem := mlkem.GenerateKey768()")) == "hybrid-required"
    assert verdict(F("ML-KEM", "kem", snippet="MLKEM512")) == "not-recommended"
    assert verdict(F("ML-KEM", "kem", snippet="X25519Kyber768Draft00")) == "not-recommended"


def test_pq_signatures():
    assert verdict(F("ML-DSA", "signature", snippet="ML-DSA-65")) == "hybrid-required"
    assert verdict(F("ML-DSA", "signature", snippet="ML-DSA-44")) == "not-recommended"
    assert verdict(F("SLH-DSA", "signature", snippet="SLH-DSA-SHA2-192s")) == "recommended"
    assert verdict(F("Classic McEliece", "kem")) == "not-recommended"


def test_ssh_algorithms():
    assert verdict(F("diffie-hellman-group14-sha1", "key-agree", "broken", source="ssh")) == "not-recommended"
    assert verdict(F("ssh-rsa", "signature", "broken", source="ssh")) == "not-recommended"
    ssh_pq = F("ML-KEM (hybrid SSH key exchange)", "kem", "quantum-safe", source="ssh",
               snippet="kex: mlkem768x25519-sha256", extra={"pq_algorithms": ["mlkem768x25519-sha256"]})
    assert verdict(ssh_pq) == "recommended"
    assert verdict(F("ECDSA (host key)", "signature", source="ssh", snippet="hostkey: ecdsa-sha2-nistp256")) == \
        "acceptable-until-2035"


# ---------- TLS versions ----------

@pytest.mark.parametrize("version,expected", [
    ("TLSv1", "not-recommended"),
    ("TLSv1.0", "not-recommended"),
    ("TLSv1.1", "not-recommended"),
    ("SSLv3", "not-recommended"),
    ("TLSv1.2", "acceptable-until-2031"),
    ("TLSv1.3", "recommended"),
])
def test_tls_versions(version, expected):
    a = assess(F(version, "protocol", source="tls", location="example.com:443", snippet="cipher=X (256 bit)"))
    assert a["verdict"] == expected
    assert "TR-02102-2" in a["reference"]


# ---------- unknown ----------

def test_unknown_algorithm():
    a = assess(F("Frobnicate-9000", "unknown"))
    assert a["verdict"] == "unknown"
    assert a["rule"] == "no-rule" and a["verified"] is False
    assert verdict(F("library:pycryptodome", "library", source="dependency")) == "unknown"
    assert verdict(F("n/a", "protocol", source="tls")) == "unknown"


# ---------- apply_policy / summary / markdown ----------

def sample():
    return [
        F("RSA", "pke", source="certificate", key_size=2048, location="certs/a.pem"),
        F("RSA", "pke", source="certificate", key_size=4096, location="certs/b.pem"),
        F("MD5", "hash", "broken", location="src/x.py", line=3),
        F("MD5", "hash", "broken", location="src/y.py", line=9, is_test=True),
        F("TLSv1.2", "protocol", source="tls", location="example.com:443"),
        F("TLSv1.3", "protocol", source="tls", location="example.org:443"),
        F("ECDH", "key-agree", snippet="createECDH('prime256v1')"),
        F("Frobnicate-9000"),
    ]


def test_apply_policy_sets_extra_only():
    fs = sample()
    before = [(f.algorithm, f.status, f.priority, f.key_size) for f in fs]
    out = apply_policy(fs)
    assert len(out) == len(fs)
    assert [(f.algorithm, f.status, f.priority, f.key_size) for f in fs] == before
    for f, a in zip(fs, out):
        assert f.extra["policy"]["verdict"] == a["verdict"]
        assert f.extra["policy"]["policy"] == "bsi"


def test_apply_policy_accepts_dicts_and_rejects_unknown_policy():
    out = apply_policy([F("TLSv1.3", "protocol", source="tls").to_dict()])
    assert out[0]["verdict"] == "recommended"
    with pytest.raises(ValueError):
        apply_policy([], name="nope")


def test_summary_counts_and_deadline():
    out = apply_policy(sample())
    s = policy_summary(out, today=dt.date(2026, 12, 5))
    assert s["total"] == 8
    assert s["counts"]["not-recommended"] == 3          # RSA-2048 + 2x MD5
    assert s["counts"]["acceptable-until-2035"] == 1
    assert s["counts"]["acceptable-until-2031"] == 2
    assert s["counts"]["recommended"] == 1
    assert s["counts"]["unknown"] == 1
    assert sum(s["counts"].values()) == 8
    md5 = [g for g in s["not_recommended"] if g["algorithm"] == "MD5"][0]
    assert md5["count"] == 2 and md5["locations"] == ["src/x.py:3", "src/y.py:9"]
    assert s["immediate_action"] is True
    assert s["next_deadline"] == "2031-12-31"
    assert set(s["next_deadline_items"]) == {"TLSv1.2", "ECDH"}
    assert policy_summary(out, today=dt.date(2032, 1, 1))["next_deadline"] == "2035-12-31"


def test_markdown_de():
    out = apply_policy(sample())
    s = policy_summary(out, today=dt.date(2026, 12, 5))
    md = policy_markdown_de(s, out, "example-repo")
    assert md.startswith("## BSI TR-02102 Bewertung")
    assert "| Algorithmus | Fundstellen | Bewertung | Frist | Quelle |" in md
    assert "keine Zertifizierung" in md and "keine Rechtsberatung" in md
    assert "automatisierte technische Bewertung" in md
    assert "31.12.2031" in md and "sofort" in md
    assert "Nicht empfohlen" in md
    # not-recommended rows come before recommended ones
    assert md.index("| MD5 |") < md.index("| TLSv1.3 |")


def test_ssh_probe_findings():
    classical = F("ECDH (classical SSH key exchange only)", "key-agree", "quantum-vulnerable", source="ssh",
                  snippet="kex: curve25519-sha256, ecdh-sha2-nistp256, diffie-hellman-group14-sha256")
    assert assess(classical)["rule"] == "ecdh-tls-classical"
    assert verdict(classical) == "acceptable-until-2031"
    rsa_host = F("RSA (host key)", "signature", "quantum-vulnerable", source="ssh",
                 snippet="hostkey: rsa-sha2-512, rsa-sha2-256, ssh-rsa")
    a = assess(rsa_host)
    assert a["verdict"] == "unknown" and a["deadline"] == "2035-12-31" and "Tab. 5" in a["reference"]
    assert verdict(F("EdDSA (Ed25519 host key)", "signature", source="ssh")) == "unknown"
    assert verdict(F("sntrup761 (hybrid SSH key exchange)", "kem", source="ssh",
                     snippet="kex: sntrup761x25519-sha512")) == "unknown"
    bsi = F("ML-KEM (hybrid SSH key exchange)", "kem", source="ssh", snippet="kex: mlkem768nistp256-sha256")
    assert assess(bsi)["verified"] is True and verdict(bsi) == "recommended"
    assert verdict(F("hmac-sha1", "mac", "broken", source="ssh")) == "not-recommended"
    assert verdict(F("3des-cbc", "block-cipher", "broken", source="ssh")) == "not-recommended"
    assert verdict(F("ssh-dss", "signature", "broken", source="ssh")) == "not-recommended"
