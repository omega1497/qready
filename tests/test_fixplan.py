import hashlib
import json
from pathlib import Path

from click.testing import CliRunner

from qready.bsireport import to_html_de
from qready.cbom import to_cbom
from qready.cli import main
from qready.fixplan import RULES, TIERS, build_plan, fix_for, frist_de, plan_markdown_de, plan_to_json
from qready.models import Finding
from qready.policy import apply_policy, policy_markdown_de, policy_summary
from qready.risk import prioritise, summarise
from qready.scanner import scan_path

DEMO = Path(__file__).resolve().parent.parent / "examples" / "demo-mittelstand"


def F(algorithm, primitive="unknown", status="quantum-vulnerable", source="code", snippet="", rule_id="",
      location="src/app.py", line=1, key_size=None, extra=None, is_test=False):
    return Finding(algorithm=algorithm, primitive=primitive, status=status, source=source, location=location,
                   line=line, snippet=snippet, rule_id=rule_id, key_size=key_size, extra=extra or {},
                   is_test=is_test)


NGINX = F("ECDH", "key-agree", source="config", location="deploy/nginx/site.conf", line=7, rule_id="ecdh",
          snippet="ssl_ecdh_curve X25519:secp256r1;")
SSHD = F("ECDH (classical SSH key exchange only)", "key-agree", source="config", location="etc/ssh/sshd_config",
         line=3, rule_id="sshcfg-kex-no-pq", snippet="KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1")


def test_rule_table_well_formed():
    ids = [r["id"] for r in RULES]
    assert len(ids) == len(set(ids))
    for r in RULES:
        assert r["build"] or (r["tier"] in TIERS and r["massnahme_de"] and r["pruefung_de"])


def test_nginx_group_list_tier_a_with_version_gate():
    x = fix_for(NGINX)
    assert x["fix_rule"] == "tls-config-groups" and x["tier"] == "A"
    assert "ssl_ecdh_curve ?X25519MLKEM768/X25519:prime256v1;" in x["massnahme_de"]
    assert "nginx -V" in x["massnahme_de"] + x["voraussetzung_de"]
    assert "nginx -t" in x["pruefung_de"] and "-groups X25519MLKEM768" in x["pruefung_de"]
    assert x["frist"] == "bis Ende 2031" and x["bsi_ref"].startswith("BSI TR-02102")
    assert x["verantwortlich"] == ""
    # known new OpenSSL: still Tier A; known old OpenSSL: Tier B and no PQ group named
    assert fix_for(NGINX, {"openssl": "3.5.1"})["tier"] == "A"
    old = fix_for(NGINX, {"openssl": "3.0.15"})
    assert old["tier"] == "B" and "MLKEM" not in old["massnahme_de"] and "Debian 12" in old["massnahme_de"]


def test_apache_and_haproxy_directives():
    ap = fix_for(F("ECDH", "key-agree", source="config", location="apache2/ssl.conf",
                   snippet="SSLOpenSSLConfCmd Curves X25519:secp384r1"))
    assert ap["tier"] == "A" and "SSLOpenSSLConfCmd Groups ?X25519MLKEM768" in ap["massnahme_de"]
    hp = fix_for(F("ECDH", "key-agree", source="config", location="haproxy/haproxy.cfg",
                   snippet="ssl-default-bind-curves X25519:P-256"))
    assert hp["tier"] == "A" and "ssl-default-bind-curves ?X25519MLKEM768" in hp["massnahme_de"]


def test_sshd_kex_prepend_tier_a():
    x = fix_for(SSHD)
    assert x["fix_rule"] == "sshd-kex-add-pq" and x["tier"] == "A"
    assert "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha1" in x["massnahme_de"]
    assert "sshd -t" in x["pruefung_de"] and "mlkem768x25519-sha256" in x["pruefung_de"]
    assert fix_for(SSHD, {"openssh": "9.2p1"})["tier"] == "B"
    weak = fix_for(F("diffie-hellman-group14-sha1", "key-agree", "broken", source="config",
                     rule_id="sshcfg-weak-kex", location="etc/ssh/sshd_config"))
    assert weak["tier"] == "B" and weak["frist"] == "sofort"


def test_live_tls_and_ssh_tier_b():
    tls = fix_for(F("ECDH (classical key exchange only)", "key-agree", source="tls", location="example.com:443"))
    assert tls["fix_rule"] == "tls-live-no-pq" and tls["tier"] == "B" and "TLS 1.3" in tls["massnahme_de"]
    ssh = fix_for(F("ECDH (classical SSH key exchange only)", "key-agree", source="ssh", location="h:22",
                    rule_id="ssh-kex", extra={"banner": "SSH-2.0-OpenSSH_9.2p1 Debian-2"}))
    assert ssh["fix_rule"] == "ssh-live-no-pq" and ssh["tier"] == "B"
    assert "OpenSSH 9.2" in ssh["massnahme_de"] and "OpenSSH ≥ 10" in ssh["massnahme_de"]


def test_md5_python_and_password_and_java():
    py = fix_for(F("MD5", "hash", "broken", location="app/cache.py", rule_id="md5",
                   snippet="key = hashlib.md5(data).hexdigest()"))
    assert py["tier"] == "A" and "usedforsecurity=False" in py["massnahme_de"]
    assert "Prüfung erforderlich" in py["massnahme_de"] and py["frist"] == "sofort"
    pw = fix_for(F("MD5", "hash", "broken", location="app/legacy/passwords.py",
                   snippet="hashlib.md5(password.encode())"))
    assert pw["tier"] == "C" and "Argon2id" in pw["massnahme_de"]
    java = fix_for(F("SHA-1", "hash", "broken", location="src/Signer.java",
                     snippet='MessageDigest.getInstance("SHA-1")'))
    assert java["tier"] == "B" and "SHA-256" in java["massnahme_de"]


def test_symmetric_rsa_jwt_code_tier_c():
    des = fix_for(F("DES/3DES", "block-cipher", "broken", snippet="DES3.new(key, DES3.MODE_ECB)"))
    assert des["tier"] == "C" and "AES-256-GCM" in des["massnahme_de"] and "neu" in des["massnahme_de"]
    rsa = fix_for(F("RSA", "pke", snippet="rsa.generate_private_key(public_exponent=65537, key_size=2048)"))
    assert rsa["fix_rule"] == "asymmetric-code" and rsa["tier"] == "C"
    assert "ML-DSA-65" in rsa["massnahme_de"] and "NIST (Stand 30.12.2026)" in rsa["massnahme_de"]
    assert "2048 Bit" in rsa["massnahme_de"]
    jwt = fix_for(F("RSA", "pke", snippet='jwt.encode(p, KEY, algorithm="RS256")'))
    assert jwt["fix_rule"] == "jwt-classical" and "RFC 9964" in jwt["massnahme_de"]


def test_certificate_tier_c():
    c = fix_for(F("RSA", "signature", source="certificate", location="certs/site.crt", key_size=2048,
                  extra={"subject": "CN=x"}))
    assert c["fix_rule"] == "pki" and c["tier"] == "C" and "3000 Bit" in c["massnahme_de"]
    live = fix_for(F("RSA", "signature", source="tls", location="x:443", extra={"subject": "CN=x"}))
    assert live["fix_rule"] == "pki"


def test_unmatched_and_dependency_and_no_action():
    u = fix_for(F("Whirlpool-ish", "hash", "review"))
    assert u["fix_rule"] == "generic" and u["tier"] == "C" and u["massnahme_de"]
    d = fix_for(F("library:cryptography", "library", "review", source="dependency", location="requirements.txt"))
    assert d["tier"] == "B" and "Bibliothek aktualisieren" in d["massnahme_de"]
    plan = build_plan([F("ML-KEM (hybrid key exchange)", "kem", "quantum-safe", source="tls"),
                       F("AES-256", "block-cipher", "quantum-safe"),
                       F("library:x", "library", "review", source="dependency")])
    assert plan["per_finding"][:2] == [None, None]
    assert plan["counts"] == {"A": 0, "B": 0, "C": 0}  # dependencies are kept in JSON, not counted in reports


def test_frist_mapping():
    assert frist_de("not-recommended", None) == "sofort"
    assert frist_de("acceptable-until-2031", "2031-12-31") == "bis Ende 2031"
    assert frist_de("acceptable-until-2035", "2035-12-31") == "bis Ende 2035"
    assert frist_de("recommended", None) == "–"


def test_demo_plan_json_markdown_and_merge():
    findings = prioritise(scan_path(DEMO))
    plan = build_plan(findings)
    data = json.loads(json.dumps(plan_to_json(plan, "demo"), ensure_ascii=False))
    assert data["counts"]["A"] >= 2 and data["counts"]["C"] >= 1
    assert "per_finding" not in data and data["phase"].startswith("plan-only")
    nginx = [i for i in data["items"] if i["location"].endswith("portal.conf") and i["line"] == 7]
    assert len(nginx) == 1 and nginx[0]["tier"] == "A" and "ECDH" in nginx[0]["algorithm"]
    for i in data["items"]:
        assert i["tier"] in TIERS and i["massnahme_de"] and "verantwortlich" in i and "frist" in i
    md = plan_markdown_de(plan)
    assert "Maßnahmenplan" in md and "| Fundstelle | Maßnahme | Frist | Prüfung | Verantwortlich |" in md
    assert "library:" not in md and "tests/test_tokens.py" not in md


def test_html_and_bsi_markdown_contain_plan():
    findings = prioritise(scan_path(DEMO))
    assessments = apply_policy(findings, "bsi")
    psum = policy_summary(assessments)
    plan = build_plan(findings)
    page = to_html_de("demo", summarise(findings), psum, assessments, plan=plan)
    assert "Maßnahmenplan" in page and "Tier A" in page and "ausgerichtet an BSI TR-02102" in page
    assert "Verantwortlich" in page and "zertifiziert" not in page
    assert "Maßnahmenplan" in to_html_de("demo", summarise(findings), psum, assessments)  # derived plan
    assert "Maßnahmenplan" in policy_markdown_de(psum, assessments, "demo", plan=plan)


def test_cbom_tier_properties():
    findings = prioritise(scan_path(DEMO))
    bom = to_cbom(findings, "demo", build_plan(findings))
    props = {c["bom-ref"]: {p["name"]: p["value"] for p in c["properties"]} for c in bom["components"]}
    md5 = next(v for k, v in props.items() if k.endswith("/MD5"))
    assert md5["qready:tier"] == "C" and md5["qready:frist"] == "sofort"
    assert all(isinstance(p["value"], str) for c in bom["components"] for p in c["properties"])


def _digest(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            h.update(str(p.relative_to(root)).encode() + p.read_bytes())
    return h.hexdigest()


def test_cli_plan_writes_files_and_modifies_nothing(tmp_path):
    before = _digest(DEMO)
    out = tmp_path / "plan"
    r = CliRunner().invoke(main, ["plan", str(DEMO), "--out", str(out), "--openssh-version", "9.9p1"])
    assert r.exit_code == 0, r.output
    assert "Tier A" in r.output
    data = json.loads((out / "fix-plan.json").read_text(encoding="utf-8"))
    assert data["context"] == {"openssh": "9.9p1"} and data["items"]
    assert "Maßnahmenplan" in (out / "fix-plan.md").read_text(encoding="utf-8")
    assert _digest(DEMO) == before

    out2 = tmp_path / "scan"
    r = CliRunner().invoke(main, ["scan", str(DEMO), "--policy", "bsi", "--out", str(out2)])
    assert r.exit_code == 0, r.output
    assert "Maßnahmenplan" in (out2 / "bsi-report.html").read_text(encoding="utf-8")
    assert "Maßnahmenplan" in (out2 / "bsi-report.md").read_text(encoding="utf-8")
    assert (out2 / "fix-plan.json").exists()
    fj = json.loads((out2 / "findings.json").read_text())
    assert any(f["extra"].get("fix", {}).get("tier") == "A" for f in fj)
    assert _digest(DEMO) == before
