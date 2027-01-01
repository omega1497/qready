"""Real-world forms that an earlier version missed or reported wrongly."""
import json

import pytest
from click.testing import CliRunner

from qready.cli import main
from qready.fixplan import build_plan
from qready.risk import prioritise
from qready.scanner import scan_path, scan_text


def found(text, ext):
    return {f.algorithm for f in scan_text(text, "src/app" + ext, ext)}


@pytest.mark.parametrize("ext,text,expected", [
    (".py", "from hashlib import md5\nx = md5(b'a')\n", "MD5"),
    (".py", "from hashlib import sha1 as h\nx = h(b'a')\n", "SHA-1"),
    (".py", "import hashlib\nx = hashlib.new('md5', b'a')\n", "MD5"),
    (".py", "import hashlib\nx = hashlib.new(name='SHA1')\n", "SHA-1"),
    (".py", "import hashlib as hl\nx = hl.md5(b'a')\n", "MD5"),
    (".py", "import hmac\nx = hmac.new(k, m, 'md5')\n", "MD5"),
    (".py", "from cryptography.hazmat.primitives import hashes\nh = hashes.MD5()\n", "MD5"),
    (".py", "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key\n"
            "k = generate_private_key(65537, 2048)\n", "RSA"),
    (".py", "from Crypto.Cipher import DES3 as D\nc = D.new(k, 1)\n", "DES/3DES"),
    (".java", 'KeyPairGenerator.getInstance("EC");', "ECDSA"),
    (".java", 'Cipher.getInstance("DES/CBC/PKCS5Padding");', "DES/3DES"),
    (".java", 'Cipher.getInstance("DESede");', "DES/3DES"),
    (".java", 'KeyGenerator.getInstance("DES");', "DES/3DES"),
    (".java", 'Signature.getInstance("SHA1withRSA");', "SHA-1"),
    (".java", 'Signature.getInstance("SHA256withRSA");', "RSA"),
    (".java", 'Signature.getInstance("SHA256withECDSA");', "ECDSA"),
    (".java", 'Signature.getInstance("MD5withRSA");', "MD5"),
    (".java", 'MessageDigest.getInstance("SHA");', "SHA-1"),
    (".c", "EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), 0, k, iv);", "DES/3DES"),
    (".cs", "var d = new DESCryptoServiceProvider();", "DES/3DES"),
    (".cs", "var m = new MD5CryptoServiceProvider();", "MD5"),
    (".go", "b, err := des.NewTripleDESCipher(key)", "DES/3DES"),
    (".php", "<?php $x = md5($p);", "MD5"),
    (".php", "<?php $x = sha1($p);", "SHA-1"),
    (".php", "<?php $x = hash('md5', $p);", "MD5"),
    (".rb", "Digest::MD5.hexdigest(x)", "MD5"),
    (".rb", "OpenSSL::Digest::SHA1.new", "SHA-1"),
    (".conf", "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;", "TLSv1.1"),
    (".conf", "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;", "TLSv1"),
    (".conf", "SSLProtocol all -SSLv3", "TLSv1"),
    (".conf", "SSLProtocol +SSLv3 +TLSv1.2", "SSLv3"),
    (".cfg", "ssl-default-bind-options ssl-min-ver TLSv1.0", "TLSv1.1"),
    (".cnf", "MinProtocol = TLSv1", "TLSv1"),
    (".conf", "ssl_min_protocol_version = 'TLSv1.1'", "TLSv1.1"),
])
def test_found(ext, text, expected):
    assert expected in found(text, ext)


@pytest.mark.parametrize("ext,text", [
    (".conf", "ssl_ciphers HIGH:!aNULL:!MD5:!RC4:!3DES;"),
    (".conf", "ssl_ciphers 'HIGH:\n  !RC4:\n  !3DES';"),
    (".conf", "SSLCipherSuite HIGH:-RC4:-3DES"),
    (".conf", 'SSLCipherSuite "HIGH !RC4 !3DES"'),
    (".conf", "ssl_protocols TLSv1.2 TLSv1.3;"),
    (".conf", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1"),
    (".conf", "smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1"),
    (".conf", "MinProtocol = TLSv1.2"),
    (".conf", "# ssl_protocols TLSv1; ssl_ciphers RC4;"),
    (".js", "const o = {ciphers: 'HIGH:!RC4:!3DES'}"),
    (".js", "const c = ['HIGH', '!RC4', '!3DES'].join(':')"),
    (".py", "import hashlib\nk = hashlib.md5(b'a', usedforsecurity=False)\n"),
    (".py", "from hashlib import sha1\nk = sha1(\n    b'a',\n    usedforsecurity=False,\n)\n"),
    (".py", "# we removed hashlib.md5\nx = 1  # RC4\n"),
    (".py", '"""Replaces hashlib.md5 and RC4."""\n\ndef f():\n    """No RC4."""\n'),
    (".java", "// we removed RC4\n/* and 3DES\n * and RS256 */\nint x = 1;"),
    (".go", "x := 1 // RC4"),
    (".rb", "=begin\nRC4\n=end\nx = 1 # RC4"),
    (".php", "<?php # md5($x)\n// md5($x)\n$this->md5($x); function md5($y) {}"),
    (".xml", "<!-- RC4\n 3DES --><a/>"),
    (".yaml", "cipher: aes # not RC4"),
])
def test_not_reported(ext, text):
    assert found(text, ext) == set()


@pytest.mark.parametrize("ext,text,expected", [
    (".js", "const u = 'http://x'; createHash('md5')", "MD5"),
    (".js", "const r = /[/*]/; createHash('md5'); /* x */", "MD5"),
    (".js", "const g = 'src/**/*.js'; createHash('md5'); const h = 'a/*b*/';", "MD5"),
    (".js", "const t = `// ${createHash('md5')}`", "MD5"),
    (".js", "/* never closed\ncreateHash('md5')", "MD5"),
    (".rs", "fn f<'a>(x: &'a str) { Md5::new() } // RC4", "MD5"),
    (".rb", 'x = "a#{b}"; Digest::MD5.hexdigest(x)', "MD5"),
    (".sh", "openssl enc -rc4 -in ciphers.txt", "RC4"),
    (".sh", 'echo "${x#y}"; openssl enc -rc4', "RC4"),
    (".js", "if (!RC4.ready) start()", "RC4"),
    (".conf", "ssl_ciphers RC4-SHA:!MD5;", "RC4"),
    (".conf", "ssl_ciphers HIGH:+3DES:!MD5;", "DES/3DES"),
    (".py", "print 'python 2'\nx = hashlib.md5('a')\n", "MD5"),
    (".py", "import hashlib\na = hashlib.md5(b'1', usedforsecurity=False); b = hashlib.md5(b'2')\n", "MD5"),
    (".py", "q = 'SELECT 1'\nALG = 'RS256'\n", "RSA"),
])
def test_filters_do_not_hide_real_use(ext, text, expected):
    assert expected in found(text, ext)


def test_line_numbers_survive_comment_removal():
    text = "/* a\n b */\n// c\nx = createHash('md5')"
    assert [f.line for f in scan_text(text, "a.js", ".js") if f.algorithm == "MD5"] == [4]


def test_plan_never_removes_an_exclusion(tmp_path):
    (tmp_path / "nginx.conf").write_text("ssl_ciphers HIGH:DES-CBC3-SHA:!aNULL:!MD5:!RC4;\n")
    items = build_plan(prioritise(scan_path(tmp_path)))["items"]
    text = " ".join(i["massnahme_de"] for i in items)
    assert "DES-CBC3-SHA" in text
    for name in ("aNULL", "`MD5`", "RC4"):
        assert name not in text


def test_nginx_site_without_extension(tmp_path):
    d = tmp_path / "sites-available"
    d.mkdir()
    (d / "shop.example.com").write_text("ssl_protocols TLSv1;\n")
    assert "TLSv1" in {f.algorithm for f in scan_path(tmp_path)}


def test_skipped_files_are_listed(tmp_path):
    src = tmp_path / "in"
    (src / "vendor").mkdir(parents=True)
    (src / "vendor" / "x.js").write_text("createHash('md5')")
    (src / "big.js").write_text("x" * 1_000_001)
    (src / "min.js").write_text("y" * 3000 + " createHash('md5')")
    (src / "tool.exe").write_bytes(b"\0")
    (src / "ok.py").write_text("x = 1\n")
    r = CliRunner().invoke(main, ["report", str(src), "--out", str(tmp_path / "o")])
    assert r.exit_code == 0, r.output
    cov = json.loads((tmp_path / "o" / "coverage.json").read_text())
    assert cov["too_large"] == ["big.js"] and cov["long_lines"] == ["min.js"]
    assert cov["folders"] == ["vendor"] and cov["files_scanned"] == 2 and cov["other_types"] == {".exe": 1}
    page = (tmp_path / "o" / "readiness-report.html").read_text()
    for name in ("big.js", "min.js", "vendor", ".exe"):
        assert name in page
    # The notes travel with findings.json; without them the report says so.
    r = CliRunner().invoke(main, ["report", "--findings", str(tmp_path / "o" / "findings.json"), "--out", str(tmp_path / "p")])
    assert "big.js" in (tmp_path / "p" / "readiness-report.html").read_text()
    (tmp_path / "o" / "coverage.json").unlink()
    CliRunner().invoke(main, ["report", "--findings", str(tmp_path / "o" / "findings.json"), "--out", str(tmp_path / "q")])
    assert "not supplied" in (tmp_path / "q" / "readiness-report.html").read_text()


def test_report_findings_file_has_no_source_lines(tmp_path):
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "a.py").write_text("import hashlib\nh = hashlib.md5(b'my-secret-password')\n"
                                          "k = rsa.generate_private_key(65537, key_size=1024)  # TOPSECRET\n")
    r = CliRunner().invoke(main, ["report", str(tmp_path / "in"), "--out", str(tmp_path / "o")])
    assert r.exit_code == 0, r.output
    for f in (tmp_path / "o").iterdir():
        assert "my-secret-password" not in f.read_text() and "TOPSECRET" not in f.read_text()
    data = json.loads((tmp_path / "o" / "findings.json").read_text())
    assert {f["key_size"] for f in data if f["algorithm"] == "RSA"} == {1024}
