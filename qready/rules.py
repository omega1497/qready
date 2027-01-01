"""Detection rules for cryptographic usage in source code and config files.

Each rule maps a regex to an algorithm and its quantum status:
  broken             - already insecure today (MD5, SHA-1, DES, RC4 ...)
  quantum-vulnerable - broken by Shor's algorithm on a large quantum computer (RSA, ECC, DH, DSA)
  weakened           - security reduced by Grover's algorithm; fix by larger key/hash (AES-128)
  quantum-safe       - NIST PQC or adequately sized symmetric crypto (ML-KEM, ML-DSA, AES-256)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

BROKEN = "broken"
QV = "quantum-vulnerable"
WEAKENED = "weakened"
SAFE = "quantum-safe"

CODE_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".java", ".kt", ".scala",
    ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rb", ".php", ".swift",
}
CONFIG_EXT = {
    ".conf", ".cfg", ".cnf", ".ini", ".yaml", ".yml", ".toml", ".json", ".xml",
    ".properties", ".env", ".tf", ".sh",
}
ALL_EXT = CODE_EXT | CONFIG_EXT


@dataclass(frozen=True)
class Rule:
    id: str
    algorithm: str
    primitive: str          # CycloneDX primitive: pke, signature, kem, key-agree, hash, block-cipher, stream-cipher, mac
    status: str
    pattern: re.Pattern
    extensions: frozenset = field(default_factory=lambda: frozenset(ALL_EXT))
    note: str = ""


def _r(id, algorithm, primitive, status, regex, ext=ALL_EXT, note="", flags=re.IGNORECASE):
    return Rule(id, algorithm, primitive, status, re.compile(regex, flags), frozenset(ext), note)


RULES: list[Rule] = [
    # ---- Quantum-vulnerable public-key crypto (Shor) ----
    _r("rsa-generic", "RSA", "pke", QV,
       r"\b(rsa\.generate_private_key|RSA\.generate|RSA\.importKey|KeyPairGenerator\.getInstance\(\s*\"RSA|"
       r"rsa\.GenerateKey|generateKeyPair(Sync)?\(\s*['\"]rsa|RSA_generate_key(_ex)?|EVP_PKEY_RSA|"
       r"new\s+RSACryptoServiceProvider|RSA\.Create|Cipher\.getInstance\(\s*\"RSA|"
       r"RSA/ECB|PKCS1_OAEP|PKCS1_v1_5|padding\.OAEP|rsa\.PublicKey|rsa\.PrivateKey|RsaKey|"
       r"rsa::RsaPrivateKey|(SHA-?\d+|MD5)withRSA|ssh-rsa|ssh_host_rsa_key|RSA_PKCS1|RS256|RS384|RS512|PS256|PS384|PS512)\b",
       note="RSA is broken by Shor's algorithm. Migrate key exchange to hybrid ML-KEM, signatures to ML-DSA."),
    _r("ecdsa", "ECDSA", "signature", QV,
       r"\b(ec\.generate_private_key|ECDSA|ecdsa\.GenerateKey|SigningKey\.generate|"
       r"KeyPairGenerator\.getInstance\(\s*\"EC(?=\")|SHA-?\d+withECDSA|secp256r1|secp384r1|secp521r1|prime256v1|"
       r"SECP256R1|SECP384R1|SECP521R1|secp256k1|SECP256K1|P-256|P-384|P-521|ES256|ES384|ES512|"
       r"ecdsa-sha2-nistp\d+|EVP_PKEY_EC|elliptic\.P256|elliptic\.P384)\b",
       note="Elliptic-curve signatures are broken by Shor's algorithm. Plan migration to ML-DSA (FIPS 204) in hybrid mode."),
    _r("eddsa", "EdDSA", "signature", QV,
       r"\b(Ed25519|ed25519|Ed448|ed448|ssh-ed25519|EdDSA)\b",
       note="EdDSA is elliptic-curve based and quantum-vulnerable. Plan ML-DSA or SLH-DSA."),
    _r("ecdh", "ECDH", "key-agree", QV,
       r"\b(ECDH|ecdh|X25519|x25519|X448|x448|ECDHE|curve25519|Curve25519|KeyAgreement\.getInstance\(\s*\"EC)\b",
       note="ECDH key exchange enables 'store now, decrypt later'. Highest priority: use hybrid X25519MLKEM768."),
    _r("dh", "DH", "key-agree", QV,
       r"\b(dh\.generate_parameters|DiffieHellman|createDiffieHellman|DH_generate_key|"
       r"KeyAgreement\.getInstance\(\s*\"DH|diffie-hellman-group\d+|DHE-RSA|dhparam|ffdhe\d+)\b",
       note="Finite-field Diffie-Hellman is broken by Shor's algorithm. Replace with hybrid ML-KEM."),
    _r("dsa", "DSA", "signature", QV,
       r"\b(dsa\.generate_private_key|DSA\.generate|KeyPairGenerator\.getInstance\(\s*\"DSA|ssh-dss|"
       r"SHA256withDSA|SHA1withDSA|EVP_PKEY_DSA)\b",
       note="DSA is deprecated and quantum-vulnerable. Remove; replace with ML-DSA."),

    # ---- Already broken today ----
    _r("md5", "MD5", "hash", BROKEN,
       r"\b(hashlib\.md5|hashes\.MD5|MD5\.new|MessageDigest\.getInstance\(\s*\"MD5|create(Hash|Hmac)\(\s*['\"`]md5|"
       r"md5\.New|md5\.Sum|MD5_Init|EVP_md5|MD5\.(Create|HashData)|MD5CryptoServiceProvider|md5WithRSAEncryption|"
       r"MD5withRSA|DigestUtils\.md5\w*|Digest::MD5|Digest\.new\(\s*['\"]MD5|Md5::new|md5::compute|Insecure\.MD5|CC_MD5)\b",
       note="MD5 is broken (collisions). Replace with SHA-256 or SHA-3."),
    _r("sha1", "SHA-1", "hash", BROKEN,
       r"\b(hashlib\.sha1|SHA1\.new|MessageDigest\.getInstance\(\s*\"SHA(-?1)?(?=\")|create(Hash|Hmac)\(\s*['\"`]sha1|"
       r"sha1\.New|sha1\.Sum|SHA1_Init|EVP_sha1|SHA1\.(Create|HashData)|SHA1(CryptoServiceProvider|Managed)|"
       r"sha1WithRSAEncryption|hashes\.SHA1|SHA-?1with(RSA|ECDSA|DSA)|DigestUtils\.sha1\w*|Digest::SHA1|"
       r"Digest\.new\(\s*['\"]SHA1|Sha1::new|Insecure\.SHA1|CC_SHA1)\b",
       note="SHA-1 is broken for signatures/collisions. Replace with SHA-256 or SHA-3."),
    # PHP's built-in functions: not methods ($x->md5), not definitions
    _r("md5", "MD5", "hash", BROKEN,
       r"(?<![\w$>:\\])(?<!function )(md5(_file)?\(|(hash|hash_hmac|openssl_digest)\([^)]*['\"]md5['\"])", ext={".php"},
       note="MD5 is broken (collisions). Replace with SHA-256 or SHA-3."),
    _r("sha1", "SHA-1", "hash", BROKEN,
       r"(?<![\w$>:\\])(?<!function )(sha1(_file)?\(|(hash|hash_hmac|openssl_digest)\([^)]*['\"]sha1['\"])", ext={".php"},
       note="SHA-1 is broken for signatures/collisions. Replace with SHA-256 or SHA-3."),
    _r("des", "DES/3DES", "block-cipher", BROKEN,
       r"\b(DES\.new|DES3\.new|TripleDES|DESede|des-ede3|des-cbc3?|EVP_des_\w+|3DES|DES\.Create|(Triple)?DESCryptoServiceProvider|"
       r"des\.New(TripleDES)?Cipher|(Cipher|KeyGenerator|SecretKeyFactory)\.getInstance\(\s*\"DES)\b",
       note="DES/3DES are obsolete. Replace with AES-256-GCM."),
    _r("rc4", "RC4", "stream-cipher", BROKEN,
       r"\b(ARC4|RC4|arcfour|EVP_rc4)\b",
       note="RC4 is broken. Replace with AES-256-GCM or ChaCha20-Poly1305."),
    _r("ecb", "AES-ECB", "block-cipher", BROKEN,
       r"\b(AES\.MODE_ECB|modes\.ECB|AES/ECB|aes-\d+-ecb)\b",
       note="ECB mode leaks patterns. Use AES-GCM."),

    # ---- Weakened by Grover ----
    _r("aes128", "AES-128", "block-cipher", WEAKENED,
       r"\b(aes-128-[a-z]+|AES128|AES_128|aes128gcm|TLS_AES_128_GCM_SHA256|Aes128)\b",
       note="AES-128 is weakened by Grover's algorithm. Prefer AES-256 for long-lived data."),

    # ---- Quantum-safe ----
    _r("mlkem", "ML-KEM", "kem", SAFE,
       r"\b(ML-?KEM(-?\d+)?|mlkem\d*|Kyber\d*|X25519MLKEM768|X25519Kyber768)\b",
       note="NIST FIPS 203 post-quantum KEM. Good."),
    _r("mldsa", "ML-DSA", "signature", SAFE,
       r"\b(ML-?DSA(-?\d+)?|mldsa\d*|Dilithium\d*)\b",
       note="NIST FIPS 204 post-quantum signature. Good."),
    _r("slhdsa", "SLH-DSA", "signature", SAFE,
       r"\b(SLH-?DSA|SPHINCS\+?|sphincs)\b",
       note="NIST FIPS 205 hash-based signature. Good."),
    _r("aes256", "AES-256", "block-cipher", SAFE,
       r"\b(aes-256-[a-z]+|AES256|AES_256|TLS_AES_256_GCM_SHA384|Aes256)\b",
       note="AES-256 is considered quantum-resistant."),
]

# Python package / npm / maven / go module names that imply crypto usage
DEPENDENCY_HINTS = {
    "pycryptodome": "General crypto library (check for RSA/ECC usage)",
    "pycrypto": "UNMAINTAINED crypto library - replace with 'cryptography'",
    "cryptography": "General crypto library",
    "rsa": "Pure-Python RSA library (quantum-vulnerable)",
    "ecdsa": "Pure-Python ECDSA library (quantum-vulnerable)",
    "paramiko": "SSH library (RSA/ECDSA/Ed25519 host keys)",
    "pyjwt": "JWT library (check RS256/ES256 usage)",
    "python-jose": "JWT library (check RS256/ES256 usage)",
    "node-forge": "JS crypto library (RSA)",
    "jsonwebtoken": "JWT library (check RS256/ES256 usage)",
    "elliptic": "JS elliptic-curve library (quantum-vulnerable)",
    "node-rsa": "JS RSA library (quantum-vulnerable)",
    "jose": "JOSE/JWT library",
    "bcprov": "Bouncy Castle (Java) - has PQC support in recent versions",
    "bouncycastle": "Bouncy Castle - has PQC support in recent versions",
    "golang.org/x/crypto": "Go extended crypto (ssh, curve25519 ...)",
    "liboqs": "Open Quantum Safe - post-quantum library (good)",
    "oqs": "Open Quantum Safe - post-quantum library (good)",
}
