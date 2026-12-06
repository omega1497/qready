"""Policy engine: map qready findings to BSI TR-02102 (2026-01) recommendations.

Every rule in ``POLICIES`` is plain data. A rule matches a finding by algorithm name, free text
(algorithm + snippet + rule id + selected ``extra`` values), primitive, source, role (signature vs.
key exchange) and key size. The first matching rule wins, so specific rules come before generic ones.

Verdicts:
  recommended            - listed in TR-02102 without an end date before 2032 ("2032+")
  acceptable-until-2031  - recommended only until end of 2031 (classical-only key agreement, TLS 1.2)
  acceptable-until-2035  - classical signatures: expected to be recommended until end of 2035
  hybrid-required        - post-quantum scheme that TR-02102 recommends only in hybrid combination
  not-recommended        - not recommended (too short, broken, deprecated, or explicitly advised against)
  unknown                - not covered by TR-02102 or not enough information for an assessment

``verified`` is True when the rule was checked against the primary BSI documents
(TR-02102-1/-2/-4 version 2026-01, BSI note on Classic McEliece of 29 Sep 2026); False when it rests on
secondary sources or on a judgement the BSI documents do not state explicitly.
Page numbers ("S.") refer to the printed page numbers of the German PDFs.
This is an automated technical assessment, not a certification and not legal advice.
"""
from __future__ import annotations

import datetime as dt
import re
from collections import Counter, OrderedDict
from typing import Any, Iterable

VERDICTS = ("not-recommended", "hybrid-required", "acceptable-until-2031", "acceptable-until-2035",
            "recommended", "unknown")

VERDICT_DEADLINE = {"acceptable-until-2031": "2031-12-31", "acceptable-until-2035": "2035-12-31"}

VERDICT_LABEL_DE = {
    "recommended": "Empfohlen",
    "acceptable-until-2031": "Empfohlen bis Ende 2031 (danach nur hybrid)",
    "acceptable-until-2035": "Empfohlen bis voraussichtlich Ende 2035",
    "hybrid-required": "Nur hybrid empfohlen",
    "not-recommended": "Nicht empfohlen",
    "unknown": "Nicht bewertet / nicht in TR-02102",
}
VERDICT_LABEL_EN = {
    "recommended": "Recommended",
    "acceptable-until-2031": "Recommended until end of 2031 (then hybrid only)",
    "acceptable-until-2035": "Recommended until (expected) end of 2035",
    "hybrid-required": "Recommended in hybrid mode only",
    "not-recommended": "Not recommended",
    "unknown": "Not assessed / not in TR-02102",
}

TR1 = "BSI TR-02102-1 (2026-01)"
TR2 = "BSI TR-02102-2 (2026-01)"
TR4 = "BSI TR-02102-4 (2026-01)"
MCE_NOTE = "BSI: Notes on recent developments concerning Classic McEliece (29.09.2026)"

POLICY_META = {
    "bsi": {
        "title": "BSI TR-02102 (Version 2026-01)",
        "documents": [
            {"id": "TR-02102-1", "version": "2026-01", "date": "2026-01-23",
             "url": "https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/"
                    "TR02102/BSI-TR-02102.pdf?__blob=publicationFile"},
            {"id": "TR-02102-2", "version": "2026-01", "date": "2026-01-27",
             "url": "https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/"
                    "TR02102/BSI-TR-02102-2.pdf?__blob=publicationFile"},
            {"id": "TR-02102-4", "version": "2026-01", "date": "2026-01-27",
             "url": "https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/"
                    "TR02102/BSI-TR-02102-4.pdf?__blob=publicationFile"},
            {"id": "BSI Classic McEliece note", "version": "2026-09-29", "date": "2026-09-29",
             "url": "https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf"
                    "?__blob=publicationFile&v=2"},
        ],
    }
}

# Signature-ish context in code/config snippets.
_SIG_HINT = r"\b(RS|PS|ES)(256|384|512)\b|ssh-rsa|rsa-sha2|\bsign|signature|host ?key|with(RSA|ECDSA)|ecdsa-sha2"


def _rule(id, verdict, reference, verified, note_de, note_en, deadline=None, **match):
    return {"id": id, "match": match, "verdict": verdict, "reference": reference, "verified": verified,
            "note_de": note_de, "note_en": note_en,
            "deadline": deadline if deadline is not None else VERDICT_DEADLINE.get(verdict)}


# ------------------------------------------------------------------------------------------------
# BSI TR-02102 rule table. Order matters: first match wins.
# ------------------------------------------------------------------------------------------------
BSI_RULES: list[dict] = [
    # ---------- no assessment possible ----------
    _rule("na", "unknown", "-", True,
          "Kein Algorithmus ermittelt (Verbindung fehlgeschlagen oder abgefangen).",
          "No algorithm determined (connection failed or intercepted).",
          algorithm=r"^n/a"),
    _rule("dependency", "unknown", "-", True,
          "Bibliothek/Abhängigkeit: keine Algorithmusbewertung möglich; Nutzung im Code prüfen.",
          "Library/dependency: no algorithm-level assessment possible; check how it is used.",
          algorithm=r"^library:", ),

    # ---------- protocol versions ----------
    _rule("tls13", "recommended", TR2 + ", Kap. 3.2, Tab. 2 (S. 6)", True,
          "TLS 1.3 empfohlen (Verwendung bis 2032+), sollte bevorzugt werden.",
          "TLS 1.3 recommended (2032+); should be preferred.",
          algorithm=r"^TLS\s*v?1\.3$"),
    _rule("tls12", "acceptable-until-2031", TR2 + ", Kap. 3.2, Tab. 2 (S. 6)", True,
          "TLS 1.2 nur noch bis Ende 2031 empfohlen, da für TLS 1.2 keine quantensichere Schlüsseleinigung "
          "standardisiert wird. Auf TLS 1.3 umstellen.",
          "TLS 1.2 recommended only until end of 2031 (no PQ key agreement will be standardised for it). "
          "Move to TLS 1.3.",
          algorithm=r"^TLS\s*v?1\.2$"),
    _rule("tls-legacy", "not-recommended", TR2 + ", Kap. 3.2 (S. 6)", True,
          "SSL v2/v3, TLS 1.0 und TLS 1.1 werden nicht empfohlen. Deaktivieren.",
          "SSL v2/v3, TLS 1.0 and TLS 1.1 are not recommended. Disable them.",
          algorithm=r"^(SSL\s*v?[23]|TLS\s*v?1(\.[01])?)$"),
    _rule("ssh1", "not-recommended", TR4 + ", Kap. 3.2 (S. 7)", True,
          "SSH-1 wird wegen kryptographischer Schwächen nicht empfohlen.",
          "SSH-1 is not recommended (cryptographic weaknesses).",
          algorithm=r"^SSH-?1(\.\d+)?$"),
    _rule("ssh2", "recommended", TR4 + ", Kap. 3.2 (S. 7)", True,
          "SSH-2 wird empfohlen.", "SSH-2 is recommended.",
          algorithm=r"^SSH-?2(\.0)?$"),

    # ---------- certificate signature hash ----------
    _rule("cert-sig-weak-hash", "not-recommended", TR1 + ", Kap. 4, Tab. 4.1 und Bem. 4.2 (S. 51)", True,
          "Zertifikat mit MD5/SHA-1 signiert. SHA-1 soll nie als sichere Hashfunktion verwendet werden; "
          "MD5 erfüllt die Mindest-Hashlänge nicht. Neu ausstellen (SHA-256+).",
          "Certificate signed with MD5/SHA-1. Not acceptable; reissue with SHA-256 or stronger.",
          extra={"signature_hash": r"^(md5|sha1)$"}),

    # ---------- post-quantum KEMs ----------
    _rule("kyber-draft", "not-recommended", TR1 + ", Kap. 2.4.3, Tab. 2.7 (S. 41)", True,
          "Kyber/X25519Kyber768Draft00 ist ein Vorstandard (nicht FIPS 203). TR-02102-1 empfiehlt nur "
          "ML-KEM-768/-1024 nach FIPS 203. Auf ML-KEM-Hybrid umstellen.",
          "Kyber / X25519Kyber768Draft00 is a pre-standard draft, not FIPS 203 ML-KEM. Migrate to hybrid "
          "ML-KEM-768/1024.",
          algorithm=r"kyber|ml-?kem|mlkem|\\bkem\\b|hybrid", text=r"kyber"),
    _rule("mlkem-512", "not-recommended", TR1 + ", Kap. 2.4.3, Tab. 2.7 (S. 41)", True,
          "ML-KEM-512 (NIST-Kategorie 1) ist nicht empfohlen; nur ML-KEM-768 und ML-KEM-1024.",
          "ML-KEM-512 (NIST category 1) is not recommended; only ML-KEM-768 and ML-KEM-1024.",
          algorithm=r"kyber|ml-?kem|mlkem|\\bkem\\b|hybrid", text=r"ml-?kem-?512"),
    _rule("mlkem-hybrid-bsi-curve", "recommended",
          TR1 + ", Kap. 2.1/2.2, Tab. 2.7 (S. 30-32, 41); " + TR2 + ", Tab. 10 Hinweis (S. 13); "
          + TR4 + ", Tab. 2 Hinweis (S. 8)", True,
          "Hybride Schlüsseleinigung mit ML-KEM-768/1024 und NIST-Kurve entspricht TR-02102-1. Das BSI "
          "beabsichtigt, SecP256r1MLKEM768/SecP384r1MLKEM1024 (TLS) bzw. mlkem768nistp256-sha256/"
          "mlkem1024nistp384-sha384 (SSH) nach RFC-Verabschiedung in TR-02102-2/-4 aufzunehmen.",
          "Hybrid ML-KEM-768/1024 with a NIST curve matches TR-02102-1. BSI intends to list "
          "SecP256r1MLKEM768/SecP384r1MLKEM1024 (TLS) and mlkem768nistp256-sha256/mlkem1024nistp384-sha384 "
          "(SSH) in TR-02102-2/-4 once the RFCs are published.",
          algorithm=r"kyber|ml-?kem|mlkem|\\bkem\\b|hybrid",
          text=r"secp256r1mlkem768|secp384r1mlkem1024|mlkem768nistp256|mlkem1024nistp384"),
    _rule("mlkem-hybrid-x25519", "recommended",
          TR1 + ", Kap. 2.2, Tab. 2.7 (S. 31-32, 41); " + TR2 + ", Tab. 10 (S. 13)", False,
          "Hybrid mit ML-KEM-768 (empfohlen) und X25519. X25519 steht nicht auf den BSI-Kurvenlisten; "
          "TR-02102-2/-4 nennen X25519MLKEM768/mlkem768x25519-sha256 nicht. Für BSI-Konformität zusätzlich "
          "SecP256r1MLKEM768/SecP384r1MLKEM1024 (TLS) bzw. mlkem768nistp256-sha256 (SSH) anbieten.",
          "Hybrid of ML-KEM-768 (recommended) with X25519. X25519 is not on the BSI curve lists and "
          "TR-02102-2/-4 do not name X25519MLKEM768/mlkem768x25519-sha256. For BSI alignment also offer "
          "SecP256r1MLKEM768/SecP384r1MLKEM1024 (TLS) or mlkem768nistp256-sha256 (SSH).",
          algorithm=r"kyber|ml-?kem|mlkem|\\bkem\\b|hybrid", text=r"x25519mlkem768|mlkem768x25519"),
    _rule("sntrup", "unknown", TR4 + ", Kap. 3.3, Tab. 2 (S. 8)", True,
          "sntrup761x25519 ist weder in TR-02102-1 noch in TR-02102-4 gelistet. Zusätzlich hybride "
          "ML-KEM-Schlüsseleinigung anbieten.",
          "sntrup761x25519 is not listed in TR-02102-1 or TR-02102-4. Also offer hybrid ML-KEM key exchange.",
          deadline="2031-12-31", algorithm=r"sntrup|\bkem\b|hybrid", text=r"sntrup"),
    _rule("mlkem-hybrid", "recommended", TR1 + ", Kap. 2.1/2.2, Tab. 2.7 (S. 30-32, 41)", True,
          "Hybride ML-KEM-Schlüsseleinigung: entspricht der Empfehlung von TR-02102-1. Parametersatz "
          "(ML-KEM-768/1024) und klassische Komponente prüfen.",
          "Hybrid ML-KEM key exchange matches TR-02102-1. Verify the parameter set (ML-KEM-768/1024) and the "
          "classical component.",
          algorithm=r"ml-?kem.*hybrid|hybrid.*ml-?kem"),
    _rule("mlkem-standalone", "hybrid-required", TR1 + ", Kap. 2.1, 2.2, 2.4.3, Tab. 2.7 (S. 30-32, 41)", True,
          "ML-KEM-768/1024 ist geeignet, wird aber nur hybrid (mit ECDH/DH und KDF nach Tab. 2.1) empfohlen. "
          "Sicherstellen, dass ML-KEM nicht allein eingesetzt wird.",
          "ML-KEM-768/1024 is suitable but recommended only in hybrid mode (with ECDH/DH and a Tab. 2.1 KDF). "
          "Make sure it is not used alone.",
          algorithm=r"ml-?kem|mlkem"),
    _rule("frodo-small", "not-recommended", TR1 + ", Kap. 2.4.1, Tab. 2.5 (S. 41)", True,
          "FrodoKEM-640 ist nicht empfohlen; nur FrodoKEM-976 und FrodoKEM-1344.",
          "FrodoKEM-640 is not recommended; only FrodoKEM-976 and -1344.",
          algorithm=r"frodo", text=r"frodo-?kem-?640"),
    _rule("frodo", "hybrid-required", TR1 + ", Kap. 2.4.1, Tab. 2.5 (S. 40-41)", True,
          "FrodoKEM-976/-1344 empfohlen, nur hybrid mit einem klassischen Verfahren.",
          "FrodoKEM-976/-1344 recommended, in hybrid mode only.",
          algorithm=r"frodo"),
    _rule("mceliece", "not-recommended", MCE_NOTE + "; " + TR1 + ", Kap. 2.4.2, Tab. 2.6 (S. 41)", True,
          "Classic McEliece steht zwar noch in TR-02102-1 (nur hybrid), das BSI rät seit 01.10.2026 aber von "
          "der Nutzung in Neuentwicklungen ab (Kryptoanalyse-Fortschritte). ML-KEM oder FrodoKEM verwenden.",
          "Classic McEliece is still in TR-02102-1 (hybrid only), but since 1 Oct 2026 BSI advises against it "
          "for new developments. Use ML-KEM or FrodoKEM.",
          algorithm=r"mceliece"),
    _rule("hqc", "unknown", TR1 + ", Kap. 2.4.4 (S. 42)", True,
          "HQC soll nach Veröffentlichung des Standards (Kategorien 3 und 5) aufgenommen werden; derzeit "
          "noch keine Empfehlung.",
          "BSI intends to add HQC (categories 3 and 5) once the standard is published; not yet recommended.",
          algorithm=r"\bhqc"),

    # ---------- post-quantum signatures ----------
    _rule("dilithium-draft", "not-recommended", TR1 + ", Kap. 5.3.4.2, Tab. 5.7 (S. 60)", True,
          "Dilithium ist ein Vorstandard; empfohlen ist ML-DSA nach FIPS 204 (hybrid).",
          "Dilithium is a pre-standard version; use FIPS 204 ML-DSA (hybrid).",
          algorithm=r"dilithium"),
    _rule("mldsa-44", "not-recommended", TR1 + ", Kap. 5.3.4.2, Tab. 5.7 (S. 60)", True,
          "ML-DSA-44 ist nicht empfohlen; nur ML-DSA-65 und ML-DSA-87.",
          "ML-DSA-44 is not recommended; only ML-DSA-65 and ML-DSA-87.",
          algorithm=r"ml-?dsa|mldsa", text=r"ml-?dsa-?44"),
    _rule("mldsa", "hybrid-required", TR1 + ", Kap. 5.3.4, 5.3.4.2, Tab. 5.7 (S. 59-60)", True,
          "ML-DSA-65/-87 („hedged“) empfohlen, aber grundsätzlich nur in Kombination mit einem klassischen "
          "Signaturverfahren (z. B. Konkatenation).",
          "ML-DSA-65/-87 (hedged) recommended, but in principle only combined with a classical signature.",
          algorithm=r"ml-?dsa|mldsa"),
    _rule("sphincs-draft", "not-recommended", TR1 + ", Kap. 5.3.4.1, Tab. 5.6, Bem. 5.11 (S. 59-60)", True,
          "SPHINCS+ ist der Vorstandard von SLH-DSA; empfohlen ist SLH-DSA nach FIPS 205.",
          "SPHINCS+ is the pre-standard of SLH-DSA; use FIPS 205 SLH-DSA.",
          algorithm=r"sphincs|slh-?dsa", text=r"sphincs"),
    _rule("slhdsa-128", "not-recommended", TR1 + ", Kap. 5.3.4.1, Tab. 5.6 (S. 59)", True,
          "SLH-DSA-*-128 ist nicht empfohlen; nur Parametersätze der Kategorien 3 und 5 (192/256).",
          "SLH-DSA-*-128 is not recommended; only category 3 and 5 parameter sets (192/256).",
          algorithm=r"slh-?dsa", text=r"slh-?dsa-?(sha2|shake)-?128"),
    _rule("slhdsa", "recommended", TR1 + ", Kap. 5.3.4, 5.3.4.1, Tab. 5.6 (S. 59)", True,
          "SLH-DSA (hedged, 192/256) empfohlen; hashbasierte Verfahren dürfen auch allein (nicht hybrid) "
          "eingesetzt werden.",
          "SLH-DSA (hedged, 192/256) recommended; hash-based signatures may be used alone (non-hybrid).",
          algorithm=r"slh-?dsa"),
    _rule("stateful-hbs", "recommended", TR1 + ", Kap. 5.3.4.3, Tab. 5.8 (S. 60)", True,
          "LMS/HSS bzw. XMSS/XMSS^MT empfohlen, nur bei sicherer, fehlerfreier Zustandsverwaltung "
          "(z. B. Firmware-Signaturen).",
          "LMS/HSS and XMSS/XMSS^MT recommended only where state management is safe (e.g. firmware signing).",
          algorithm=r"^(LMS|HSS|XMSS)"),
    _rule("pq-hostkey", "unknown", TR4 + ", Kap. 3.6, Tab. 5 (S. 9-10)", True,
          "Post-Quanten-Hostkey: in TR-02102-4 noch nicht gelistet.",
          "Post-quantum SSH host key: not yet listed in TR-02102-4.",
          algorithm=r"^PQ host key"),

    # ---------- hashes / MACs ----------
    _rule("hmac-sha1", "not-recommended", TR1 + ", Bem. 4.2 (S. 51); " + TR4 + ", Änderungshistorie 2020-01",
          True,
          "HMAC-SHA-1 ist abgekündigt; empfohlen sind hmac-sha2-256/512.",
          "HMAC-SHA-1 has been withdrawn; use hmac-sha2-256/512.",
          algorithm=r"hmac", text=r"hmac-?sha-?1\b|hmac-sha1|hmacsha1"),
    _rule("hmac-md5", "not-recommended", TR1 + ", Kap. 5.2, Tab. 5.1 (S. 54)", True,
          "HMAC-MD5 ist nicht empfohlen (nur HMAC mit Hashfunktionen aus Tab. 4.1).",
          "HMAC-MD5 is not recommended (HMAC only with Tab. 4.1 hashes).",
          algorithm=r"hmac", text=r"hmac-?md5"),
    _rule("hmac-sha2", "recommended", TR1 + ", Kap. 5.2, Tab. 5.1/5.2 (S. 54-55); " + TR4 + ", Tab. 4 (S. 9)",
          True,
          "HMAC mit SHA-2 empfohlen (Schlüssel ≥ 128 Bit, Tag ≥ 128 Bit).",
          "HMAC with SHA-2 recommended (key >= 128 bit, tag >= 128 bit).",
          algorithm=r"hmac", text=r"hmac-sha2-(256|512)"),
    _rule("md5", "not-recommended", TR1 + ", Kap. 1.1 (S. 20) und Kap. 4, Tab. 4.1 (S. 51)", True,
          "MD5 (128 Bit) erfüllt die Mindest-Hashlänge von 240 Bit nicht und ist nicht empfohlen. "
          "SHA-256/SHA-3 verwenden.",
          "MD5 (128-bit) is below the 240-bit minimum digest length and not recommended. Use SHA-256/SHA-3.",
          algorithm=r"^MD5\b"),
    _rule("sha1", "not-recommended", TR1 + ", Kap. 4, Tab. 4.1 und Bem. 4.2 (S. 51)", True,
          "SHA-1 soll niemals als sichere kryptographische Hashfunktion verwendet werden.",
          "SHA-1 must never be used as a secure cryptographic hash function.",
          algorithm=r"^SHA-?1\b"),
    _rule("sha224", "not-recommended", TR1 + ", Kap. 1.1 (S. 20) und Kap. 4, Tab. 4.1 (S. 51)", True,
          "SHA-224 unterschreitet die Mindest-Hashlänge von 240 Bit.",
          "SHA-224 is below the 240-bit minimum digest length.",
          algorithm=r"^SHA-?224$|^SHA3-224$"),
    _rule("sha2-sha3", "recommended", TR1 + ", Kap. 4, Tab. 4.1 (S. 51)", True,
          "SHA-256, SHA-512/256, SHA-384, SHA-512 und SHA3-256/384/512 empfohlen (für langfristigen Schutz "
          "≥ 384 Bit ratsam).",
          "SHA-256, SHA-512/256, SHA-384, SHA-512 and SHA3-256/384/512 recommended.",
          algorithm=r"^SHA-?(256|384|512(/256)?)$|^SHA3-(256|384|512)$"),

    # ---------- symmetric ciphers ----------
    _rule("cipher-none", "not-recommended", TR4 + ", Kap. 3.4, Tab. 3 (S. 9)", True,
          "Unverschlüsselter SSH-Transport.", "Unencrypted SSH transport.",
          algorithm=r"^none$"),
    _rule("rc4", "not-recommended", TR1 + ", Kap. 3.2 (S. 47)", True,
          "RC4 ist gebrochen; TR-02102-1 empfiehlt keine dedizierten Stromchiffren. AES-GCM verwenden.",
          "RC4 is broken; TR-02102-1 recommends no dedicated stream ciphers. Use AES-GCM.",
          algorithm=r"rc4|arc4|arcfour"),
    _rule("small-block", "not-recommended", TR1 + ", Kap. 1.1 (S. 20) und Kap. 3.1, Tab. 3.1 (S. 43-44)", True,
          "64-Bit-Blockchiffre (DES/3DES/Blowfish/CAST/IDEA): Blockbreite < 128 Bit, nicht empfohlen. "
          "Auf AES-GCM umstellen.",
          "64-bit block cipher (DES/3DES/Blowfish/CAST/IDEA): block size < 128 bit, not recommended. Use AES-GCM.",
          algorithm=r"(^|[^a-z])(3?des|tripledes|desede|blowfish|cast128|idea)"),
    _rule("aes-ecb", "not-recommended", TR1 + ", Kap. 3.1.1, Tab. 3.2 (S. 44-45)", True,
          "ECB-Modus ist nicht empfohlen (gleiche Klartextblöcke ergeben gleiche Chiffrate). GCM/CCM verwenden.",
          "ECB mode is not recommended. Use GCM/CCM.",
          algorithm=r"ecb"),
    _rule("ssh-aes-cbc", "not-recommended", TR4 + ", Kap. 3.4, Tab. 3 (S. 9)", True,
          "Für SSH empfiehlt TR-02102-4 nur AES-GCM und AES-CTR; CBC-Modi nicht.",
          "For SSH, TR-02102-4 recommends only AES-GCM and AES-CTR, not CBC.",
          source=["ssh"], algorithm=r"cbc"),
    _rule("chacha20", "unknown", TR1 + ", Kap. 3.1/3.2 (S. 43-47)", True,
          "ChaCha20(-Poly1305) ist in TR-02102 nicht gelistet (keine Empfehlung, keine Abkündigung). "
          "Für Konformität AES-GCM verwenden.",
          "ChaCha20(-Poly1305) is not listed in TR-02102. For conformity use AES-GCM.",
          algorithm=r"chacha"),
    _rule("aes128", "recommended", TR1 + ", Kap. 3, 3.1, Tab. 3.1 (S. 43-44)", True,
          "AES-128 empfohlen. Bei hohem oder langfristigem Schutzbedarf AES-256 ratsam (Grover).",
          "AES-128 recommended. For high or long-term protection needs AES-256 is advisable (Grover).",
          algorithm=r"^AES-?128"),
    _rule("aes", "recommended", TR1 + ", Kap. 3.1, Tab. 3.1/3.2 (S. 44-45)", True,
          "AES-192/256 empfohlen (Betriebsart GCM, CCM, GCM-SIV, CTR oder CBC).",
          "AES-192/256 recommended (GCM, CCM, GCM-SIV, CTR or CBC mode).",
          algorithm=r"^AES"),

    # ---------- RSA ----------
    _rule("rsa-ssh-sha1", "not-recommended", TR4 + ", Kap. 3.6, Tab. 5 (S. 9-10); " + TR1 + ", Bem. 4.2 (S. 51)",
          True,
          "ssh-rsa nutzt SHA-1-Signaturen und ist in TR-02102-4 nicht gelistet.",
          "ssh-rsa uses SHA-1 signatures and is not listed in TR-02102-4.",
          algorithm=r"^ssh-rsa"),
    _rule("rsa-short", "not-recommended", TR1 + ", Kap. 2.3.2, Tab. 1.2/2.2 (S. 20, 33); " + TR2
          + ", Tab. 14 (S. 15)", True,
          "RSA-Modulus < 3000 Bit erreicht das Sicherheitsniveau von 120 Bit nicht (seit 2023 mind. 3000 Bit). "
          "Neuen Schlüssel ≥ 3072 Bit erzeugen und Migration zu PQC/hybrid planen.",
          "RSA modulus < 3000 bit does not reach the 120-bit level (3000 bit required since 2023). Use >= 3072 "
          "bit and plan PQC/hybrid migration.",
          algorithm=r"^RSA", key_lt=3000),
    _rule("rsa-pkcs1v15", "not-recommended", TR1 + ", Kap. 1.5 (S. 24), Tab. 2.4/5.4 (S. 36, 57); " + TR2
          + ", Tab. 7/12 (S. 10, 14)", True,
          "RSA mit PKCS#1-v1.5-Padding (z. B. JWT RS256) wird für neue Systeme nicht empfohlen; in TLS nur "
          "bis 2025. RSA-PSS (PS256) bzw. OAEP verwenden.",
          "RSA with PKCS#1 v1.5 padding (e.g. JWT RS256) is not recommended for new systems; in TLS only "
          "until 2025. Use RSA-PSS (PS256) or OAEP.",
          algorithm=r"^RSA", text=r"\bRS(256|384|512)\b|pkcs1_?v1_?5|pkcs1v15|rsa_pkcs1_sha"),
    _rule("rsa-ssh-hostkey", "unknown", TR4 + ", Kap. 3.6, Tab. 5 (S. 9-10)", True,
          "RSA-Hostkeys (rsa-sha2-*) sind in TR-02102-4 nicht gelistet; empfohlen sind ecdsa-sha2-nistp*. "
          "Klassische Signatur, voraussichtlich bis Ende 2035.",
          "RSA host keys (rsa-sha2-*) are not listed in TR-02102-4 (ecdsa-sha2-nistp* is). Classical "
          "signature, expected until end of 2035.",
          deadline="2035-12-31", algorithm=r"^RSA", source=["ssh"]),
    _rule("rsa-signature", "acceptable-until-2035", TR1 + ", Kap. 2.1 (S. 31), 5.3.1, Tab. 5.4 (S. 57)", True,
          "RSA-Signatur (≥ 3000 Bit, PSS) voraussichtlich bis Ende 2035 empfohlen; danach nur hybrid mit "
          "ML-DSA/SLH-DSA. Quantensicheren Upgrade-Pfad planen.",
          "RSA signatures (>= 3000 bit, PSS) expected to be recommended until end of 2035, then hybrid only.",
          algorithm=r"^RSA", role=["signature"], min_key=3000),
    _rule("rsa-kex", "acceptable-until-2031", TR1 + ", Kap. 2.1 (S. 30), 2.3, Tab. 2.2 (S. 32-33)", True,
          "RSA-Verschlüsselung/Schlüsseltransport (≥ 3000 Bit, OAEP) allein nur bis Ende 2031 empfohlen, "
          "danach nur hybrid mit ML-KEM. Wird der Schlüssel nur für Signaturen genutzt: bis voraussichtlich 2035.",
          "RSA encryption/key transport (>= 3000 bit, OAEP) alone only until end of 2031, then hybrid only. "
          "If used only for signatures: expected until 2035.",
          algorithm=r"^RSA", min_key=3000),

    # ---------- DSA ----------
    _rule("dsa", "not-recommended", TR1 + ", Tab. 5.3 Fn. 1, Bem. 5.5 (S. 56, 58); " + TR4 + ", Tab. 5 (S. 9-10)",
          True,
          "DSA ist abgekündigt (FIPS 186-5) und wird nur noch bis Ende 2029 und nur mit p ≥ 3000 Bit "
          "empfohlen; ssh-dss (1024 Bit, SHA-1) ist nicht gelistet. Nicht neu einsetzen, ablösen.",
          "DSA is deprecated (FIPS 186-5), recommended only until end of 2029 and only with p >= 3000 bit; "
          "ssh-dss (1024 bit, SHA-1) is not listed. Replace it.",
          algorithm=r"^DSA|ssh-dss"),

    # ---------- elliptic curves ----------
    _rule("eddsa", "unknown", TR1 + ", Kap. 5.3, Tab. 5.3/5.5 (S. 56, 58); " + TR4 + ", Tab. 5 (S. 9-10)", True,
          "EdDSA (Ed25519/Ed448) ist in TR-02102 nicht gelistet; Nichtnennung bedeutet laut TR nicht "
          "Unsicherheit. Klassische, quantenanfällige Signatur (spätestens Ende 2035 nur noch hybrid).",
          "EdDSA (Ed25519/Ed448) is not listed in TR-02102 (not listed does not mean insecure). Classical, "
          "quantum-vulnerable signature (hybrid only after 2035).",
          deadline="2035-12-31", algorithm=r"eddsa|ed25519|ed448"),
    _rule("ecdh-tls-classical", "acceptable-until-2031", TR1 + ", Kap. 2.1 (S. 30); " + TR2
          + ", Kap. 3.1.3, Tab. 10 (S. 6, 13)", True,
          "Keine hybride PQ-Schlüsseleinigung angeboten: klassisches (EC)DHE allein nur bis Ende 2031 "
          "empfohlen (sehr hoher Schutzbedarf: bis Ende 2030 umstellen).",
          "No hybrid PQ key exchange offered: classical (EC)DHE alone recommended only until end of 2031 "
          "(very high protection needs: migrate by end of 2030).",
          algorithm=r"^ECDH.*classical"),
    _rule("ec-small", "not-recommended", TR1 + ", Tab. 1.2/2.2 (S. 20, 33), Kap. 5.3.3 (S. 58)", True,
          "EC-Verfahren mit Gruppenordnung < 250 Bit (z. B. P-224, P-192) sind nicht empfohlen.",
          "EC schemes with group order < 250 bit (e.g. P-224, P-192) are not recommended.",
          algorithm=r"^(EC|ECDSA|ECDH)", key_lt=250),
    _rule("ec-secp256k1", "unknown", TR1 + ", Tab. B.3 (S. 83); " + TR2 + ", Kap. 3.6.2 (S. 16)", True,
          "secp256k1 ist keine von BSI empfohlene Kurve (empfohlen: brainpool, ersatzweise secp256r1/384r1/521r1).",
          "secp256k1 is not a BSI-recommended curve (brainpool preferred; secp256r1/384r1/521r1 acceptable).",
          deadline="2031-12-31", algorithm=r"^(EC|ES256K)", text=r"secp256k1"),
    _rule("x25519", "unknown", TR1 + ", Tab. B.3 (S. 83); " + TR2 + ", Tab. 6/10 (S. 9-10, 13); " + TR4
          + ", Tab. 2 (S. 8)", True,
          "X25519/Curve25519 ist in TR-02102 nicht gelistet. Klassische Schlüsseleinigung allein ohnehin "
          "nur bis Ende 2031; hybride ML-KEM-Schlüsseleinigung einführen.",
          "X25519/Curve25519 is not listed in TR-02102. Classical-only key agreement is acceptable only until "
          "end of 2031 anyway; introduce hybrid ML-KEM.",
          deadline="2031-12-31", algorithm=r"^(ECDH|X25519|X448|curve25519)", text=r"x25519(?!mlkem)|curve25519|x448"),
    _rule("ecdsa-brainpool", "acceptable-until-2035", TR1 + ", Kap. 2.1 (S. 31), 5.3.3, Tab. 5.5 (S. 58), "
          "Tab. B.3 (S. 83); " + TR2 + ", Kap. 3.6.2 (S. 16)", True,
          "ECDSA mit Brainpool-Kurve (bevorzugte BSI-Kurve) voraussichtlich bis Ende 2035 empfohlen; danach "
          "nur hybrid.",
          "ECDSA on a brainpool curve (BSI-preferred) expected to be recommended until end of 2035, then hybrid.",
          algorithm=r"^(EC|ECDSA)", role=["signature"], text=r"brainpool"),
    _rule("ecdsa", "acceptable-until-2035", TR1 + ", Kap. 2.1 (S. 31), 5.3.3, Tab. 5.5 (S. 58); " + TR2
          + ", Kap. 3.6.2, Tab. 11/12 (S. 13-16); " + TR4 + ", Tab. 5 (S. 9-10)", True,
          "ECDSA (q ≥ 250 Bit) voraussichtlich bis Ende 2035 empfohlen; danach nur hybrid mit ML-DSA/SLH-DSA. "
          "NIST-Kurven sind zulässig, Brainpool-Kurven werden bevorzugt.",
          "ECDSA (q >= 250 bit) expected to be recommended until end of 2035, then hybrid only. NIST curves "
          "allowed, brainpool preferred.",
          algorithm=r"^(ECDSA|ECGDSA|ECKC?DSA|ES(256|384|512)\b)", min_key=250),
    _rule("ecdh", "acceptable-until-2031", TR1 + ", Kap. 2.1 (S. 30), 2.3.6, Tab. 2.2 (S. 33, 39-40)", True,
          "ECDH (q ≥ 250 Bit) allein nur bis Ende 2031 empfohlen, danach nur hybrid mit ML-KEM.",
          "ECDH (q >= 250 bit) alone recommended only until end of 2031, then hybrid with ML-KEM only.",
          algorithm=r"^(ECDH|ECIES)", min_key=250),
    _rule("ec-generic", "acceptable-until-2035", TR1 + ", Kap. 5.3.3, Tab. 5.5 (S. 58)", True,
          "EC-Schlüssel ≥ 250 Bit: als Signaturschlüssel voraussichtlich bis 2035, für Schlüsseleinigung "
          "allein nur bis 2031.",
          "EC key >= 250 bit: as a signature key expected until 2035, for key agreement alone only until 2031.",
          algorithm=r"^EC", min_key=250),

    # ---------- finite-field DH ----------
    _rule("dh-ssh-weak", "not-recommended", TR4 + ", Kap. 3.3, Tab. 2 (S. 8)", True,
          "SSH-Schlüsseleinigung mit SHA-1 bzw. Gruppe < 3000 Bit (group1/group14, group-exchange-sha1) ist "
          "nicht empfohlen.",
          "SSH key exchange with SHA-1 or a group < 3000 bit (group1/group14, group-exchange-sha1) is not "
          "recommended.",
          algorithm=r"^(DH|diffie-hellman|gss-)",
          text=r"diffie-hellman-group(1|14)-|diffie-hellman-group-exchange-sha1|gss-.*sha1"),
    _rule("dh-ssh-ok", "acceptable-until-2031", TR4 + ", Kap. 3.3, Tab. 2 (S. 8)", True,
          "In TR-02102-4 gelistete DH-Schlüsseleinigung (group15/16-sha512, group-exchange-sha256 mit "
          "p ≥ 3000 Bit), allein nur bis Ende 2031.",
          "DH key exchange listed in TR-02102-4 (group15/16-sha512, group-exchange-sha256 with p >= 3000 bit), "
          "alone only until end of 2031.",
          algorithm=r"^(DH|diffie-hellman)",
          text=r"diffie-hellman-group(15|16)-sha512|diffie-hellman-group-exchange-sha256"),
    _rule("ecdh-ssh-nist", "acceptable-until-2031", TR4 + ", Kap. 3.3, Tab. 2 (S. 8)", True,
          "ecdh-sha2-nistp256/384/521 in TR-02102-4 gelistet, allein nur bis Ende 2031.",
          "ecdh-sha2-nistp256/384/521 listed in TR-02102-4, alone only until end of 2031.",
          algorithm=r"^(ECDH|ecdh-sha2)", text=r"ecdh-sha2-nistp(256|384|521)"),
    _rule("dh-small-group", "not-recommended", TR1 + ", Bem. 2.12 (S. 37), Tab. 2.2 (S. 33); " + TR2
          + ", Tab. 6/10 (S. 9-13)", True,
          "DH-Gruppe < 3000 Bit (z. B. ffdhe2048, MODP-1536/2048) ist nicht empfohlen.",
          "DH group < 3000 bit (e.g. ffdhe2048, MODP-1536/2048) is not recommended.",
          algorithm=r"^(DH|DHE|FFDHE|diffie-hellman)",
          text=r"ffdhe2048|modp-?(768|1024|1536|2048)|diffie-hellman-group(2|5)\b"),
    _rule("dh-short", "not-recommended", TR1 + ", Kap. 2.3.5, Tab. 2.2 (S. 33, 39); " + TR2 + ", Tab. 14 (S. 15)",
          True,
          "DH-Modulus < 3000 Bit erreicht das Sicherheitsniveau nicht.",
          "DH modulus < 3000 bit does not reach the security level.",
          algorithm=r"^(DH|DHE|FFDHE|diffie-hellman)", key_lt=3000),
    _rule("dh-ssh-other", "unknown", TR4 + ", Kap. 3.3, Tab. 2 (S. 8)", True,
          "Diese SSH-DH-Methode (z. B. group17/18) ist in TR-02102-4 nicht gelistet. Klassisch, allein "
          "spätestens bis Ende 2031.",
          "This SSH DH method (e.g. group17/18) is not listed in TR-02102-4. Classical; alone at most until "
          "end of 2031.",
          deadline="2031-12-31", algorithm=r"^(DH|diffie-hellman)", text=r"diffie-hellman-group(17|18)"),
    _rule("dh", "acceptable-until-2031", TR1 + ", Kap. 2.1 (S. 30), 2.3.5, Tab. 2.2 (S. 33, 39); " + TR2
          + ", Tab. 6/10 (S. 9-13)", True,
          "DH (p ≥ 3000 Bit, z. B. ffdhe3072/4096) allein nur bis Ende 2031; DHE-Cipher-Suiten in TLS 1.2 nur "
          "bis 2029.",
          "DH (p >= 3000 bit, e.g. ffdhe3072/4096) alone only until end of 2031; DHE cipher suites in TLS 1.2 "
          "only until 2029.",
          algorithm=r"^(DH|DHE|FFDHE|diffie-hellman)", min_key=3000),
]

POLICIES: dict[str, list[dict]] = {"bsi": BSI_RULES}

FALLBACK = {"id": "no-rule", "verdict": "unknown", "reference": "-", "verified": False, "deadline": None,
            "note_de": "Keine passende Regel in TR-02102 gefunden; manuelle Prüfung erforderlich.",
            "note_en": "No matching TR-02102 rule; manual review required."}

# ------------------------------------------------------------------------------------------------
# Matching
# ------------------------------------------------------------------------------------------------
_RE_CACHE: dict[str, re.Pattern] = {}


def _re(p: str) -> re.Pattern:
    r = _RE_CACHE.get(p)
    if r is None:
        r = _RE_CACHE[p] = re.compile(p, re.IGNORECASE)
    return r


def _get(f: Any, name: str, default=None):
    if isinstance(f, dict):
        return f.get(name, default)
    return getattr(f, name, default)


_KEY_SIZE_PATTERNS = [
    r"(?:key_size|keysize|key_length|modulusLength|modulus_length|bits|nbits|keyLength)\s*[=:]\s*(\d{3,5})",
    r"GenerateKey\([^,()]+,\s*(\d{3,5})\)",
    r"RSA\.generate\(\s*(\d{3,5})",
    r"initialize\(\s*(\d{3,5})",
    r"\b(?:rsa|dh|dsa)[-_ ]?(\d{4})\b",
]
_CURVE_BITS = [
    (r"secp192r1|prime192v1|p-?192\b|nistp192", 192),
    (r"secp224r1|p-?224\b|nistp224", 224),
    (r"secp256r1|prime256v1|p-?256\b|nistp256|secp256k1", 256),
    (r"secp384r1|p-?384\b|nistp384", 384),
    (r"secp521r1|p-?521\b|nistp521", 521),
    (r"brainpoolp(\d{3})", None),
]


def _infer_key_size(algorithm: str, text: str) -> int | None:
    if re.match(r"^(EC|ECDSA|ECDH|ES\d)", algorithm, re.I):
        for pat, bits in _CURVE_BITS:
            m = _re(pat).search(text)
            if m:
                return bits if bits is not None else int(m.group(1))
        return None
    if re.match(r"^(RSA|DSA|DH|DHE|FFDHE)", algorithm, re.I):
        m = _re(r"ffdhe(\d{4})").search(text)
        if m:
            return int(m.group(1))
        for pat in _KEY_SIZE_PATTERNS:
            m = _re(pat).search(text)
            if m:
                return int(m.group(1))
    return None


def _role(f: Any, text: str) -> str:
    prim = (_get(f, "primitive") or "").lower()
    src = (_get(f, "source") or "").lower()
    extra = _get(f, "extra") or {}
    if prim == "signature" or src == "certificate" or (src == "tls" and "subject" in extra):
        return "signature"
    if _re(_SIG_HINT).search(text):
        return "signature"
    if prim in ("key-agree", "kem"):
        return "kex"
    return prim or "unknown"


def _haystack(f: Any) -> str:
    extra = _get(f, "extra") or {}
    parts = [_get(f, "algorithm") or "", _get(f, "snippet") or "", _get(f, "rule_id") or ""]
    for k in ("pq_algorithms", "kex", "group", "groups", "pq_group", "selected_group", "curve", "cipher"):
        v = extra.get(k)
        if isinstance(v, (list, tuple)):
            parts.append(" ".join(str(x) for x in v))
        elif v:
            parts.append(str(v))
    return " ".join(parts)


def _matches(rule: dict, f: Any, ctx: dict) -> bool:
    m = rule["match"]
    if "algorithm" in m and not _re(m["algorithm"]).search(ctx["algorithm"]):
        return False
    if "text" in m and not _re(m["text"]).search(ctx["text"]):
        return False
    if "not_text" in m and _re(m["not_text"]).search(ctx["text"]):
        return False
    if "primitive" in m and ctx["primitive"] not in m["primitive"]:
        return False
    if "source" in m and ctx["source"] not in m["source"]:
        return False
    if "role" in m and ctx["role"] not in m["role"]:
        return False
    ks = ctx["key_size"]
    if "key_lt" in m and not (ks is not None and ks < m["key_lt"]):
        return False
    if "key_ge" in m and not (ks is not None and ks >= m["key_ge"]):
        return False
    if "extra" in m:
        extra = _get(f, "extra") or {}
        for k, pat in m["extra"].items():
            if not _re(pat).search(str(extra.get(k, "") or "")):
                return False
    return True


def assess(f: Any, name: str = "bsi") -> dict:
    """Assess one finding (Finding or dict) against a policy; does not modify it."""
    rules = POLICIES[name]
    algorithm = (_get(f, "algorithm") or "").strip()
    text = _haystack(f)
    key_size = _get(f, "key_size")
    key_size_source = "finding" if key_size else None
    if not key_size:
        key_size = _infer_key_size(algorithm, text)
        key_size_source = "inferred" if key_size else None
    ctx = {"algorithm": algorithm, "text": text, "primitive": (_get(f, "primitive") or "").lower(),
           "source": (_get(f, "source") or "").lower(), "key_size": key_size}
    ctx["role"] = _role(f, text)
    rule = next((r for r in rules if _matches(r, f, ctx)), FALLBACK)
    note_de, note_en = rule["note_de"], rule["note_en"]
    min_key = rule.get("match", {}).get("min_key")
    if min_key and key_size is None:
        note_de += f" Schlüssellänge nicht ermittelt: Bewertung gilt nur bei ≥ {min_key} Bit."
        note_en += f" Key size unknown: assessment holds only for >= {min_key} bit."
    return {
        "algorithm": algorithm,
        "location": _get(f, "location") or "",
        "line": _get(f, "line"),
        "source": ctx["source"],
        "primitive": ctx["primitive"],
        "role": ctx["role"],
        "key_size": key_size,
        "key_size_source": key_size_source,
        "is_test": bool(_get(f, "is_test", False)),
        "policy": name,
        "rule": rule["id"],
        "verdict": rule["verdict"],
        "deadline": rule.get("deadline"),
        "reference": rule["reference"],
        "verified": rule["verified"],
        "note_de": note_de,
        "note_en": note_en,
    }


def apply_policy(findings: Iterable[Any], name: str = "bsi") -> list[dict]:
    """Return one assessment per finding. Only side effect: sets ``extra["policy"]`` on each finding."""
    if name not in POLICIES:
        raise ValueError(f"unknown policy {name!r}; available: {', '.join(sorted(POLICIES))}")
    out = []
    for i, f in enumerate(findings):
        a = assess(f, name)
        a["index"] = i
        extra = _get(f, "extra")
        if extra is None and isinstance(f, dict):
            extra = f["extra"] = {}
        if extra is not None:
            extra["policy"] = {k: a[k] for k in ("policy", "rule", "verdict", "deadline", "reference", "verified")}
        out.append(a)
    return out


def policy_summary(assessments: list[dict], today: dt.date | None = None) -> dict:
    """Counts per verdict, list of not-recommended items (grouped by algorithm) and the next deadline."""
    today = today or dt.date.today()
    counts = Counter(a["verdict"] for a in assessments)
    by_verdict = {v: counts.get(v, 0) for v in VERDICTS}
    nr: "OrderedDict[str, dict]" = OrderedDict()
    for a in assessments:
        if a["verdict"] != "not-recommended":
            continue
        g = nr.setdefault(a["algorithm"], {"algorithm": a["algorithm"], "count": 0, "locations": [],
                                            "reference": a["reference"], "rule": a["rule"],
                                            "note_de": a["note_de"], "note_en": a["note_en"],
                                            "test_only": True})
        g["count"] += 1
        loc = a["location"] + (f":{a['line']}" if a.get("line") else "")
        if loc not in g["locations"]:
            g["locations"].append(loc)
        g["test_only"] = g["test_only"] and a["is_test"]
    deadlines = sorted({a["deadline"] for a in assessments if a.get("deadline")
                        and a["deadline"] >= today.isoformat()})
    nxt = deadlines[0] if deadlines else None
    nxt_items = sorted({a["algorithm"] for a in assessments if nxt and a.get("deadline") == nxt})
    return {
        "policy": "bsi",
        "total": len(assessments),
        "counts": by_verdict,
        "not_recommended": list(nr.values()),
        "immediate_action": bool(nr),
        "next_deadline": nxt,
        "next_deadline_items": nxt_items,
        "deadlines": deadlines,
        "unverified": sum(1 for a in assessments if not a["verified"]),
    }


# ------------------------------------------------------------------------------------------------
# German Markdown section
# ------------------------------------------------------------------------------------------------
DISCLAIMER_DE = ("Hinweis: Dies ist eine automatisierte technische Bewertung auf Basis erkannter Fundstellen "
                 "und der BSI TR-02102 (Version 2026-01). Sie ist keine Zertifizierung, kein Konformitätsnachweis "
                 "und keine Rechtsberatung. Ergebnisse müssen fachlich geprüft werden; Einsatzkontext und "
                 "Schutzbedarf sind nicht berücksichtigt.")

_ORDER = {v: i for i, v in enumerate(VERDICTS)}


def _fmt_date(iso: str | None) -> str:
    if not iso:
        return "–"
    y, m, d = iso.split("-")
    return f"{d}.{m}.{y}"


def _esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def policy_markdown_de(summary: dict, assessments: list[dict], target: str, max_locations: int = 3,
                       plan: dict | None = None) -> str:
    """German Markdown section. With ``plan`` (fixplan.build_plan) the Maßnahmenplan is appended."""
    c = summary["counts"]
    lines = [
        "## BSI TR-02102 Bewertung",
        "",
        f"Ziel: `{_esc(target)}` · Grundlage: BSI TR-02102-1/-2/-4, Version 2026-01 · "
        f"{summary['total']} Fundstellen bewertet",
        "",
        "| Bewertung | Anzahl |", "|---|---|",
    ]
    for v in VERDICTS:
        lines.append(f"| {VERDICT_LABEL_DE[v]} | {c.get(v, 0)} |")
    lines.append("")
    if summary["immediate_action"]:
        lines.append(f"**Sofortiger Handlungsbedarf:** {c.get('not-recommended', 0)} Fundstellen mit nicht "
                     f"empfohlenen Verfahren ({len(summary['not_recommended'])} Algorithmen, siehe Tabelle).")
    if summary["next_deadline"]:
        items = ", ".join(summary["next_deadline_items"][:6])
        lines.append(f"**Nächste Frist:** {_fmt_date(summary['next_deadline'])} ({_esc(items)}).")
    lines += [
        "",
        "Fristen laut TR-02102-1 Kap. 2.1: klassische Schlüsseleinigung allein nur bis Ende 2031 "
        "(bei sehr hohem Schutzbedarf Umstellung bis Ende 2030), klassische Signaturen voraussichtlich "
        "bis Ende 2035; danach nur noch hybrid mit quantensicheren Verfahren.",
        "",
        "| Algorithmus | Fundstellen | Bewertung | Frist | Quelle |",
        "|---|---|---|---|---|",
    ]
    groups: "OrderedDict[tuple, dict]" = OrderedDict()
    for a in assessments:
        key = (a["algorithm"], a["verdict"], a["rule"])
        g = groups.setdefault(key, {"a": a, "locs": [], "n": 0, "tests": 0})
        g["n"] += 1
        g["tests"] += 1 if a["is_test"] else 0
        loc = a["location"] + (f":{a['line']}" if a.get("line") else "")
        if loc and loc not in g["locs"]:
            g["locs"].append(loc)
    rows = sorted(groups.values(), key=lambda g: (_ORDER.get(g["a"]["verdict"], 99), -g["n"], g["a"]["algorithm"]))
    for g in rows:
        a = g["a"]
        locs = ", ".join(f"`{_esc(x)}`" for x in g["locs"][:max_locations])
        more = len(g["locs"]) - max_locations
        loc_cell = f"{g['n']}× " + locs + (f" (+{more} weitere)" if more > 0 else "")
        if g["tests"] == g["n"]:
            loc_cell += " _(nur Testcode)_"
        frist = "sofort" if a["verdict"] == "not-recommended" else _fmt_date(a.get("deadline"))
        src = a["reference"] + ("" if a["verified"] else " _(nicht verifiziert)_")
        verdict = VERDICT_LABEL_DE[a["verdict"]] + ": " + a["note_de"]
        lines.append(f"| {_esc(a['algorithm'] or '?')} | {loc_cell} | {_esc(verdict)} | {frist} | {_esc(src)} |")
    if summary.get("unverified"):
        lines += ["", f"_{summary['unverified']} Bewertung(en) stützen sich auf Sekundärquellen oder eine "
                      "nicht ausdrücklich in der TR genannte Einordnung („nicht verifiziert“)._"]
    if plan is not None:
        from .fixplan import plan_markdown_de
        lines += ["", plan_markdown_de(plan, heading="###")]
    lines += ["", f"> {DISCLAIMER_DE}", ""]
    return "\n".join(lines)
