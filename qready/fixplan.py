"""Fix-aware findings (Phase 0): a German remediation plan ("Maßnahmenplan") for every finding.

Each finding is mapped by a small, data-driven rule table to
  tier          A = sicher automatisierbar (additive, reversible, version-gated config change; classical
                    fallback stays), B = Patch mit Prüfung, C = Planung/Beratung
  massnahme_de  concrete German action
  pruefung_de   how to verify the change (validator + proof of negotiation / re-scan)
  bsi_ref/frist reused from the BSI TR-02102 policy assessment (policy.assess)
  verantwortlich empty placeholder for the customer

This module only PLANS fixes. It never reads or writes the scanned files and never changes findings.
"""
from __future__ import annotations

import datetime as dt
import re
from collections import Counter, OrderedDict
from typing import Any, Callable, Iterable, Optional

from .textprep import strip_exclusions
from .policy import DISCLAIMER_DE, assess

TIERS = ("A", "B", "C")
TIER_LABEL_DE = {"A": "Sicher automatisierbar", "B": "Patch mit Prüfung", "C": "Planung/Beratung"}
TIER_EXPLAIN_DE = {
    "A": "Additive, umkehrbare Konfigurationsänderungen mit Versionsprüfung; der klassische Fallback bleibt "
         "erhalten. Geeignet für eine spätere automatische Umsetzung nach Validierung.",
    "B": "Updates, subtraktive Härtung oder Code-Änderungen mit Auswirkungen auf Gegenstellen oder gespeicherte "
         "Daten: vor der Umsetzung prüfen und testen.",
    "C": "Architektur-, Daten- oder PKI-Migration ohne direkten Austausch: planen, mit Herstellern und "
         "Dienstleistern abstimmen.",
}
PLAN_DISCLAIMER_DE = ("Der Maßnahmenplan ist an der BSI TR-02102 (Version 2026-01) ausgerichtet und wurde automatisch "
                      "aus den Fundstellen erzeugt. qready hat keine Dateien verändert. Maßnahmen, Fristen und "
                      "Zuständigkeiten sind fachlich zu prüfen und an Einsatzkontext und Schutzbedarf anzupassen.")

# ------------------------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------------------------
_RE_CACHE: dict = {}


def _re(p: str):
    r = _RE_CACHE.get(p)
    if r is None:
        r = _RE_CACHE[p] = re.compile(p, re.IGNORECASE)
    return r


def _get(f: Any, name: str, default=None):
    if isinstance(f, dict):
        return f.get(name, default)
    return getattr(f, name, default)


def _version_tuple(v: Optional[str]):
    if not v:
        return None
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(v))
    if not m:
        return None
    return tuple(int(x or 0) for x in m.groups())


def _ge(v: Optional[str], ref: tuple) -> Optional[bool]:
    t = _version_tuple(v)
    return None if t is None else t >= ref


def frist_de(verdict: str, deadline: Optional[str]) -> str:
    """Deadline text from the policy verdict (single source of truth: policy.assess)."""
    if verdict == "not-recommended":
        return "sofort"
    if verdict == "recommended":
        return "–"
    if deadline:
        return f"bis Ende {deadline[:4]}"
    return "–"


def frist_rank(frist: str) -> int:
    if frist == "sofort":
        return 0
    m = re.search(r"(\d{4})", frist)
    return int(m.group(1)) if m else 9999


# Directives in web server / proxy configs.
_GROUP_DIRECTIVE = (r"\b(ssl_ecdh_curve|ssl_conf_command\s+(groups|curves)|SSLOpenSSLConfCmd\s+(groups|curves)"
                    r"|ssl-default-bind-curves|curves)\b")
_CIPHER_DIRECTIVE = r"\b(ssl_ciphers|SSLCipherSuite|ssl-default-bind-ciphers|ciphers)\b"
_PROTO_DIRECTIVE = r"\b(ssl_protocols|SSLProtocol|ssl-min-ver|ssl-default-bind-options)\b"
_WEB_PATH = r"nginx|apache|httpd|haproxy|sites-(available|enabled)|conf\.d|lighttpd|caddy"
_WEAK_SUITE = r"[A-Z0-9_-]*(DES|RC4|NULL|EXPORT|MD5|anon)[A-Z0-9_-]*"

PQ_GROUPS = "?X25519MLKEM768/X25519:prime256v1"


def _server(f: Any) -> str:
    text = (_get(f, "snippet") or "") + " " + (_get(f, "location") or "")
    if _re(r"SSLOpenSSLConfCmd|SSLCipherSuite|SSLProtocol|apache|httpd").search(text):
        return "apache"
    if _re(r"haproxy|ssl-default-bind|\bbind\b").search(text):
        return "haproxy"
    return "nginx"


_SERVER = {
    "nginx": {"name": "nginx", "version": "nginx -V", "test": "nginx -t && systemctl reload nginx",
              "line": f"ssl_ecdh_curve {PQ_GROUPS};"},
    "apache": {"name": "Apache httpd", "version": "httpd -V bzw. apache2 -V und `openssl version`",
               "test": "apachectl configtest && systemctl reload apache2",
               "line": f"SSLOpenSSLConfCmd Groups {PQ_GROUPS}"},
    "haproxy": {"name": "HAProxy", "version": "haproxy -vv (Zeile „Running on OpenSSL version“)",
                "test": "haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy",
                "line": f"ssl-default-bind-curves {PQ_GROUPS}"},
}

_TLS_PROOF = ("Nachweis: `openssl s_client -connect HOST:443 -groups X25519MLKEM768` (Prüfrechner mit OpenSSL ≥ 3.5) "
              "baut die Verbindung auf und zeigt X25519MLKEM768 als ausgehandelte Gruppe; `-groups X25519` muss "
              "weiterhin funktionieren (klassischer Fallback). Danach `qready scan --tls HOST`.")
_SSH_PROOF = ("`sshd -t` vor dem Neuladen; eine bestehende Sitzung offen lassen. Nachweis: "
              "`ssh -vv HOST 2>&1 | grep 'kex: algorithm'` zeigt mlkem768x25519-sha256; danach `qready scan --ssh HOST`.")
_RESCAN = "qready erneut ausführen: die Fundstelle darf nicht mehr erscheinen."
_CODE_CHECK = "Unit- und Integrationstests, Interoperabilität mit allen Gegenstellen testen; " + _RESCAN

NIST_IR = ("NIST (Stand 30.12.2026): Kurven unter 384 Bit sind nach 2027 nicht mehr zugelassen, RSA ab 2048 Bit gilt nach 2028 "
           "als veraltet; nach 2032 sollen beide entfallen.")
NIST_NOTE = "RSA-Schlüssel zu vergrößern ist nur eine Zwischenlösung: " + NIST_IR
NIST_NOTE_ECC = "Auch ECC ist nur übergangsweise nutzbar: " + NIST_IR


# ------------------------------------------------------------------------------------------------
# Dynamic rule builders (version gates, values taken from the finding)
# ------------------------------------------------------------------------------------------------
def _tls_groups(f: Any, a: dict, ctx: dict) -> dict:
    s = _SERVER[_server(f)]
    ok = _ge(ctx.get("openssl"), (3, 5))
    old = ("Mit OpenSSL < 3.5 (z. B. Debian 12, Ubuntu 24.04) zuerst Betriebssystem bzw. OpenSSL aktualisieren "
           "(z. B. Debian 13) oder TLS an einem aktuellen Load Balancer/CDN terminieren; bis dahin keine PQ-Gruppen "
           "in die Konfiguration schreiben.")
    if ok is False:
        return {"tier": "B", "massnahme_de": f"Gruppenliste enthält nur klassische Verfahren. {old}",
                "voraussetzung_de": f"OpenSSL laut Angabe {ctx.get('openssl')} (< 3.5)",
                "pruefung_de": f"Nach dem Upgrade `{s['version']}` prüfen, dann wie Tier A umsetzen. " + _TLS_PROOF}
    action = (f"Gruppenliste enthält nur klassische Verfahren. Override entfernen (OpenSSL 3.5 bevorzugt "
              f"X25519MLKEM768 von selbst) oder setzen: `{s['line']}` – additiv, klassischer Fallback bleibt.")
    if ok is None:
        action += f" Nur wenn `{s['version']}` OpenSSL ≥ 3.5 zeigt. {old}"
    return {"tier": "A", "massnahme_de": action,
            "voraussetzung_de": "OpenSSL ≥ 3.5" + ("" if ok else f" (prüfen mit `{s['version']}`)"),
            "pruefung_de": f"`{s['test']}`. " + _TLS_PROOF}


def _sshd_kex(f: Any, a: dict, ctx: dict) -> dict:
    snippet = _get(f, "snippet") or ""
    m = re.search(r"KexAlgorithms\s*=?\s*(\S+)", snippet, re.I)
    current = [k for k in (m.group(1).split(",") if m else []) if k]
    keep = [k for k in current if k.lower() != "mlkem768x25519-sha256" and not k.startswith(("+", "-", "^"))]
    if "curve25519-sha256" not in keep:
        keep.insert(0, "curve25519-sha256")
    line = "KexAlgorithms " + ",".join(["mlkem768x25519-sha256"] + keep)
    ok = _ge(ctx.get("openssh"), (9, 9))
    if ok is False:
        return {"tier": "B",
                "massnahme_de": f"OpenSSH {ctx.get('openssh')} kennt mlkem768x25519-sha256 nicht: auf OpenSSH ≥ 9.9 "
                                "aktualisieren (Debian 12 liefert 9.2, Ubuntu 24.04 liefert 9.6; OpenSSH ≥ 10 nutzt "
                                f"das Verfahren standardmäßig), danach `{line}` setzen.",
                "voraussetzung_de": "OpenSSH ≥ 9.9", "pruefung_de": _SSH_PROOF}
    action = (f"`mlkem768x25519-sha256` an den Anfang von KexAlgorithms setzen, klassische Verfahren behalten: `{line}`. "
              "Das Entfernen veralteter Verfahren ist eine eigene Maßnahme (Tier B).")
    if ok is None:
        action += " Nur bei OpenSSH ≥ 9.9 (`ssh -V`), sonst zuerst aktualisieren (Debian 12: 9.2, Ubuntu 24.04: 9.6)."
    return {"tier": "A", "massnahme_de": action,
            "voraussetzung_de": "OpenSSH ≥ 9.9" + ("" if ok else " (prüfen mit `ssh -V`)"), "pruefung_de": _SSH_PROOF}


def _live_ssh_kex(f: Any, a: dict, ctx: dict) -> dict:
    banner = str((_get(f, "extra") or {}).get("banner") or "")
    m = re.search(r"OpenSSH_(\d+\.\d+)", banner)
    if m and _ge(m.group(1), (9, 9)):
        action = (f"Server meldet OpenSSH {m.group(1)}: mlkem768x25519-sha256 wird unterstützt, ist aber nicht aktiv. "
                  "In sshd_config KexAlgorithms um `mlkem768x25519-sha256` ergänzen (vorne, klassische Verfahren "
                  "behalten) oder die Einschränkung entfernen.")
    else:
        ver = f" (Server meldet OpenSSH {m.group(1)})" if m else ""
        action = (f"Keine hybride PQ-Schlüsseleinigung{ver}: auf OpenSSH ≥ 10 aktualisieren (Standard "
                  "mlkem768x25519-sha256) bzw. bei OpenSSH ≥ 9.9 `mlkem768x25519-sha256` in KexAlgorithms ergänzen. "
                  "Bei Appliances den Hersteller nach PQC-Unterstützung fragen.")
    return {"tier": "B", "massnahme_de": action, "pruefung_de": _SSH_PROOF}


def _weak_list_item(f: Any, a: dict, ctx: dict) -> dict:
    name = _get(f, "algorithm") or ""
    return {"tier": "B",
            "massnahme_de": f"`{name}` aus der Liste entfernen (subtraktive Härtung). Vorher prüfen, ob alte "
                            "Clients, Appliances oder Skripte das Verfahren noch benötigen (Logs/Peer-Inventar).",
            "pruefung_de": "`sshd -t`, Neuladen mit offener Sitzung, Anmeldung aller bekannten Gegenstellen testen; "
                           + _RESCAN}


def _web_weak_cipher(f: Any, a: dict, ctx: dict) -> dict:
    snippet = _get(f, "snippet") or ""
    enabled = strip_exclusions(snippet, True)  # "!RC4" already switches RC4 off and must stay
    suites = sorted({m.group(0) for m in _re(_WEAK_SUITE).finditer(enabled) if ":" not in m.group(0)})
    s = _SERVER[_server(f)]
    what = ", ".join(f"`{x}`" for x in suites[:4]) or f"Suiten mit {_get(f, 'algorithm')}"
    return {"tier": "B",
            "massnahme_de": f"Schwache Cipher-Suite(s) {what} aus der Cipher-Liste entfernen (subtraktiv: sehr alte "
                            "Clients verlieren den Zugang). Empfohlen: nur AEAD-Suiten (AES-GCM, ChaCha20-Poly1305).",
            "pruefung_de": f"`{s['test']}`; `openssl s_client -connect HOST:443 -cipher DES-CBC3-SHA -tls1_2` muss "
                           "fehlschlagen; " + _RESCAN}


def _code_hash(f: Any, a: dict, ctx: dict) -> dict:
    snippet = _get(f, "snippet") or ""
    loc = _get(f, "location") or ""
    name = _get(f, "algorithm") or "MD5/SHA-1"
    if _re(r"passw|passwd|pwd|kennwort").search(snippet + " " + loc):
        return {"tier": "C",
                "massnahme_de": f"Passwort-Hashing mit {name}: auf Argon2id (oder scrypt) umstellen; bestehende Hashes "
                                "beim nächsten erfolgreichen Login neu berechnen (Rehash), alte Hashes bis dahin "
                                "zusätzlich kapseln. Datenmigration und Übergangsphase planen.",
                "pruefung_de": "Login mit alten und neuen Konten testen; Anteil migrierter Hashes überwachen; " + _RESCAN}
    if loc.endswith(".py") or "hashlib" in snippet:
        return {"tier": "A",
                "massnahme_de": f"Prüfung erforderlich, wofür {name} dient. Nicht sicherheitsrelevant (Cache-Schlüssel, "
                                "Deduplizierung, ETag): `usedforsecurity=False` ergänzen, z. B. "
                                "`hashlib.md5(data, usedforsecurity=False)` (Python ≥ 3.9). Dient der Hash der "
                                "Integrität oder Authentizität: stattdessen Tier B – auf SHA-256/384 umstellen und "
                                "gespeicherte Hashwerte berücksichtigen.",
                "voraussetzung_de": "Python ≥ 3.9; Verwendungszweck nicht sicherheitsrelevant",
                "pruefung_de": "Tests ausführen; " + _RESCAN}
    return {"tier": "B",
            "massnahme_de": f"{name} für Integrität/Signaturen durch SHA-256 oder SHA-384 ersetzen (bei Signaturen z. B. "
                            "SHA256withRSA/ECDSA). Gespeicherte Prüfsummen und Signaturen sowie Gegenstellen prüfen "
                            "(Formatwechsel, Übergangsphase mit beiden Verfahren).",
            "pruefung_de": _CODE_CHECK}


def _asym_code(f: Any, a: dict, ctx: dict) -> dict:
    algo = _get(f, "algorithm") or ""
    role = a.get("role")
    ks = a.get("key_size")
    short = f" Aktuell {ks} Bit, unter der BSI-Empfehlung (≥ 3000 Bit)." if (
        ks and ks < 3000 and re.match(r"^(RSA|DSA|DH)", algo, re.I)) else ""
    if role == "signature":
        target = "ML-DSA-65 (FIPS 204), übergangsweise hybrid mit dem klassischen Verfahren"
    elif role in ("kex", "key-agree", "kem"):
        target = "hybride Schlüsseleinigung X25519 + ML-KEM-768 (FIPS 203) mit KDF und AEAD"
    else:
        target = ("für Signaturen ML-DSA-65 (FIPS 204), für Verschlüsselung/Schlüsseltransport hybride "
                  "Schlüsseleinigung X25519 + ML-KEM-768 (FIPS 203)")
    return {"tier": "C",
            "massnahme_de": f"{algo} im Anwendungscode: kein Drop-in-Austausch möglich. Ziel: {target}. Kryptografie "
                            f"hinter einer Schnittstelle kapseln (Krypto-Agilität), Protokoll und Gegenstellen "
                            f"abstimmen.{short} "
                            + (NIST_NOTE if re.match(r"^(RSA|DSA|DH)", algo, re.I) else NIST_NOTE_ECC),
            "pruefung_de": _CODE_CHECK}


def _cert(f: Any, a: dict, ctx: dict) -> dict:
    algo = _get(f, "algorithm") or ""
    ks = a.get("key_size") or _get(f, "key_size")
    extra = _get(f, "extra") or {}
    is_key = (_get(f, "source") or "") == "key-material"
    parts = [("Schlüsselmaterial" if is_key else "Zertifikat") + f" ({algo}): Austausch im Rahmen des "
             "Zertifikats-/PKI-Lebenszyklus planen. Öffentliche Zertifikate mit PQ-Signatur sind noch nicht "
             "verfügbar; bis dahin kurze Laufzeiten, automatisierte Erneuerung (ACME) und PQC-Fahrplan von CA, "
             "HSM- und Geräteherstellern einholen."]
    if ks and ks < 3000 and algo.upper().startswith("RSA"):
        parts.append(f"{ks} Bit liegt unter der BSI-Empfehlung (≥ 3000 Bit): beim nächsten Wechsel RSA ≥ 3072 Bit "
                     "oder ECDSA P-256/P-384 verwenden.")
    if extra.get("private"):
        parts.append("Privater Schlüssel liegt im Repository: entfernen, als kompromittiert behandeln und neu "
                     "ausstellen.")
    check = ("`openssl x509 -in DATEI -noout -text` bzw. `openssl pkey -in DATEI -noout -text` zeigt Schlüsseltyp und "
             "-länge; " + _RESCAN)
    return {"tier": "C", "massnahme_de": " ".join(parts), "pruefung_de": check}


def _hostkey(f: Any, a: dict, ctx: dict) -> dict:
    algo = (_get(f, "algorithm") or "").split(" (")[0]
    if _re(r"\bDSA\b|ssh-dss").search(algo + " " + (_get(f, "snippet") or "")):
        return {"tier": "B", "massnahme_de": "DSA-Hostschlüssel entfernen (veraltet, 1024 Bit/SHA-1); Ed25519 nutzen.",
                "pruefung_de": "`sshd -t`; Clients auf geänderte Hostschlüssel vorbereiten (known_hosts); " + _RESCAN}
    return {"tier": "C",
            "massnahme_de": f"SSH-Hostschlüssel ({algo}): klassische Signaturen laut BSI voraussichtlich bis Ende 2035 "
                            "zulässig; OpenSSH bietet noch keine standardisierten PQ-Hostschlüssel. Ed25519 bevorzugen, "
                            "RSA-Hostschlüssel ≥ 3072 Bit, Umstieg auf PQ-Signaturen einplanen.",
            "pruefung_de": "`ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub` zeigt Typ und Länge; " + _RESCAN}


# ------------------------------------------------------------------------------------------------
# Rule table: first match wins. Match keys (all optional, AND-combined, regexes case-insensitive):
#   source: set of finding sources   algorithm / text (snippet + rule_id) / path (location): regex
#   not_text: regex that must not match   primitive: set   status: set   cert: True for certificate findings
# A rule gives static tier/massnahme_de/pruefung_de or a "build" function for version-gated text.
# ------------------------------------------------------------------------------------------------
def _r(id: str, tier: Optional[str] = None, massnahme_de: str = "", pruefung_de: str = "",
       build: Optional[Callable] = None, **match) -> dict:
    return {"id": id, "tier": tier, "massnahme_de": massnahme_de, "pruefung_de": pruefung_de, "build": build,
            "match": match}


RULES = [
    # --- dependencies (report tables skip them; kept in JSON) ---
    _r("dependency", "B", "Bibliothek aktualisieren: aktuelle Version einsetzen und prüfen, ob sie ML-KEM/ML-DSA "
       "unterstützt; geänderte Standardalgorithmen in den Release Notes beachten.",
       "Tests ausführen, Lockfile/Abhängigkeiten prüfen; " + _RESCAN, source={"dependency"}),
    # --- certificates and keys (files and live TLS) ---
    _r("pki", build=_cert, cert=True),
    # --- live TLS endpoints ---
    _r("tls-unreachable", "C", "Messung nicht gültig (keine Verbindung oder TLS-Inspection erkannt): Erreichbarkeit "
       "klären und aus einem Netz ohne TLS-Inspection erneut messen.", "`qready scan --tls HOST` wiederholen.",
       source={"tls", "ssh"}, algorithm=r"^n/a"),
    _r("tls-legacy-version", "B", "Veraltete TLS-Version deaktivieren; nur TLS 1.2 und TLS 1.3 zulassen (TLS 1.3 ist "
       "Voraussetzung für hybride PQ-Schlüsseleinigung). Vorher alte Clients prüfen.",
       "`openssl s_client -connect HOST:443 -tls1_1` muss fehlschlagen; " + _RESCAN,
       source={"tls"}, algorithm=r"^(SSLv\d|TLSv1(\.[01])?)$"),
    _r("tls-12-only", "B", "TLS 1.3 aktivieren (Server, Load Balancer oder CDN); ohne TLS 1.3 ist keine hybride "
       "PQ-Schlüsseleinigung möglich.", "`openssl s_client -connect HOST:443 -tls1_3`; " + _RESCAN,
       source={"tls"}, algorithm=r"^TLSv1\.2$"),
    _r("tls-live-no-pq", "B", "Hybride PQ-Schlüsseleinigung (X25519MLKEM768) am TLS-Endpunkt aktivieren: Server "
       "(nginx/Apache/HAProxy mit OpenSSL ≥ 3.5), Load Balancer oder CDN konfigurieren bzw. aktualisieren; TLS 1.3 "
       "ist Voraussetzung. Bei Debian 12/Ubuntu 24.04 (OpenSSL 3.0) zuerst OS/OpenSSL aktualisieren oder TLS an "
       "einem aktuellen Reverse Proxy/CDN terminieren.", _TLS_PROOF,
       source={"tls"}, primitive={"key-agree", "kem"}),
    # --- live SSH ---
    _r("ssh-live-no-pq", build=_live_ssh_kex, source={"ssh"}, algorithm=r"classical SSH key exchange"),
    _r("ssh-live-weak", build=_weak_list_item, source={"ssh"}, text=r"ssh-weak-(kex|cipher|mac)"),
    _r("ssh-hostkey", build=_hostkey, source={"ssh"}, text=r"ssh-hostkey|hostkey:"),
    # --- sshd_config / ssh_config ---
    _r("sshd-kex-add-pq", build=_sshd_kex, source={"config"}, text=r"sshcfg-kex-no-pq"),
    _r("sshd-remove-weak", build=_weak_list_item, source={"config"}, text=r"sshcfg-weak-(kex|cipher|mac|hostkey)"),
    _r("sshd-hostkey", build=_hostkey, source={"config"}, text=r"sshcfg-keyfile"),
    # --- web server / proxy TLS configs ---
    _r("tls-config-old-version", "B", "Veraltete Protokollversionen aus der Konfiguration entfernen; TLS 1.2 und TLS 1.3 "
       "zulassen. Vorher alte Clients prüfen.", "Konfigurationstest des Servers; " + _RESCAN,
       source={"config"}, algorithm=r"^(SSLv\d|TLSv1(\.1)?)$"),
    _r("tls-config-groups", build=_tls_groups, source={"config"}, text=_GROUP_DIRECTIVE,
       not_text=r"mlkem|kyber"),
    _r("tls-config-weak-cipher", build=_web_weak_cipher, source={"config"}, text=_CIPHER_DIRECTIVE,
       status={"broken"}),
    _r("tls-config-ecdhe-suites", "B", "Cipher-Liste muss dafür nicht geändert werden: ECDHE-Suiten in TLS 1.2 bleiben "
       "laut BSI bis Ende 2031 zulässig. Quantensicher wird die Verbindung nur über TLS 1.3 mit hybrider Gruppe "
       "(siehe Maßnahme zur Gruppenliste); sicherstellen, dass TLS 1.3 aktiviert ist.",
       "`openssl s_client -connect HOST:443 -tls1_3`; " + _RESCAN,
       source={"config"}, text=_CIPHER_DIRECTIVE, algorithm=r"^(ECDH|DH|RSA)"),
    _r("tls-config-protocols", "B", "Veraltete Protokollversionen aus der Konfiguration entfernen; TLS 1.2 und TLS 1.3 "
       "zulassen.", "Konfigurationstest des Servers; " + _RESCAN, source={"config"}, text=_PROTO_DIRECTIVE),
    # --- code ---
    _r("weak-symmetric", "C", "Veraltete Verschlüsselung (DES/3DES/RC4/ECB) durch AES-256-GCM ersetzen (eindeutige "
       "Nonces, authentifizierte Verschlüsselung). Bereits verschlüsselte Daten müssen entschlüsselt und neu "
       "verschlüsselt werden; Datenformat und Gegenstellen abstimmen.", _CODE_CHECK,
       source={"code"}, algorithm=r"DES|RC4|ECB|Blowfish|RC2"),
    _r("weak-hash", build=_code_hash, source={"code"}, algorithm=r"^(MD5|SHA-?1|MD4)\b"),
    _r("jwt-classical", "C", "JWT mit klassischer Signatur (RS256/ES256/PS256): Umstieg auf ML-DSA (AKP-Schlüssel nach "
       "RFC 9964) koordiniert planen – alle ausstellenden und prüfenden Dienste müssen das Verfahren gleichzeitig "
       "unterstützen; Algorithmus konfigurierbar halten (kein fester `alg`). " + NIST_IR,
       "Tests mit allen Token-Prüfern; " + _RESCAN,
       source={"code"}, text=r"\b(RS|ES|PS)(256|384|512)\b|\bjwt\b"),
    _r("asymmetric-code", build=_asym_code, source={"code"},
       algorithm=r"^(RSA|ECDSA|ECDH|ECC|EC\b|DH|DSA|EdDSA|Ed25519|X25519|ElGamal)"),
    # --- other configs: weak algorithms enabled explicitly ---
    _r("config-weak", "B", "Veraltetes Verfahren in der Konfiguration deaktivieren bzw. durch ein empfohlenes "
       "ersetzen; vorher Gegenstellen prüfen.", "Konfigurationstest des Dienstes; " + _RESCAN,
       source={"config"}, status={"broken"}),
]

FALLBACK = _r("generic", "C", "Fundstelle fachlich prüfen und Migration auf ein von der BSI TR-02102 empfohlenes "
              "bzw. quantensicheres Verfahren planen (Hersteller/Dienstleister einbeziehen).", _RESCAN)


def _is_cert(f: Any) -> bool:
    src = (_get(f, "source") or "").lower()
    extra = _get(f, "extra") or {}
    return src in ("certificate", "key-material") or (src == "tls" and "subject" in extra)


def _matches(rule: dict, f: Any) -> bool:
    m = rule["match"]
    src = (_get(f, "source") or "").lower()
    if "source" in m and src not in m["source"]:
        return False
    if "cert" in m and _is_cert(f) != m["cert"]:
        return False
    if "primitive" in m and (_get(f, "primitive") or "").lower() not in m["primitive"]:
        return False
    if "status" in m and (_get(f, "status") or "") not in m["status"]:
        return False
    if "algorithm" in m and not _re(m["algorithm"]).search(_get(f, "algorithm") or ""):
        return False
    text = f"{_get(f, 'snippet') or ''} {_get(f, 'rule_id') or ''}"
    if "text" in m and not _re(m["text"]).search(text):
        return False
    if "not_text" in m and _re(m["not_text"]).search(text):
        return False
    if "path" in m and not _re(m["path"]).search(_get(f, "location") or ""):
        return False
    return True


def needs_action(f: Any, a: dict) -> bool:
    """Quantum-safe findings and recommended algorithms need no measure."""
    return _get(f, "status") != "quantum-safe" and a["verdict"] != "recommended"


def fix_for(f: Any, context: Optional[dict] = None, assessment: Optional[dict] = None) -> dict:
    """Plan entry for one finding (Finding or dict). Does not modify the finding."""
    ctx = context or {}
    a = assessment or assess(f)
    rule = next((r for r in RULES if _matches(r, f)), FALLBACK)
    out = {"tier": rule["tier"], "massnahme_de": rule["massnahme_de"], "pruefung_de": rule["pruefung_de"],
           "voraussetzung_de": ""}
    if rule["build"]:
        out.update(rule["build"](f, a, ctx))
    frist = frist_de(a["verdict"], a.get("deadline"))
    return {
        "fix_rule": rule["id"],
        "tier": out["tier"],
        "tier_label_de": TIER_LABEL_DE[out["tier"]],
        "algorithm": _get(f, "algorithm") or "",
        "source": (_get(f, "source") or "").lower(),
        "location": _get(f, "location") or "",
        "line": _get(f, "line"),
        "is_test": bool(_get(f, "is_test", False)),
        "massnahme_de": out["massnahme_de"],
        "voraussetzung_de": out.get("voraussetzung_de", ""),
        "pruefung_de": out["pruefung_de"],
        "verdict": a["verdict"],
        "bsi_ref": a.get("reference", ""),
        "deadline": a.get("deadline"),
        "frist": frist,
        "verantwortlich": "",
    }


def build_plan(findings: Iterable[Any], context: Optional[dict] = None) -> dict:
    """Plan for all findings.

    Returns {"items": merged plan items (one per fix rule and location/line), "counts": per tier,
    "per_finding": list aligned with the input (fix entry, or None when no action is needed)}.
    ``context`` may hold known versions: {"openssl": "3.5.1", "openssh": "9.9"}.
    """
    findings = list(findings)
    per_finding: list = []
    merged: "OrderedDict[tuple, dict]" = OrderedDict()
    for f in findings:
        a = assess(f)
        if not needs_action(f, a):
            per_finding.append(None)
            continue
        item = fix_for(f, context, a)
        per_finding.append(item)
        key = (item["fix_rule"], item["location"], item["line"])
        g = merged.get(key)
        if g is None:
            g = dict(item, algorithms=[item["algorithm"]])
            merged[key] = g
            continue
        if item["algorithm"] not in g["algorithms"]:
            g["algorithms"].append(item["algorithm"])
        if frist_rank(item["frist"]) < frist_rank(g["frist"]):
            for k in ("frist", "deadline", "verdict", "bsi_ref"):
                g[k] = item[k]
        g["is_test"] = g["is_test"] and item["is_test"]
    items = []
    for g in merged.values():
        g["algorithm"] = ", ".join(g.pop("algorithms"))
        items.append(g)
    items.sort(key=lambda i: (TIERS.index(i["tier"]), i["is_test"], frist_rank(i["frist"]),
                              i["location"], i["line"] or 0))
    reportable = [i for i in items if not i["is_test"] and i["source"] != "dependency"]
    counts = Counter(i["tier"] for i in reportable)
    return {"items": items, "counts": {t: counts.get(t, 0) for t in TIERS},
            "context": dict(context or {}), "per_finding": per_finding}


def reportable_items(plan: dict) -> list:
    """Items shown in the German reports: no dependencies (library names are hints) and no test code."""
    return [i for i in plan["items"] if not i["is_test"] and i["source"] != "dependency"]


def plan_to_json(plan: dict, target: str) -> dict:
    return {
        "target": target,
        "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "basis": "ausgerichtet an BSI TR-02102 (Version 2026-01)",
        "phase": "plan-only (no files modified)",
        "tiers": {t: {"label_de": TIER_LABEL_DE[t], "explanation_de": TIER_EXPLAIN_DE[t]} for t in TIERS},
        "counts": plan["counts"],
        "context": plan.get("context", {}),
        "items": plan["items"],
        "disclaimer_de": PLAN_DISCLAIMER_DE + " " + DISCLAIMER_DE,
    }


# ------------------------------------------------------------------------------------------------
# German Markdown
# ------------------------------------------------------------------------------------------------
def _md(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def _loc(i: dict) -> str:
    return i["location"] + (f":{i['line']}" if i.get("line") else "")


def plan_markdown_de(plan: dict, heading: str = "##") -> str:
    items = reportable_items(plan)
    c = plan["counts"]
    lines = [f"{heading} Maßnahmenplan (ausgerichtet an BSI TR-02102)", "",
             f"{len(items)} Maßnahmen: Tier A {c['A']} · Tier B {c['B']} · Tier C {c['C']}. "
             "qready plant nur, es wurden keine Dateien verändert.", ""]
    for t in TIERS:
        lines.append(f"- **Tier {t} – {TIER_LABEL_DE[t]}:** {TIER_EXPLAIN_DE[t]}")
    hidden = sum(1 for i in plan["items"] if i["is_test"] and i["source"] != "dependency")
    for t in TIERS:
        rows = [i for i in items if i["tier"] == t]
        if not rows:
            continue
        lines += ["", f"{heading}# Tier {t} – {TIER_LABEL_DE[t]} ({len(rows)})", "",
                  "| Fundstelle | Maßnahme | Frist | Prüfung | Verantwortlich |", "|---|---|---|---|---|"]
        for i in rows:
            act = i["massnahme_de"] + (f" _Voraussetzung: {i['voraussetzung_de']}._" if i.get("voraussetzung_de") else "")
            lines.append(f"| `{_md(_loc(i))}`<br>{_md(i['algorithm'])} | {_md(act)} | {_md(i['frist'])} | "
                         f"{_md(i['pruefung_de'])} | {_md(i['verantwortlich'])} |")
    if not items:
        lines += ["", "Keine Maßnahmen erforderlich."]
    if hidden:
        lines += ["", f"_{hidden} Maßnahme(n) in Testcode sind nicht aufgeführt (siehe fix-plan.json)._"]
    lines += ["", f"> {PLAN_DISCLAIMER_DE}", ""]
    return "\n".join(lines)


def fix_plan_markdown(plan: dict, target: str) -> str:
    today = dt.date.today().strftime("%d.%m.%Y")
    head = [f"# Maßnahmenplan Post-Quanten-Kryptografie – {target}", "",
            f"Stand {today} · erstellt mit qready · Grundlage: BSI TR-02102-1/-2/-4 (Version 2026-01)", "", ""]
    return "\n".join(head) + plan_markdown_de(plan) + f"\n> {DISCLAIMER_DE}\n"


# ------------------------------------------------------------------------------------------------
# German HTML section (styles live in bsireport.to_html_de)
# ------------------------------------------------------------------------------------------------
TIER_COLOR = {"A": "#067647", "B": "#b54708", "C": "#175cd3"}


def plan_html_de(plan: dict) -> str:
    import html
    e = html.escape
    items = reportable_items(plan)
    c = plan["counts"]

    def code(s: str) -> str:  # render `x` as <code>x</code> after escaping
        return re.sub(r"`([^`]+)`", r"<code>\1</code>", e(s))

    tiles = "".join(
        f'<div class="tile"><div class="n" style="color:{TIER_COLOR[t]}">{c[t]}</div>'
        f'<div class="l">Tier {t}: {e(TIER_LABEL_DE[t])}</div></div>' for t in TIERS)
    explain = "".join(f"<li><b>Tier {t} – {e(TIER_LABEL_DE[t])}:</b> {e(TIER_EXPLAIN_DE[t])}</li>" for t in TIERS)
    parts = [f'<h2>Maßnahmenplan (ausgerichtet an BSI TR-02102)</h2>',
             f'<div class="tiles">{tiles}</div>',
             f'<ul class="tiers">{explain}</ul>',
             '<p class="ref">qready plant die Maßnahmen nur; es wurden keine Dateien verändert. Die Spalte '
             '„Verantwortlich“ ist vom Unternehmen auszufüllen.</p>']
    for t in TIERS:
        rows = [i for i in items if i["tier"] == t]
        if not rows:
            continue
        body = "".join(
            f'<tr><td><code>{e(_loc(i))}</code><br>{e(i["algorithm"])}</td>'
            f'<td>{code(i["massnahme_de"])}'
            + (f'<br><i>Voraussetzung: {code(i["voraussetzung_de"])}</i>' if i.get("voraussetzung_de") else "")
            + f'</td><td>{e(i["frist"])}</td><td class="ref">{code(i["pruefung_de"])}</td>'
              f'<td class="owner">{e(i["verantwortlich"])}</td></tr>' for i in rows)
        parts.append(f'<h3><span class="pill" style="background:{TIER_COLOR[t]}">Tier {t}</span> '
                     f'{e(TIER_LABEL_DE[t])} ({len(rows)})</h3>'
                     '<table class="plan"><tr><th>Fundstelle</th><th>Maßnahme</th><th>Frist</th><th>Prüfung</th>'
                     f'<th>Verantwortlich</th></tr>{body}</table>')
    if not items:
        parts.append("<p>Keine Maßnahmen erforderlich.</p>")
    parts.append(f'<p class="ref">{e(PLAN_DISCLAIMER_DE)}</p>')
    return "\n".join(parts)
