"""Domain-Check von Klarnis: optional web front end for a single-domain quantum readiness check.

Built on qready, the open-source scanner by Klarnis.

Run locally:   uvicorn web.app:app --port 8000      (from the repository root)

What it does per request: validates one public hostname, then calls qready.index.survey_one,
which makes one normal TLS handshake and one PQC ClientHello probe to port 443. Results are
rendered once and never stored or logged.
"""
from __future__ import annotations

import asyncio
import html
import ipaddress
import os
import re
import socket
import threading
import time
from collections import deque
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response

from qready import index as qindex

# ---------------------------------------------------------------- settings (env overridable)
RATE_LIMIT = int(os.environ.get("QREADY_RATE_LIMIT", "5"))            # checks per IP ...
RATE_WINDOW = float(os.environ.get("QREADY_RATE_WINDOW", "600"))      # ... per this many seconds
SOCKET_TIMEOUT = float(os.environ.get("QREADY_SOCKET_TIMEOUT", "6"))  # per connect/read
TOTAL_TIMEOUT = float(os.environ.get("QREADY_TOTAL_TIMEOUT", "25"))   # whole check
MAX_CONCURRENT = int(os.environ.get("QREADY_MAX_CONCURRENT", "4"))
# Set to 1 only behind a reverse proxy you control (Fly.io, Render): then the client IP is taken
# from the proxy's header instead of the TCP peer address.
TRUST_PROXY = os.environ.get("QREADY_TRUST_PROXY", "0") == "1"
MAX_BODY = 2048

app = FastAPI(title="Domain-Check von Klarnis", docs_url=None, redoc_url=None, openapi_url=None)


# ---------------------------------------------------------------- domain validation (SSRF guard)
class InvalidDomain(ValueError):
    pass


LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
TLD = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
BLOCKED_SUFFIXES = (".localhost", ".local", ".localdomain", ".internal", ".intranet", ".lan", ".home",
                    ".corp", ".private", ".home.arpa", ".arpa", ".invalid", ".test", ".example", ".onion")


def normalise_domain(raw: str) -> str:
    """Return a lower-case ASCII hostname or raise InvalidDomain. Accepts 'https://example.com/'."""
    s = (raw or "").strip().lower()
    if not s:
        raise InvalidDomain("Bitte geben Sie eine Domain ein.")
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)       # drop scheme
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in s or ":" in s or "[" in s or "\\" in s or "%" in s or any(c.isspace() for c in s):
        raise InvalidDomain("Bitte nur den Hostnamen angeben (ohne Port, Benutzer oder Pfad).")
    s = s.rstrip(".")
    try:
        ipaddress.ip_address(s)
    except ValueError:
        pass
    else:
        raise InvalidDomain("IP-Adressen werden nicht geprüft, bitte einen Domainnamen angeben.")
    try:
        s = s.encode("idna").decode("ascii")
    except UnicodeError:
        raise InvalidDomain("Ungültiger Domainname.") from None
    if len(s) > 253:
        raise InvalidDomain("Domainname ist zu lang.")
    labels = s.split(".")
    if len(labels) < 2 or not all(LABEL.match(l) for l in labels) or not TLD.match(labels[-1]):
        raise InvalidDomain("Ungültiger Domainname.")
    if s == "localhost" or ("." + s).endswith(BLOCKED_SUFFIXES):
        raise InvalidDomain("Interne oder reservierte Domains werden nicht geprüft.")
    return s


def resolve_ips(host: str) -> list[str]:
    """All addresses the host resolves to (A and AAAA). Separate function so tests can replace it."""
    infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    return sorted({i[4][0] for i in infos})


NAT64 = ipaddress.ip_network("64:ff9b::/96")


def is_public_ip(addr: str) -> bool:
    ip = ipaddress.ip_address(addr.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = ip.ipv4_mapped or ip.sixtofour
        if mapped is None and ip in NAT64:
            mapped = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if mapped is not None:
            ip = mapped
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_loopback
                                 or ip.is_link_local or ip.is_private or ip.is_unspecified)


def check_public(host: str) -> None:
    """Raise InvalidDomain unless every resolved address is public (blocks private/loopback/metadata)."""
    ips = None
    for attempt in range(2):  # one retry: the resolver can be briefly unavailable after a cold start
        try:
            ips = resolve_ips(host)
            break
        except UnicodeError:
            break
        except OSError:
            if attempt == 0:
                time.sleep(0.7)
    if not ips:
        raise InvalidDomain("Die Domain konnte nicht aufgelöst werden (DNS).")
    if not all(is_public_ip(a) for a in ips):
        raise InvalidDomain("Die Domain zeigt auf eine private oder reservierte Adresse und wird nicht geprüft.")


# ---------------------------------------------------------------- rate limiting (in memory)
class RateLimiter:
    def __init__(self, limit: int, window: float):
        self.limit, self.window = limit, window
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            if len(self._hits) > 10_000:  # bound memory: drop idle entries
                for k in [k for k, q in self._hits.items() if not q or now - q[-1] > self.window]:
                    del self._hits[k]
            q = self._hits.setdefault(key, deque())
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = RateLimiter(RATE_LIMIT, RATE_WINDOW)
_slots = threading.BoundedSemaphore(MAX_CONCURRENT)


def client_ip(request: Request) -> str:
    if TRUST_PROXY:
        fly = request.headers.get("fly-client-ip")
        if fly:
            return fly.strip()
        xff = request.headers.get("x-forwarded-for")
        if xff:
            return xff.split(",")[-1].strip()  # right-most entry is the one our proxy added
    return request.client.host if request.client else "unknown"


# ---------------------------------------------------------------- pages
# Same palette and type as the landing page (docs/style.css). Inline only: the CSP allows inline
# styles and nothing else (no scripts, fonts, images or other external resources).
CSS = """
:root{--ink:#0f2a33;--soft:#3d5660;--petrol:#0b5563;--deep:#083f4a;--signal:#f2c230;--sink:#1c1600;
--paper:#fff;--fog:#edf2f3;--line:#c9d5d8;--red:#b42318;--amber:#9a5800;--green:#1a7f37;
--red-bg:#fdecea;--amber-bg:#fdf3e1;--green-bg:#e6f4ea;
--font:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
--display:"Avenir Next","Segoe UI Variable Display","Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;
--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;font-family:var(--font);font-size:1.0625rem;line-height:1.6;color:var(--ink);background:var(--fog);
display:flex;flex-direction:column;min-height:100vh}
main{flex:1}
.wrap{max-width:46rem;margin:0 auto;padding:0 1.25rem}
a{color:var(--petrol);text-underline-offset:.18em}
:focus-visible{outline:3px solid var(--petrol);outline-offset:3px}
.band :focus-visible{outline-color:var(--signal)}
svg{display:block}
h1,h2{font-family:var(--display);letter-spacing:-.02em;line-height:1.15}
h1{font-size:clamp(1.8rem,5vw,2.6rem);font-weight:800;letter-spacing:-.035em;margin:0 0 .75rem}
h2{font-size:1.3rem;font-weight:750;margin:0 0 .6rem}
p{margin:0 0 1rem}
header.top{background:var(--paper);border-bottom:1px solid var(--line)}
header.top .wrap{display:flex;align-items:center;justify-content:space-between;gap:1rem;min-height:3.75rem}
.brand{display:inline-flex;align-items:center;gap:.55rem;color:var(--ink);text-decoration:none;font-family:var(--display);
font-weight:800;font-size:1.3rem;letter-spacing:-.03em}
.brand svg{width:1.55rem;height:1.55rem}
.top-link{font-size:.95rem;color:var(--soft);text-decoration:none}
.top-link:hover{color:var(--ink);text-decoration:underline}
.band{background:var(--deep);color:#fff;padding:2.75rem 0 5.5rem}
.band p{color:#c9dcdf;max-width:38rem}
.band code{color:#fff}
.card{background:var(--paper);border:1px solid var(--line);border-radius:10px;padding:1.5rem;
box-shadow:0 24px 48px -32px rgba(15,42,51,.45);margin-bottom:1.25rem}
.lift{margin-top:-4rem}
label{display:block;font-weight:700;margin-bottom:.35rem}
input[type=text]{width:100%;padding:.75rem .85rem;font-size:1.05rem;font-family:var(--font);color:var(--ink);
background:var(--paper);border:2px solid var(--soft);border-radius:4px}
input[type=text]:focus-visible{outline:3px solid var(--signal);outline-offset:0;border-color:var(--ink)}
.consent{display:flex;gap:.6rem;align-items:flex-start;margin:1rem 0 0;font-weight:400;font-size:.97rem}
.consent input{width:1.15rem;height:1.15rem;margin:.2rem 0 0;flex:none;accent-color:var(--petrol)}
button,.btn{display:inline-flex;align-items:center;justify-content:center;padding:.8rem 1.35rem;font-size:1rem;
font-family:var(--font);font-weight:700;line-height:1.2;border:2px solid transparent;border-radius:4px;cursor:pointer;
text-decoration:none}
button,.btn.primary{background:var(--signal);color:var(--sink);border-color:var(--signal)}
button:hover,.btn.primary:hover{background:#ffd65a;border-color:#ffd65a}
form button{margin-top:1.25rem}
.btn.solid{background:var(--petrol);color:#fff;border-color:var(--petrol)}
.btn.solid:hover{background:var(--deep);border-color:var(--deep)}
.btn.line{background:transparent;color:var(--petrol);border-color:var(--petrol)}
.btn.line:hover{background:var(--fog)}
.actions{display:flex;flex-wrap:wrap;gap:.75rem;margin-top:1.25rem}
.passive{list-style:none;margin:0;padding:0;display:grid;gap:.6rem;font-size:.95rem;color:var(--soft)}
.passive li{display:grid;grid-template-columns:1.25rem 1fr;gap:.6rem}
.passive svg{width:1.2rem;height:1.2rem;color:var(--green);margin-top:.15rem}
.muted{color:var(--soft);font-size:.95rem}
.err{border:2px solid var(--red);background:var(--red-bg);color:var(--ink);padding:.75rem 1rem;border-radius:4px;font-weight:600}
.verdict{display:grid;grid-template-columns:3rem 1fr;gap:1rem;border-top:6px solid}
.verdict h2{margin-top:.35rem}
.verdict p{margin:0}
.verdict .ic{width:3rem;height:3rem;border-radius:50%;display:grid;place-items:center}
.verdict .ic svg{width:1.6rem;height:1.6rem}
.ok{border-top-color:var(--green)}.ok .ic{background:var(--green-bg);color:var(--green)}
.bad{border-top-color:var(--red)}.bad .ic{background:var(--red-bg);color:var(--red)}
.unk{border-top-color:var(--amber)}.unk .ic{background:var(--amber-bg);color:var(--amber)}
dl{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:0;margin:0;font-size:.95rem}
dt,dd{padding:.6rem 0;border-top:1px solid var(--line)}
dt{font-weight:700;padding-right:1.25rem}
dd{margin:0;overflow-wrap:anywhere}
dt:first-of-type,dd:first-of-type{border-top:0}
@media (max-width:560px){dl{grid-template-columns:1fr}dd{border-top:0;padding-top:0}
.verdict{grid-template-columns:2.25rem 1fr;gap:.75rem}.verdict .ic{width:2.25rem;height:2.25rem}.verdict .ic svg{width:1.2rem;height:1.2rem}
.verdict h2{margin-top:.1rem}.top-link{display:none}.card{padding:1.25rem}}
.next{background:var(--deep);color:#e8f1f2;border:0;display:grid;grid-template-columns:minmax(0,1fr) auto;gap:1rem 1.5rem;
align-items:center}
.next h2{color:#fff;margin:0 0 .35rem}
.next p{margin:0;color:#b9cfd3}
.next :focus-visible{outline-color:var(--signal)}
@media (max-width:560px){.next{grid-template-columns:1fr}}
footer{background:var(--paper);border-top:1px solid var(--line);padding:1.75rem 0 2rem;margin-top:2rem}
footer p{font-size:.88rem;color:var(--soft);margin:0 0 .75rem}
footer ul{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:.4rem 1.5rem;font-size:.9rem}
@media (prefers-color-scheme:dark){
:root{--ink:#e4eef0;--soft:#a9bcc1;--petrol:#6cc3cf;--deep:#062b33;--paper:#0b1d22;--fog:#10272d;--line:#2a444b;
--red:#ff8a7a;--amber:#f0b35a;--green:#6fd08c;--red-bg:#3a1714;--amber-bg:#33240b;--green-bg:#11301c}
.btn.solid{color:var(--paper)}
}
"""

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                               "base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

# Website that hosts Impressum/Datenschutz and the "Demo anfragen" target. Brand switch: set
# QREADY_SITE_URL=https://klarnis.de once that domain is live; nothing else in this file needs to change.
SITE = os.environ.get("QREADY_SITE_URL", "https://omega1497.github.io/qready").rstrip("/")
BRAND = "Klarnis"
SCANNER_URL = "https://github.com/omega1497/qready"

# Klarnis mark: a check inside a shield, same palette as the website.
MARK = ('<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false"><rect width="32" height="32" rx="7" '
        'fill="#0b5563"/><path d="M16 5.5 24.5 8.6v6.7c0 5.2-3.5 9.2-8.5 11.2-5-2-8.5-6-8.5-11.2V8.6z" fill="none" '
        'stroke="#fff" stroke-width="2.4" stroke-linejoin="round"/><path d="m11.8 15.9 3 3 5.6-6.3" fill="none" '
        'stroke="#f2c230" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg>')
ICON = {
    "ok": '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
    "bad": '<path d="M6 6l12 12M18 6 6 18"/>',
    "unk": '<path d="M9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6V14M12 17.5v.01"/>',
}


def icon(name: str) -> str:
    return ('<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" '
            f'stroke-linejoin="round" aria-hidden="true" focusable="false">{ICON[name]}</svg>')


HEADER = (f'<header class="top"><div class="wrap"><a class="brand" href="{SITE}/">{MARK}{BRAND}</a>'
          f'<a class="top-link" href="{SITE}/">Klarheit über Ihre NIS2-Sicherheit</a></div></header>')

FOOTER = ('<div class="wrap"><p>Passive Prüfung: ein normaler TLS-Verbindungsaufbau und eine Anfrage, ob hybrider '
          'Post-Quanten-Schlüsselaustausch angeboten wird. Keine Inhalte, keine Logins. Ergebnisse werden nicht '
          f'gespeichert. Erstellt mit <a href="{SCANNER_URL}">qready</a>, dem Open-Source-Scanner von {BRAND}.</p>'
          f'<ul><li><a href="{SITE}/#impressum">Impressum</a></li>'
          f'<li><a href="{SITE}/#datenschutz">Datenschutz</a></li>'
          f'<li><a href="{SITE}/">{BRAND} – Krypto-Inventur nach BSI TR-02102</a></li></ul></div>')


def page(title: str, body: str, status: int = 200) -> HTMLResponse:
    doc = (f'<!DOCTYPE html><html lang="de"><head><meta charset="utf-8">'
           f'<meta name="viewport" content="width=device-width, initial-scale=1">'
           f'<meta name="theme-color" content="#083f4a">'
           f'<title>{html.escape(title)} – Domain-Check von {BRAND}</title><style>{CSS}</style></head><body>{HEADER}<main>{body}</main>'
           f'<footer>{FOOTER}</footer></body></html>')
    return HTMLResponse(doc, status_code=status, headers=SECURITY_HEADERS)


def band(heading: str, intro: str = "") -> str:
    return f'<section class="band"><div class="wrap"><h1>{heading}</h1>{intro}</div></section>'


CHECK = ('<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" '
         'stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>')


def form(value: str = "", error: str = "") -> str:
    err = f'<p class="err" role="alert">{html.escape(error)}</p>' if error else ""
    intro = ('<p>Prüft, ob Ihr Webserver hybriden Post-Quanten-Schlüsselaustausch (z.&nbsp;B. X25519MLKEM768) '
             'unterstützt, und zeigt TLS-Version und Zertifikatstyp. Kostenlos und ohne Anmeldung.</p>')
    return band("Quantum-Readiness-Check für Ihre Domain", intro) + f"""
<div class="wrap">
<div class="card lift">
{err}
<form method="post" action="/check">
  <label for="domain">Domain</label>
  <input type="text" id="domain" name="domain" value="{html.escape(value)}" placeholder="example.com"
         required maxlength="253" autocomplete="url" inputmode="url" spellcheck="false">
  <label class="consent"><input type="checkbox" name="consent" value="yes" required>
  <span>Ich bin berechtigt, diese Domain prüfen zu lassen.</span></label>
  <button type="submit">Jetzt prüfen</button>
</form>
</div>
<div class="card">
<h2>Was geprüft wird</h2>
<ul class="passive">
  <li>{CHECK}<span>Ein normaler TLS-Verbindungsaufbau wie durch einen Browser: Protokoll, Cipher, Zertifikat.</span></li>
  <li>{CHECK}<span>Eine einzelne Anfrage, ob der Server hybriden Post-Quanten-Schlüsselaustausch anbietet.</span></li>
  <li>{CHECK}<span>Keine Inhalte, keine Logins, keine Angriffe. Domain und Ergebnis werden nicht gespeichert.</span></li>
</ul>
</div>
</div>"""


PQ_TEXT = {
    "supported": ("ok", "Ja",
                  "Ihr Server unterstützt hybriden Post-Quanten-Schlüsselaustausch (ML-KEM, z.&nbsp;B. X25519MLKEM768). Aktuelle "
                  "Browser, die das ebenfalls können, sind damit gegen „Store now, decrypt later“ geschützt: "
                  "heute mitgeschnittener Verkehr kann auch mit einem künftigen Quantencomputer nicht entschlüsselt "
                  "werden."),
    "not-supported": ("bad", "Nein",
                      "Ihr Server nutzt nur klassischen Schlüsselaustausch (z.&nbsp;B. ECDHE/X25519). Das ist heute "
                      "sicher, aber heute mitgeschnittener Verkehr könnte später mit einem Quantencomputer "
                      "entschlüsselt werden („Store now, decrypt later“). Abhilfe ist meist ein Update: z.&nbsp;B. "
                      "Webserver mit OpenSSL 3.5 oder neuer, oder die PQC-Option Ihres CDN bzw. Load-Balancers."),
    "error": ("unk", "Unklar",
              "Die Unterstützung konnte nicht eindeutig festgestellt werden (Verbindung abgebrochen oder "
              "unerwartete Antwort). Bitte später erneut versuchen."),
}


def cert_text(r: dict) -> str:
    algo = r.get("cert_algorithm") or "unbekannt"
    size = r.get("cert_key_size")
    label = f"{algo} {size}".strip() if size else algo
    return (f"{html.escape(str(label))}. Zertifikate sind derzeit überall klassisch (RSA/ECDSA), weil noch keine "
            "öffentliche Zertifizierungsstelle Post-Quanten-Zertifikate ausstellt. Das ist normal und weniger "
            "dringend als der Schlüsselaustausch: Ein Zertifikat schützt nur die Echtheit im Moment der Verbindung.")


def tls_text(version: str) -> str:
    v = html.escape(version or "unbekannt")
    if version.startswith("TLSv1.3"):
        return f"{v} – aktuell, Voraussetzung für Post-Quanten-Schlüsselaustausch."
    if version.startswith("TLSv1.2"):
        return f"{v} – noch akzeptabel; für Post-Quanten-Schlüsselaustausch ist TLS 1.3 nötig."
    return v


AGAIN = '<a class="btn line" href="/">Andere Domain prüfen</a>'

NEXT_STEP = (f'<section class="card next" aria-labelledby="next-h"><div><h2 id="next-h">Ihre Website ist nur ein Teil.</h2>'
             '<p>Krypto-Inventur für Code, Server und Zertifikate: lokal, bewertet nach BSI TR-02102, mit '
             'Maßnahmenplan und Nachweis für NIS2.</p></div>'
             f'<a class="btn primary" href="{SITE}/#pilot">Demo anfragen</a></section>')


def result_page(domain: str, r: dict) -> str:
    d = html.escape(domain)
    head = band(f"Ergebnis für {d}")
    if r.get("reachable") != "yes":
        return (head + f"<div class='wrap'><div class='card lift'><p class='err' role='alert'>Der Server war auf "
                f"Port 443 nicht erreichbar oder hat den TLS-Verbindungsaufbau abgelehnt.</p>"
                f"<div class='actions'>{AGAIN}</div></div></div>")
    if r.get("intercepted") == "yes":
        return (head + f"<div class='wrap'><div class='card lift'><p class='err' role='alert'>Das Zertifikat stammt "
                f"offenbar von einem TLS-Inspection-Proxy. Die Messung wäre nicht aussagekräftig und wird deshalb "
                f"nicht angezeigt.</p><div class='actions'>{AGAIN}</div></div></div>")
    cls, yes_no, explain = PQ_TEXT.get(r.get("pq_kex"), PQ_TEXT["error"])
    days = r.get("days_to_expiry")
    expiry = html.escape(str(r.get("cert_expires") or ""))
    if isinstance(days, int):
        expiry += f" (in {days} Tagen)" if days >= 0 else " (abgelaufen)"
    return head + f"""
<div class="wrap">
<section class="card verdict lift {cls}" aria-labelledby="verdict-h">
  <div class="ic">{icon(cls)}</div>
  <div>
  <h2 id="verdict-h">Post-Quanten-Schlüsselaustausch: {yes_no}</h2>
  <p>{explain}</p>
  </div>
</section>
<section class="card" aria-labelledby="details-h">
<h2 id="details-h">Details</h2>
<dl>
  <dt>TLS-Version</dt><dd>{tls_text(str(r.get("tls_version") or ""))}</dd>
  <dt>Cipher</dt><dd>{html.escape(str(r.get("cipher") or ""))}</dd>
  <dt>Zertifikat</dt><dd>{cert_text(r)}</dd>
  <dt>Signatur-Hash</dt><dd>{html.escape(str(r.get("cert_sig_hash") or ""))}</dd>
  <dt>Aussteller</dt><dd>{html.escape(str(r.get("cert_issuer") or ""))}</dd>
  <dt>Gültig bis</dt><dd>{expiry}</dd>
  <dt>PQC-Probe</dt><dd>{html.escape(str(r.get("pq_detail") or ""))}</dd>
</dl>
</section>
<section class="card" aria-labelledby="meaning-h">
<h2 id="meaning-h">Was heißt das?</h2>
<p>RSA und ECC sind heute nicht gebrochen. Für NIS2 und die Fristen von EU und BSI (hohes Risiko bis Ende 2030,
der Rest weitgehend bis 2035) brauchen Sie aber eine Übersicht, wo überall solche Verfahren eingesetzt werden –
nicht nur auf der Website, sondern auch in Code, Schlüsseln, Zertifikaten und Abhängigkeiten. Das prüft
<a href="{SCANNER_URL}">qready</a>, der Open-Source-Scanner von {BRAND}, lokal auf Ihren Systemen.</p>
<div class="actions">{AGAIN}</div>
</section>
{NEXT_STEP}
</div>"""


# ---------------------------------------------------------------- routes
@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    return page("Quantum-Readiness-Check", form())


@app.get("/healthz")
def healthz() -> Response:
    return Response("ok", media_type="text/plain")


class Busy(Exception):
    pass


def _run_survey(domain: str) -> dict:
    if not _slots.acquire(blocking=False):
        raise Busy()
    try:
        return qindex.survey_one({"company": domain, "domain": domain, "sector": ""}, timeout=SOCKET_TIMEOUT)
    finally:
        _slots.release()


@app.post("/check", response_class=HTMLResponse)
async def check(request: Request) -> HTMLResponse:
    body = await request.body()
    if len(body) > MAX_BODY:
        return page("Fehler", form(error="Anfrage zu groß."), 413)
    fields = parse_qs(body.decode("utf-8", "replace"), max_num_fields=5)
    raw = (fields.get("domain") or [""])[0][:300]
    if (fields.get("consent") or [""])[0] != "yes":
        return page("Fehler", form(raw, "Bitte bestätigen Sie, dass Sie berechtigt sind, diese Domain prüfen "
                                        "zu lassen."), 400)
    try:
        domain = normalise_domain(raw)
    except InvalidDomain as e:
        return page("Fehler", form(raw, str(e)), 400)

    if not limiter.allow(client_ip(request)):
        return page("Zu viele Anfragen", form(domain, "Zu viele Prüfungen von Ihrer Adresse. Bitte versuchen "
                                                      "Sie es später erneut."), 429)
    try:
        await asyncio.wait_for(asyncio.to_thread(check_public, domain), timeout=5)
    except InvalidDomain as e:
        return page("Fehler", form(domain, str(e)), 400)
    except asyncio.TimeoutError:
        return page("Fehler", form(domain, "Die DNS-Auflösung hat zu lange gedauert."), 504)

    try:
        result = await asyncio.wait_for(asyncio.to_thread(_run_survey, domain), timeout=TOTAL_TIMEOUT)
    except asyncio.TimeoutError:
        return page("Zeitüberschreitung", form(domain, "Die Prüfung hat zu lange gedauert. Bitte später erneut "
                                                       "versuchen."), 504)
    except Busy:
        return page("Ausgelastet", form(domain, "Der Dienst ist gerade ausgelastet. Bitte in einer Minute "
                                                "erneut versuchen."), 503)
    except Exception:  # noqa: BLE001 - never leak internals to the visitor
        return page("Fehler", form(domain, "Bei der Prüfung ist ein Fehler aufgetreten."), 502)
    return page(f"Ergebnis für {domain}", result_page(domain, result))
