"""Optional web front end for a single-domain quantum readiness check.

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

app = FastAPI(title="qready check", docs_url=None, redoc_url=None, openapi_url=None)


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
CSS = """
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;max-width:44rem;margin:0 auto;
padding:2rem 1.25rem;line-height:1.6;color:#15202b;background:#fff}
h1{font-size:1.7rem;line-height:1.2}h2{font-size:1.2rem;margin-top:2rem}
label{display:block;font-weight:600;margin-bottom:.3rem}
input[type=text]{width:100%;padding:.6rem;font-size:1rem;border:2px solid #4a5563;border-radius:6px}
input:focus,button:focus,a:focus{outline:3px solid #0b4f8a;outline-offset:2px}
button,.btn{margin-top:.8rem;padding:.65rem 1.2rem;font-size:1rem;font-weight:600;background:#0b4f8a;color:#fff;
border:0;border-radius:6px;cursor:pointer;text-decoration:none;display:inline-block}
.check{display:flex;gap:.5rem;align-items:flex-start;margin-top:.8rem;font-weight:400}
.muted{color:#4a5563;font-size:.95rem}a{color:#0b4f8a}
.verdict{border-left:6px solid;padding:.6rem 1rem;margin:1.2rem 0;background:#f4f6f8}
.ok{border-color:#1a7f37}.bad{border-color:#b42318}.unk{border-color:#8a6d00}
dl{display:grid;grid-template-columns:max-content 1fr;gap:.3rem 1rem}dt{font-weight:600}dd{margin:0}
.err{border:2px solid #b42318;padding:.6rem 1rem;border-radius:6px}
"""

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                               "base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

SITE = os.environ.get("QREADY_SITE_URL", "https://omega1497.github.io/qready").rstrip("/")

FOOTER = ('<p class="muted">Passive Prüfung: ein normaler TLS-Verbindungsaufbau und eine Anfrage, ob hybrider '
          'Post-Quanten-Schlüsselaustausch angeboten wird. Keine Inhalte, keine Logins. Ergebnisse werden nicht '
          'gespeichert. Erstellt mit <a href="https://github.com/omega1497/qready">qready</a> (Open Source).</p>'
          f'<p class="muted"><a href="{SITE}/#impressum">Impressum</a> · '
          f'<a href="{SITE}/#datenschutz">Datenschutz</a> · '
          f'<a href="{SITE}/">Krypto-Inventur nach BSI TR-02102</a></p>')


def page(title: str, body: str, status: int = 200) -> HTMLResponse:
    doc = (f'<!DOCTYPE html><html lang="de"><head><meta charset="utf-8">'
           f'<meta name="viewport" content="width=device-width, initial-scale=1">'
           f'<title>{html.escape(title)}</title><style>{CSS}</style></head><body><main>{body}</main>'
           f'<footer>{FOOTER}</footer></body></html>')
    return HTMLResponse(doc, status_code=status, headers=SECURITY_HEADERS)


def form(value: str = "", error: str = "") -> str:
    err = f'<p class="err" role="alert">{html.escape(error)}</p>' if error else ""
    return f"""
<h1>Quantum-Readiness-Check für Ihre Domain</h1>
<p>Prüft, ob Ihr Webserver hybriden Post-Quanten-Schlüsselaustausch (z.&nbsp;B. X25519MLKEM768) unterstützt, und zeigt
TLS-Version und Zertifikatstyp.</p>
{err}
<form method="post" action="/check">
  <label for="domain">Domain</label>
  <input type="text" id="domain" name="domain" value="{html.escape(value)}" placeholder="example.com"
         required maxlength="253" autocomplete="url" inputmode="url" spellcheck="false">
  <label class="check"><input type="checkbox" name="consent" value="yes" required>
  Ich bin berechtigt, diese Domain prüfen zu lassen.</label>
  <button type="submit">Jetzt prüfen</button>
</form>"""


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


def result_page(domain: str, r: dict) -> str:
    d = html.escape(domain)
    if r.get("reachable") != "yes":
        return (f"<h1>Ergebnis für {d}</h1><p class='err' role='alert'>Der Server war auf Port 443 nicht "
                f"erreichbar oder hat den TLS-Verbindungsaufbau abgelehnt.</p>"
                f"<p><a class='btn' href='/'>Andere Domain prüfen</a></p>")
    if r.get("intercepted") == "yes":
        return (f"<h1>Ergebnis für {d}</h1><p class='err' role='alert'>Das Zertifikat stammt offenbar von einem "
                f"TLS-Inspection-Proxy. Die Messung wäre nicht aussagekräftig und wird deshalb nicht angezeigt.</p>"
                f"<p><a class='btn' href='/'>Andere Domain prüfen</a></p>")
    cls, yes_no, explain = PQ_TEXT.get(r.get("pq_kex"), PQ_TEXT["error"])
    days = r.get("days_to_expiry")
    expiry = html.escape(str(r.get("cert_expires") or ""))
    if isinstance(days, int):
        expiry += f" (in {days} Tagen)" if days >= 0 else " (abgelaufen)"
    return f"""
<h1>Ergebnis für {d}</h1>
<div class="verdict {cls}">
  <h2>Post-Quanten-Schlüsselaustausch: {yes_no}</h2>
  <p>{explain}</p>
</div>
<h2>Details</h2>
<dl>
  <dt>TLS-Version</dt><dd>{tls_text(str(r.get("tls_version") or ""))}</dd>
  <dt>Cipher</dt><dd>{html.escape(str(r.get("cipher") or ""))}</dd>
  <dt>Zertifikat</dt><dd>{cert_text(r)}</dd>
  <dt>Signatur-Hash</dt><dd>{html.escape(str(r.get("cert_sig_hash") or ""))}</dd>
  <dt>Aussteller</dt><dd>{html.escape(str(r.get("cert_issuer") or ""))}</dd>
  <dt>Gültig bis</dt><dd>{expiry}</dd>
  <dt>PQC-Probe</dt><dd>{html.escape(str(r.get("pq_detail") or ""))}</dd>
</dl>
<h2>Was heißt das?</h2>
<p>RSA und ECC sind heute nicht gebrochen. Für NIS2 und die Fristen von EU und BSI (hohes Risiko bis Ende 2030,
der Rest weitgehend bis 2035) brauchen Sie aber eine Übersicht, wo überall solche Verfahren eingesetzt werden –
nicht nur auf der Website, sondern auch in Code, Schlüsseln, Zertifikaten und Abhängigkeiten. Das prüft
<a href="https://github.com/omega1497/qready">qready</a> lokal auf Ihren Systemen.</p>
<p><a class="btn" href="/">Andere Domain prüfen</a></p>"""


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
