"""Batch TLS survey of many public domains (e.g. a 'Quantum Readiness Index').

Passive: one normal TLS handshake (like a browser) plus one ClientHello probe per domain.
Nothing is downloaded, no logins, no vulnerability exploitation.
"""
from __future__ import annotations

import csv
import datetime as dt
import json
import ssl
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .pqprobe import probe_pq_kex
from .tls import handshake, proxy_env

CLIENT_TLS13 = getattr(ssl, "HAS_TLSv1_3", False) and "LibreSSL" not in ssl.OPENSSL_VERSION

FIELDS = ["company", "domain", "sector", "reachable", "tls_version", "cipher", "pq_kex", "pq_detail",
          "cert_algorithm", "cert_key_size", "cert_sig_hash", "cert_issuer", "cert_expires",
          "days_to_expiry", "intercepted", "error"]


def read_domains(path: str | Path) -> list[dict]:
    rows = []
    with open(path, newline="", encoding="utf-8") as fh:
        sample = fh.read(2048)
        fh.seek(0)
        if "domain" in sample.splitlines()[0].lower():
            for r in csv.DictReader(fh):
                d = (r.get("domain") or "").strip().removeprefix("https://").removeprefix("http://").strip("/")
                if d:
                    rows.append({"company": (r.get("company") or d).strip(), "domain": d,
                                 "sector": (r.get("sector") or "").strip()})
        else:
            for line in fh:
                d = line.strip()
                if d and not d.startswith("#"):
                    rows.append({"company": d, "domain": d, "sector": ""})
    return rows


def survey_one(row: dict, timeout: float = 8.0) -> dict:
    out = dict.fromkeys(FIELDS, "")
    out.update(row)
    try:
        h = handshake(row["domain"], 443, timeout)
    except (OSError, ssl.SSLError, ValueError) as e:
        out.update(reachable="no", error=str(e)[:200])
        # A TLS-1.3-only server rejects an old client, but the PQC probe builds its own TLS 1.3
        # ClientHello, so it can still answer the key-exchange question.
        pq = probe_pq_kex(row["domain"], 443, timeout)
        if pq["result"] in ("supported", "not-supported"):
            out.update(reachable="yes (probe only)", pq_kex=pq["result"], pq_detail=pq["detail"],
                       tls_version="TLSv1.3 (from probe)" if pq["result"] == "supported" else "")
        return out
    exp = h["cert_not_after"]
    out.update(
        reachable="yes", tls_version=h["version"], cipher=h["cipher"],
        cert_algorithm=h["cert_algorithm"], cert_key_size=h["cert_key_size"] or "",
        cert_sig_hash=h["cert_sig_hash"], cert_issuer=h["cert_issuer"],
        cert_expires=exp.date().isoformat(),
        days_to_expiry=(exp - dt.datetime.now(dt.timezone.utc)).days,
        intercepted="yes" if h["intercepted"] else "no",
    )
    pq = probe_pq_kex(row["domain"], 443, timeout)
    out.update(pq_kex=pq["result"], pq_detail=pq["detail"])
    if not CLIENT_TLS13:
        # This Python's TLS library cannot speak TLS 1.3, so the handshake version says nothing about
        # the server. A server that answers the PQC probe with a HelloRetryRequest does speak TLS 1.3.
        out["tls_version"] = "TLSv1.3 (from probe)" if pq["result"] == "supported" else "unknown (client lacks TLS 1.3)"
    return out


def summarise(results: list[dict]) -> dict:
    ok = [r for r in results if r["reachable"] == "yes" and r["intercepted"] == "no"]
    probe_only = [r for r in results if r["reachable"] == "yes (probe only)"]
    n = len(ok)
    pct = lambda k: round(100 * k / n) if n else 0
    algos = Counter(r["cert_algorithm"].split(" ")[0] for r in ok)
    pq_yes = sum(r["pq_kex"] == "supported" for r in ok + probe_only)
    n_pq = n + len(probe_only)
    tls13 = sum(r["tls_version"].startswith("TLSv1.3") for r in ok)
    rsa_sizes = Counter(str(r["cert_key_size"]) for r in ok if r["cert_algorithm"] == "RSA")
    return {
        "date": dt.date.today().isoformat(), "total": len(results), "measured": n,
        "unreachable": sum(r["reachable"] == "no" for r in results), "probe_only": len(probe_only),
        "intercepted": sum(r["intercepted"] == "yes" for r in results),
        "pq_measured": n_pq, "pq_kex_supported": pq_yes,
        "pq_kex_supported_pct": round(100 * pq_yes / n_pq) if n_pq else 0,
        "pq_kex_errors": sum(r["pq_kex"] == "error" for r in ok),
        "tls13": tls13, "tls13_pct": pct(tls13),
        "cert_algorithms": dict(algos), "rsa_key_sizes": dict(rsa_sizes),
        "expiring_30d": sum(isinstance(r["days_to_expiry"], int) and r["days_to_expiry"] < 30 for r in ok),
    }


def to_markdown(summary: dict, results: list[dict], title: str) -> str:
    s = summary
    lines = [f"# {title}", f"_Measured {s['date']} with qready (passive TLS handshake + PQC key-exchange probe)_", "",
             f"- Domains measured: **{s['measured']} of {s['total']}** "
             f"(unreachable: {s['unreachable']}, intercepted: {s['intercepted']})",
             f"- Hybrid post-quantum key exchange (X25519MLKEM768): **{s['pq_kex_supported']} of {s['pq_measured']} "
             f"({s['pq_kex_supported_pct']}%)**",
             f"- TLS 1.3 confirmed: {s['tls13']} of {s['measured']} ({s['tls13_pct']}%)" + ("" if CLIENT_TLS13 else " (lower bound: client could not test TLS 1.3 directly)"),
             f"- Certificate keys: " + ", ".join(f"{k} {v}" for k, v in sorted(s["cert_algorithms"].items())),
             "- All certificate keys are still classical (RSA/ECDSA); no public CA issues PQC certificates yet."
             if all(k in ("RSA", "ECDSA", "EdDSA") for k in s["cert_algorithms"]) else "",
             f"- Certificates expiring within 30 days: {s['expiring_30d']}", "",
             "| Company | Domain | TLS | PQ key exchange | Cert key |", "|---|---|---|---|---|"]
    for r in sorted(results, key=lambda r: (r["pq_kex"] != "supported", r["company"].lower())):
        if r["reachable"] != "yes":
            lines.append(f"| {r['company']} | {r['domain']} | unreachable | - | - |")
            continue
        key = f"{r['cert_algorithm']} {r['cert_key_size']}".strip()
        lines.append(f"| {r['company']} | {r['domain']} | {r['tls_version']} | {r['pq_kex']} | {key} |")
    return "\n".join(l for l in lines if l is not None) + "\n"


def run_index(domains_file: str, out_dir: str, title: str, workers: int = 8, timeout: float = 8.0,
              force: bool = False, echo=print) -> dict:
    rows = read_domains(domains_file)
    if not CLIENT_TLS13:
        echo(f"NOTE: this Python uses {ssl.OPENSSL_VERSION}, which cannot do TLS 1.3. TLS versions are "
             "inferred from the PQC probe; use Python 3.10+ from python.org or Homebrew for full results.")
    if proxy_env():
        echo("WARNING: an HTTPS proxy is configured in this environment; results may reflect the proxy.")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda r: survey_one(r, timeout), rows))
    summary = summarise(results)
    reachable = [r for r in results if r["reachable"] == "yes"]
    if reachable and summary["intercepted"] > len(reachable) / 2 and not force:
        raise RuntimeError(
            f"{summary['intercepted']} of {len(reachable)} certificates were issued by a TLS-inspecting proxy "
            f"(e.g. {next(r['cert_issuer'] for r in reachable if r['intercepted'] == 'yes')}). "
            "Results would be wrong - run from a normal home/office network without TLS inspection.")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "results.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(results)
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    (out / "summary.md").write_text(to_markdown(summary, results, title))
    return summary
