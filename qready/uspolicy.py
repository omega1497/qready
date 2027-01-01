"""US policy mode: map findings to NIST guidance, with a separate NSA CNSA 2.0 column, in English.

Independent of the BSI engine in ``policy.py`` (which only lends its key-size inference). First match wins.

Verdicts:
  replace-now      - not acceptable in NIST-aligned systems today, or an insecure mode
  transition-2030  - quantum-vulnerable public-key crypto (the name is historical; see TIMELINE_NOTE for the current dates)
  acceptable       - no transition needed under NIST guidance
  review           - not enough information, or not a NIST-approved algorithm

The dates follow NIST's transition timelines of 30 December 2026, which replace those in NIST IR 8547. The summary of
Executive Order 14412 rests on secondary sources. Both must be checked against the primary documents before a customer relies on them. Automated assessment, not certification or legal advice.
"""
from __future__ import annotations

import datetime as dt
import html
import re
from collections import Counter

from .policy import _haystack, _infer_key_size

VERDICTS = ("replace-now", "transition-2030", "review", "acceptable")
LABEL = {"replace-now": "Replace now", "transition-2030": "Plan migration now",
         "review": "Review", "acceptable": "Acceptable"}
COLOR = {"replace-now": "#b42318", "transition-2030": "#b54708", "review": "#475467", "acceptable": "#067647"}

DISCLAIMER = ("Automated technical assessment aligned with NIST guidance. Not a certification, not proof of FIPS, CMMC "
              "or CNSA compliance, and not legal advice. FIPS 140 validation of cryptographic modules is not checked.")
TIMELINE_NOTE = ("On 30 December 2026, NIST moved its dates forward. Curves below 384 bits, such as P-256 and Ed25519, are "
                 "deprecated now and disallowed after 2027 for new protection. RSA from 2048 bits, P-384 and P-521 are "
                 "deprecated after 2028. NIST plans to disallow all of them after 2032. These dates bind US federal use; "
                 "others often follow them. Executive Order 14412 (June 2026) directs the FAR Council to propose a rule for covered "
                 "contractors with a target of 31 December 2030; it does not itself bind contractors. Confirm the "
                 "current status of the rule and the exact dates in the primary documents.")

IR = "NIST transition timelines, 30 December 2026"
A131 = "NIST SP 800-131A"

# (id, algorithm regex, max key size exclusive or None, verdict, meets CNSA 2.0, reference, action)
RULES = [
    ("intercepted", r"^n/a|^unknown", None, "review", None, "-",
     "Could not be assessed. Repeat the check from a network without TLS inspection, or review manually."),
    ("old-tls", r"^(TLSv?1(\.[01])?|SSL.*)$", None, "replace-now", False, "NIST SP 800-52 Rev. 2",
     "Disable this protocol version. Use TLS 1.3, and TLS 1.2 only where still needed."),
    ("tls", r"^TLSv?1\.[23]$", None, "acceptable", None, "NIST SP 800-52 Rev. 2",
     "Prefer TLS 1.3, which is needed for hybrid post-quantum key exchange."),
    ("sha1-kex", r"group\d+-sha1|group-exchange-sha1", None, "replace-now", False, A131,
     "Remove from KexAlgorithms. Prefer mlkem768x25519-sha256 (OpenSSH 9.9 or later)."),
    ("hmac-sha1", r"hmac-?sha-?1", None, "review", False, A131,
     "Move to HMAC-SHA-256 or stronger; NIST is retiring SHA-1."),
    ("md5", r"md5", None, "replace-now", False, "Not NIST-approved",
     "Replace with SHA-256 or stronger. For passwords use a password hash such as PBKDF2 or Argon2id."),
    ("sha1", r"^sha-?1\b|sha1", None, "replace-now", False, A131, "Replace with SHA-256 or stronger."),
    ("des", r"3?des\b|des/3des|3des", None, "replace-now", False, A131, "Replace with AES-256-GCM."),
    ("rc4", r"rc4|arcfour", None, "replace-now", False, "Not NIST-approved", "Replace with AES-256-GCM."),
    ("ecb", r"ecb", None, "replace-now", False, "Insecure mode for general data", "Replace with AES-256-GCM."),
    ("mlkem", r"ml-?kem|mlkem", None, "acceptable", "mlkem", "FIPS 203",
     "Keep. National security systems need ML-KEM-1024."),
    ("mldsa", r"ml-?dsa|mldsa", None, "acceptable", "mldsa", "FIPS 204",
     "Keep. National security systems need ML-DSA-87."),
    ("slhdsa", r"slh-?dsa", None, "acceptable", False, "FIPS 205", "Keep. Not part of CNSA 2.0."),
    ("sntrup", r"sntrup", None, "review", False, "Not NIST-approved",
     "Protects against stored traffic, but prefer an ML-KEM key exchange for NIST alignment."),
    ("rsa-short", r"^(rsa|dh)\b", 2048, "replace-now", False, A131,
     "Key is shorter than 2048 bits. Replace now, then plan the post-quantum migration."),
    ("dsa", r"^(dsa|ssh-dss)\b", None, "replace-now", False, "FIPS 186-5",
     "No longer approved for creating signatures. Replace the key."),
    ("ec-short", r"^(ecdsa|ecdh|ec)\b", 224, "replace-now", False, A131, "Curve is too small. Replace now."),
    ("kex", r"^(ecdh|dh|x25519|x448|diffie|curve25519)", None, "transition-2030", False, IR,
     "First priority, because recorded traffic can be decrypted later. Enable hybrid ML-KEM (X25519MLKEM768 in TLS, "
     "mlkem768x25519-sha256 in SSH)."),
    ("rsa", r"^rsa\b", None, "transition-2030", False, IR,
     "Key transport: move to ML-KEM. Signatures and certificates: plan ML-DSA and make the algorithm configurable."),
    ("ec-signature", r"^(ecdsa|eddsa|ed25519|ed448)", None, "transition-2030", False, IR,
     "Plan migration to ML-DSA and make the algorithm configurable."),
    ("aes256", r"aes-?256", None, "acceptable", True, "FIPS 197", "Keep."),
    ("aes", r"aes-?(128|192)", None, "acceptable", False, "FIPS 197",
     "Acceptable under NIST guidance. National security systems need AES-256."),
    ("chacha", r"chacha", None, "review", False, "Not NIST-approved", "Use AES-256-GCM where FIPS validation is required."),
]


def assess_us(f) -> dict:
    """Assess one Finding. Does not modify it."""
    algorithm = (f.algorithm or "").strip()
    text = _haystack(f)
    size = f.key_size or _infer_key_size(algorithm, text)
    base = {"algorithm": algorithm, "location": f.location, "line": f.line, "source": f.source, "key_size": size,
            "is_test": f.is_test, "policy": "us"}
    if f.source == "dependency":
        return {**base, "rule": "dependency", "verdict": "review", "cnsa2": None, "reference": "-",
                "action": "Check how this cryptography library is used."}
    if f.source == "key-material" and "PRIVATE KEY" in (f.snippet or "").upper():
        return {**base, "rule": "private-key-file", "verdict": "replace-now", "cnsa2": None, "reference": "Key management",
                "action": "Private key stored with the scanned files. If it is in a repository, treat it as exposed: "
                          "remove it, replace the key and reissue any certificate."}
    for rid, pattern, below, verdict, cnsa, ref, action in RULES:
        if not re.search(pattern, algorithm, re.I) or (below and not (size and size < below)):
            continue
        if cnsa == "mlkem":
            cnsa = bool(re.search(r"ml-?kem-?1024", text, re.I))
        elif cnsa == "mldsa":
            cnsa = bool(re.search(r"ml-?dsa-?87", text, re.I))
        if rid == "rsa" and size is None:
            action += " Key size not detected: confirm it is at least 2048 bits."
        return {**base, "rule": rid, "verdict": verdict, "cnsa2": cnsa, "reference": ref, "action": action}
    return {**base, "rule": "fallback", "verdict": "review", "cnsa2": None, "reference": "-",
            "action": "Not covered by this policy. Review manually."}


def assess_all(findings) -> list[dict]:
    out = []
    for f in findings:
        a = assess_us(f)
        f.extra["policy"] = {k: a[k] for k in ("policy", "rule", "verdict", "cnsa2", "reference")}
        out.append(a)
    return out


def group(assessments: list[dict]) -> list[dict]:
    """One row per algorithm and rule, most urgent first; test-only rows last within a verdict."""
    rows: dict[tuple, dict] = {}
    for a in assessments:
        if a["source"] == "dependency":
            continue
        g = rows.setdefault((a["algorithm"], a["rule"], a["cnsa2"], a["action"]), {**a, "locations": [], "sources": [], "is_test": True})
        loc = f"{a['location']}:{a['line']}" if a["line"] else a["location"]
        if loc not in g["locations"]:
            g["locations"].append(loc)
        if a["source"] not in g["sources"]:
            g["sources"].append(a["source"])
        g["is_test"] = g["is_test"] and a["is_test"]
    return sorted(rows.values(), key=lambda g: (VERDICTS.index(g["verdict"]), g["is_test"], g["rule"] != "kex",
                                                -len(g["locations"]), g["algorithm"]))


def summary(assessments: list[dict]) -> dict:
    """Counts exclude dependency hints and test code."""
    live = [a for a in assessments if a["source"] != "dependency" and not a["is_test"]]
    c = Counter(a["verdict"] for a in live)
    return {"policy": "us", "counts": {v: c.get(v, 0) for v in VERDICTS}, "disclaimer": DISCLAIMER}


def _cnsa(v) -> str:
    return "n/a" if v is None else "Yes" if v else "No"


def to_markdown(target: str, assessments: list[dict]) -> str:
    def cell(s):
        return str(s).replace("|", "\\|").replace("\n", " ")
    c = summary(assessments)["counts"]
    lines = [f"# Cryptographic inventory: {target}", "", f"_{dt.date.today().isoformat()}, NIST-aligned, created with qready_",
             "", "| Result | Findings outside tests |", "|---|---|"]
    lines += [f"| {LABEL[v]} | {c[v]} |" for v in VERDICTS]
    lines += ["", "## Timeline", "", TIMELINE_NOTE, "", "## Action plan", "",
              "| Result | Algorithm | Action | Locations | Reference | Meets CNSA 2.0 |", "|---|---|---|---|---|---|"]
    for g in group(assessments):
        lines.append("| " + " | ".join(cell(x) for x in (
            LABEL[g["verdict"]], g["algorithm"] + (" (tests only)" if g["is_test"] else ""), g["action"],
            ", ".join(g["locations"]), g["reference"], _cnsa(g["cnsa2"]))) + " |")
    lines += ["", "CNSA 2.0 applies to US national security systems. Other organizations can treat it as information.",
              "", "Detection is pattern-based: it can miss cryptography or misclassify it.", "", DISCLAIMER, ""]
    return "\n".join(lines)


def to_html(target: str, score: int, assessments: list[dict]) -> str:
    e = html.escape
    c = summary(assessments)["counts"]
    tiles = "".join(f'<div class="tile"><b style="color:{COLOR[v]}">{c[v]}</b>{LABEL[v]}</div>' for v in VERDICTS)
    rows = "".join(
        f'<tr><td><span class="pill" style="background:{COLOR[g["verdict"]]}">{LABEL[g["verdict"]]}</span></td>'
        f'<td><b>{e(g["algorithm"])}</b>{" (tests only)" if g["is_test"] else ""}</td><td>{e(g["action"])}</td>'
        f'<td><code>{e(", ".join(g["locations"][:4]))}</code>'
        f'{" +%d more" % (len(g["locations"]) - 4) if len(g["locations"]) > 4 else ""}</td>'
        f'<td>{e(g["reference"])}</td><td>{_cnsa(g["cnsa2"])}</td></tr>' for g in group(assessments))
    lead = (f"{c['replace-now']} findings need replacing now, independent of quantum computers. "
            f"{c['transition-2030']} rely on public-key cryptography that needs a post-quantum migration plan.")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cryptographic inventory: {e(target)}</title><style>
@page {{ size: letter; margin: 14mm; }}
body {{ font: 15px/1.5 system-ui,sans-serif; color:#101828; max-width:980px; margin:auto; padding:24px; }}
h1 {{ font-size:27px; margin:0; }} h2 {{ font-size:18px; margin:28px 0 8px; }} .sub {{ color:#475467; }}
.tiles {{ display:flex; gap:10px; flex-wrap:wrap; margin:20px 0; }}
.tile {{ border:1px solid #d0d5dd; border-radius:8px; padding:10px 14px; min-width:120px; font-size:13px; }}
.tile b {{ display:block; font-size:26px; }} .wrap {{ overflow-x:auto; }}
table {{ border-collapse:collapse; width:100%; font-size:13px; }} tr {{ break-inside:avoid; }}
th,td {{ border-bottom:1px solid #d0d5dd; padding:7px; text-align:left; vertical-align:top; }} th {{ background:#f2f4f7; }}
code {{ font-size:12px; overflow-wrap:anywhere; }} .pill {{ color:#fff; border-radius:9px; padding:2px 8px; font-size:12px; white-space:nowrap; }}
@media print {{ body {{ padding:0; font-size:12px; }} .pill {{ print-color-adjust:exact; -webkit-print-color-adjust:exact; }} }}
</style></head><body>
<h1>Cryptographic inventory</h1><div class="sub">{e(target)}, {dt.date.today().isoformat()}, NIST-aligned, created with qready</div>
<div class="tiles"><div class="tile"><b>{score}/100</b>Readiness score</div>{tiles}</div>
<p>{lead}</p>
<h2>Timeline</h2><p>{e(TIMELINE_NOTE)}</p>
<h2>Action plan</h2><div class="wrap"><table><tr><th>Result</th><th>Algorithm</th><th>Action</th><th>Locations</th><th>Reference</th><th>Meets CNSA 2.0</th></tr>{rows}</table></div>
<p class="sub">Counts exclude tests and library hints. CNSA 2.0 applies to US national security systems; other organizations can treat it as information.</p>
<h2>Method and limits</h2><p>qready searches code, configuration, keys, certificates and dependencies, and can passively check TLS and SSH servers. Detection is pattern-based: it can miss cryptography or misclassify it.</p>
<p class="sub">{e(DISCLAIMER)}</p></body></html>"""
