"""German, printable management report for the BSI TR-02102 assessment (bsi-report.html).

Self-contained HTML with A4 print styles: open it in a browser and use "Print -> Save as PDF".
"""
from __future__ import annotations

import datetime as dt
import html
from collections import OrderedDict

from .policy import DISCLAIMER_DE, VERDICT_LABEL_DE

ORDER = ["not-recommended", "hybrid-required", "acceptable-until-2031", "acceptable-until-2035",
         "recommended", "unknown"]
COLOR = {"not-recommended": "#b42318", "hybrid-required": "#b54708", "acceptable-until-2031": "#b54708",
         "acceptable-until-2035": "#175cd3", "recommended": "#067647", "unknown": "#475467"}
SHORT = {"not-recommended": "Nicht empfohlen", "hybrid-required": "Nur hybrid",
         "acceptable-until-2031": "Bis Ende 2031", "acceptable-until-2035": "Bis Ende 2035",
         "recommended": "Empfohlen", "unknown": "Nicht bewertet"}


def _date_de(iso: str | None) -> str:
    if not iso:
        return "sofort"
    try:
        return dt.date.fromisoformat(iso).strftime("%d.%m.%Y")
    except ValueError:
        return iso


def _frist(g: dict) -> str:
    if g["verdict"] == "not-recommended":
        return "sofort"
    if g["verdict"] == "recommended" or not g.get("deadline"):
        return "–"
    return _date_de(g["deadline"])


def _group(assessments: list[dict]) -> list[dict]:
    groups: "OrderedDict[tuple, dict]" = OrderedDict()
    for a in assessments:
        if a.get("source") == "dependency":
            continue  # library names are hints, not cryptographic algorithms
        key = (a["algorithm"], a["verdict"])
        g = groups.setdefault(key, {"algorithm": a["algorithm"], "verdict": a["verdict"], "deadline": a.get("deadline"),
                                    "reference": a.get("reference", ""), "note": a.get("note_de", ""),
                                    "verified": a.get("verified", True), "locations": [], "test_only": True})
        loc = f"{a['location']}:{a['line']}" if a.get("line") else a["location"]
        if loc not in g["locations"]:
            g["locations"].append(loc)
        g["test_only"] = g["test_only"] and bool(a.get("is_test"))
    return sorted(groups.values(), key=lambda g: (ORDER.index(g["verdict"]) if g["verdict"] in ORDER else 99,
                                                  g["test_only"], -len(g["locations"]), g["algorithm"].lower()))


def to_html_de(target: str, scan_summary: dict, psum: dict, assessments: list[dict],
               plan: dict | None = None) -> str:
    """German BSI report. ``plan`` comes from fixplan.build_plan; if omitted it is derived from the assessments."""
    from .fixplan import build_plan, plan_html_de
    e = html.escape
    if plan is None:
        plan = build_plan(assessments)
    today = dt.date.today().strftime("%d.%m.%Y")
    counts = psum.get("counts", {})
    groups = _group(assessments)
    score = scan_summary.get("score", 0)
    ring = "#067647" if score >= 75 else "#b54708" if score >= 50 else "#b42318"

    tiles = "".join(
        f'<div class="tile"><div class="n" style="color:{COLOR[v]}">{counts.get(v, 0)}</div>'
        f'<div class="l">{e(SHORT[v])}</div></div>' for v in ORDER if v != "hybrid-required" or counts.get(v))

    actions = [g for g in groups if g["verdict"] == "not-recommended" and not g["test_only"]]
    action_rows = "".join(
        f'<tr><td><b>{e(g["algorithm"])}</b></td><td>{len(g["locations"])}</td>'
        f'<td>{e(g["note"])}</td><td class="ref">{e(g["reference"])}</td></tr>' for g in actions) \
        or '<tr><td colspan="4">Keine nicht empfohlenen Verfahren gefunden.</td></tr>'

    def locs(g):
        shown = ", ".join(e(x) for x in g["locations"][:3])
        more = f" (+{len(g['locations']) - 3})" if len(g["locations"]) > 3 else ""
        return f"<code>{shown}</code>{more}"

    all_rows = "".join(
        f'<tr><td>{e(g["algorithm"])}{" <i>(nur Tests)</i>" if g["test_only"] else ""}</td>'
        f'<td><span class="pill" style="background:{COLOR.get(g["verdict"], "#475467")}">'
        f'{e(SHORT.get(g["verdict"], g["verdict"]))}</span></td>'
        f'<td>{_frist(g)}</td>'
        f'<td>{locs(g)}</td><td class="ref">{e(g["reference"])}{"" if g["verified"] else " ¹"}</td></tr>'
        for g in groups)

    nd = psum.get("next_deadline")
    immediate = sum(len(g["locations"]) for g in actions)
    lead = (f"Es wurden <b>{immediate} Fundstellen</b> mit Verfahren gefunden, die das BSI nicht empfiehlt. "
            "Diese sollten unabhängig von Quantencomputern zeitnah ersetzt werden." if immediate else
            "Es wurden keine Verfahren gefunden, die das BSI ausdrücklich nicht empfiehlt.")
    if nd:
        lead += f" Die nächste Frist laut BSI TR-02102 endet am <b>{_date_de(nd)}</b>."
    unverified = psum.get("unverified", 0)

    return f"""<!DOCTYPE html>
<html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Krypto-Bestandsaufnahme – {e(target)}</title>
<style>
@page {{ size: A4; margin: 16mm 14mm; }}
body {{ font: 10.5pt/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; color:#101828; max-width:900px; margin:0 auto; padding:24px; }}
h1 {{ font-size:20pt; margin:0 0 4px; }} h2 {{ font-size:13pt; margin:26px 0 8px; border-bottom:1px solid #eaecf0; padding-bottom:4px; }}
.sub {{ color:#667085; }} .top {{ display:flex; gap:24px; align-items:center; margin:18px 0; }}
.score {{ width:104px; height:104px; border-radius:50%; border:9px solid {ring}; display:flex; flex-direction:column; align-items:center; justify-content:center; flex:none; }}
.score b {{ font-size:26pt; line-height:1; }} .score span {{ font-size:9pt; color:#667085; }}
.tiles {{ display:flex; gap:8px; flex-wrap:wrap; }}
.tile {{ border:1px solid #eaecf0; border-radius:8px; padding:8px 12px; min-width:92px; }}
.tile .n {{ font-size:18pt; font-weight:700; }} .tile .l {{ font-size:8.5pt; color:#667085; }}
.lead {{ background:#f9fafb; border-left:4px solid {ring}; padding:10px 14px; border-radius:4px; }}
table {{ border-collapse:collapse; width:100%; font-size:9pt; }}
th, td {{ border-bottom:1px solid #eaecf0; padding:5px 6px; text-align:left; vertical-align:top; }}
th {{ background:#f9fafb; font-weight:600; }} tr {{ page-break-inside:avoid; }}
.ref {{ color:#475467; font-size:8.5pt; }} code {{ font-size:8pt; word-break:break-all; }}
.pill {{ color:#fff; font-size:8pt; padding:1px 7px; border-radius:999px; white-space:nowrap; }}
.timeline {{ display:flex; gap:0; margin:8px 0 4px; font-size:9pt; }}
.timeline div {{ flex:1; padding:6px 8px; border-top:4px solid; }}
.disc {{ color:#667085; font-size:8.5pt; margin-top:22px; }}
h3 {{ font-size:11pt; margin:16px 0 6px; }} ul.tiers {{ font-size:9pt; padding-left:18px; margin:8px 0; }}
table.plan td.owner {{ min-width:80px; border-left:1px dashed #d0d5dd; }}
@media print {{ body {{ padding:0; }} h2, h3 {{ page-break-after:avoid; }} }}
</style></head><body>
<h1>Krypto-Bestandsaufnahme und BSI-TR-02102-Bewertung</h1>
<div class="sub">{e(target)} · Stand {today} · erstellt mit qready</div>

<div class="top"><div class="score"><b>{score}</b><span>von 100</span></div><div class="tiles">{tiles}</div></div>
<p class="lead">{lead}</p>

<h2>Fristen laut BSI TR-02102 (Version 2026-01)</h2>
<div class="timeline">
<div style="border-color:#b42318"><b>Sofort</b><br>Nicht empfohlene Verfahren ersetzen (z. B. MD5, SHA-1, 3DES, zu kurze Schlüssel)</div>
<div style="border-color:#b54708"><b>Ende 2031</b><br>Klassische Schlüsseleinigung allein nicht mehr empfohlen (bei sehr hohem Schutzbedarf bis Ende 2030)</div>
<div style="border-color:#175cd3"><b>Ende 2035</b><br>Klassische Signaturen voraussichtlich nicht mehr allein empfohlen</div>
</div>

<h2>Handlungsbedarf: nicht empfohlene Verfahren</h2>
<table><tr><th>Verfahren</th><th>Fundstellen</th><th>Bewertung und Maßnahme</th><th>Quelle</th></tr>{action_rows}</table>

<h2>Alle bewerteten Verfahren</h2>
<table><tr><th>Verfahren</th><th>Bewertung</th><th>Frist</th><th>Fundstellen</th><th>Quelle</th></tr>{all_rows}</table>
{"<p class='ref'>¹ Bewertung nicht unmittelbar aus dem Text der TR-02102 belegt; fachlich prüfen.</p>" if unverified else ""}

{plan_html_de(plan)}

<h2>Methode und Grenzen</h2>
<p>qready durchsucht Quellcode, Konfigurationsdateien, Schlüssel, Zertifikate und Abhängigkeiten nach kryptografischen
Verfahren und prüft optional öffentlich erreichbare TLS- und SSH-Dienste passiv (normaler Verbindungsaufbau, keine Anmeldung,
keine Angriffe). Jede Fundstelle wird automatisch einer Regel der BSI TR-02102-1/-2/-4 (Version 2026-01) zugeordnet.
Die Erkennung beruht auf Mustern und kann Fundstellen übersehen oder falsch zuordnen; Einsatzkontext und Schutzbedarf
werden nicht berücksichtigt.</p>
<p class="disc">{e(DISCLAIMER_DE)}</p>
</body></html>"""
