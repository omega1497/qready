"""Human-readable reports: Markdown and a self-contained HTML page."""
from __future__ import annotations

import datetime as dt
import html

from .models import Finding

LABEL = {"broken": "Broken today", "quantum-vulnerable": "Quantum-vulnerable",
         "weakened": "Weakened (Grover)", "review": "Review", "quantum-safe": "Quantum-safe"}
COLOR = {"broken": "#b42318", "quantum-vulnerable": "#c4320a", "weakened": "#b54708",
         "review": "#475467", "quantum-safe": "#067647"}


def to_markdown(target: str, findings: list[Finding], summary: dict, ai_plan: str | None = None,
                top: int = 30, coverage: dict | None = None) -> str:
    today = dt.date.today().isoformat()
    s = summary["by_status"]
    lines = [
        f"# Quantum Readiness Report: {target}",
        f"_Generated {today} by qready_",
        "",
        f"## Score: {summary['score']}/100 (grade {summary['grade']})",
        "",
        "| Status | Findings |", "|---|---|",
    ]
    for k in ("broken", "quantum-vulnerable", "weakened", "review", "quantum-safe"):
        lines.append(f"| {LABEL[k]} | {s.get(k, 0)} |")
    lines += ["", "## Migration plan (by priority)", ""]
    if not summary["plan"]:
        lines.append("No vulnerable cryptography found.")
    for i, g in enumerate(summary["plan"], 1):
        flag = " _(test code only)_" if g["test_only"] else ""
        lines.append(f"{i}. **{g['algorithm']}** ({LABEL.get(g['status'], g['status'])}, "
                     f"{g['count']} uses in {len(g['files'])} files, priority {g['max_priority']}){flag}")
        lines.append(f"   - {g['remediation']}")
        shown = ", ".join(f"`{x}`" for x in g["files"][:5])
        more = f" (+{len(g['files']) - 5} more)" if len(g["files"]) > 5 else ""
        lines.append(f"   - Files: {shown}{more}")
    if ai_plan:
        lines += ["", "## AI migration plan", "", ai_plan.strip()]
    lines += ["", f"## Top {top} findings", "", "| Priority | Algorithm | Status | Location | Evidence |",
              "|---|---|---|---|---|"]
    for f in findings[:top]:
        loc = f"{f.location}:{f.line}" if f.line else f.location
        ev = f.snippet.replace("|", "\\|")[:90]
        lines.append(f"| {f.priority} | {f.algorithm} | {LABEL.get(f.status, f.status)} | `{loc}` | `{ev}` |")
    if coverage:
        from .readiness import coverage_lines
        lines += ["", "## Not scanned", "", f"{coverage['files_scanned']} files were checked."]
        lines += [f"- {x}" for x in coverage_lines(coverage)]
    lines += ["", "---", "Deadlines: EU PQC roadmap and German BSI guideline - high-risk systems "
              "quantum-safe by end of 2030, the rest largely by 2035. Inventory is the first required step."]
    return "\n".join(lines) + "\n"


def to_html(target: str, findings: list[Finding], summary: dict, ai_plan: str | None = None,
            top: int = 50) -> str:
    e = html.escape
    s = summary["by_status"]
    score = summary["score"]
    ring = "#067647" if score >= 75 else "#b54708" if score >= 50 else "#b42318"
    tiles = "".join(
        f'<div class="tile"><div class="n" style="color:{COLOR[k]}">{s.get(k, 0)}</div>'
        f'<div class="l">{LABEL[k]}</div></div>'
        for k in ("broken", "quantum-vulnerable", "weakened", "quantum-safe"))
    plan = "".join(
        f'<li><span class="pill" style="background:{COLOR.get(g["status"], "#475467")}">'
        f'{e(LABEL.get(g["status"], g["status"]))}</span> <b>{e(g["algorithm"])}</b> '
        f'&middot; {g["count"]} uses in {len(g["files"])} files &middot; priority {g["max_priority"]}'
        f'{" &middot; <i>tests only</i>" if g["test_only"] else ""}'
        f'<p>{e(g["remediation"])}</p><p class="files">{e(", ".join(g["files"][:6]))}'
        f'{" …" if len(g["files"]) > 6 else ""}</p></li>'
        for g in summary["plan"]) or "<li>No vulnerable cryptography found.</li>"
    rows = "".join(
        f'<tr><td>{f.priority}</td><td>{e(f.algorithm)}</td>'
        f'<td style="color:{COLOR.get(f.status, "#475467")}">{e(LABEL.get(f.status, f.status))}</td>'
        f'<td><code>{e(f.location)}{":" + str(f.line) if f.line else ""}</code></td>'
        f'<td><code>{e(f.snippet[:100])}</code></td></tr>'
        for f in findings[:top])
    ai = f'<h2>AI migration plan</h2><pre class="ai">{e(ai_plan)}</pre>' if ai_plan else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Quantum Readiness Report - {e(target)}</title>
<style>
body{{font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;max-width:1000px;margin:0 auto;padding:24px;color:#101828;background:#fcfcfd}}
h1{{font-size:24px;margin:0}} h2{{font-size:18px;margin-top:32px}} .sub{{color:#667085}}
.top{{display:flex;gap:24px;align-items:center;flex-wrap:wrap;margin-top:16px}}
.score{{width:120px;height:120px;border-radius:50%;border:10px solid {ring};display:flex;flex-direction:column;align-items:center;justify-content:center}}
.score b{{font-size:34px}} .tiles{{display:flex;gap:12px;flex-wrap:wrap}}
.tile{{background:#fff;border:1px solid #eaecf0;border-radius:10px;padding:12px 16px;min-width:120px}}
.tile .n{{font-size:26px;font-weight:700}} .tile .l{{color:#667085;font-size:13px}}
ol li{{background:#fff;border:1px solid #eaecf0;border-radius:10px;padding:12px 16px;margin:8px 0}}
ol li p{{margin:6px 0 0}} .files{{color:#667085;font-size:13px}}
.pill{{color:#fff;font-size:12px;padding:2px 8px;border-radius:999px}}
table{{border-collapse:collapse;width:100%;font-size:13px;background:#fff}} td,th{{border-bottom:1px solid #eaecf0;padding:6px 8px;text-align:left;vertical-align:top}}
code{{font-size:12px;word-break:break-all}} .ai{{white-space:pre-wrap;background:#fff;border:1px solid #eaecf0;padding:16px;border-radius:10px}}
footer{{color:#667085;font-size:12px;margin-top:32px}}
</style></head><body>
<h1>Quantum Readiness Report</h1><div class="sub">{e(target)} &middot; {dt.date.today().isoformat()} &middot; qready</div>
<div class="top"><div class="score"><b>{score}</b><span>grade {summary['grade']}</span></div><div class="tiles">{tiles}</div></div>
<h2>Migration plan</h2><ol>{plan}</ol>{ai}
<h2>Top findings</h2><table><tr><th>Prio</th><th>Algorithm</th><th>Status</th><th>Location</th><th>Evidence</th></tr>{rows}</table>
<footer>EU PQC roadmap / BSI guideline: high-risk systems quantum-safe by end of 2030, remaining systems largely by 2035.
Automated scan - findings need human review.</footer>
</body></html>"""
