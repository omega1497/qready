"""Quantum Readiness Report: a client-ready English report built on the US policy mode.

The rules engine decides what is found and how urgent it is. AI (optional) only writes: a management summary, plain
language per finding, and the order *within* an urgency level. Its output is checked against the findings and saved to
explanations.json, so a person can review and edit it before the report goes to a client.
"""
from __future__ import annotations

import datetime as dt
import html
import re

from . import uspolicy
from .uspolicy import COLOR, LABEL, VERDICTS

EFFORT = {"S": "Small: hours to days", "M": "Medium: days to weeks", "L": "Large: a planned project"}
TEXT_FIELDS = ("meaning", "why_it_matters", "first_step")


def _title(g: dict) -> str:
    """The algorithm name, plus what sets this row apart from other rows with the same algorithm."""
    if g["rule"] == "private-key-file":
        return f"{g['algorithm']} private key stored with the files"
    if g["rule"] == "rsa-short" and g["key_size"]:
        return f"{g['algorithm']}, {g['key_size']} bit"
    if g["rule"] == "rsa" and not g["key_size"] and g["algorithm"] == "RSA":
        return "RSA, key size not detected"
    return g["algorithm"]


def items(assessments: list[dict]) -> list[dict]:
    """Grouped findings with an id that stays the same when the report is rebuilt from the same scan."""
    out, seen = [], {}
    for g in uspolicy.group(assessments):
        base = re.sub(r"[^a-z0-9]+", "-", f"{g['rule']}-{g['algorithm']}".lower()).strip("-")
        seen[base] = seen.get(base, 0) + 1
        out.append({**g, "title": _title(g), "id": base if seen[base] == 1 else f"{base}-{seen[base]}"})
    return out


def check_explanations(data: dict, rows: list[dict]) -> dict:
    """Validate explanations against the findings. Raises ValueError if anything is missing, unknown or doubled."""
    try:
        summary, entries = data["executive_summary"], data["findings"]
        ids = [e["id"] for e in entries]
        texts = [summary] + [e[k] for e in entries for k in TEXT_FIELDS]
        efforts = [e["effort"] for e in entries]
    except (KeyError, TypeError) as e:
        raise ValueError(f"explanations are incomplete: {e}") from e
    known = {r["id"] for r in rows}
    if len(ids) != len(set(ids)):
        raise ValueError("explanations contain a finding twice")
    if set(ids) != known:
        raise ValueError(f"explanations do not match the scan (unknown: {sorted(set(ids) - known)}, "
                         f"missing: {sorted(known - set(ids))})")
    if not all(isinstance(t, str) and t.strip() for t in texts):
        raise ValueError("explanations contain an empty text")
    if not all(x in EFFORT for x in efforts):
        raise ValueError("effort must be S, M or L")
    return data


ANSWER_STATUS = {"answered": "Answered", "needs-input": "Needs your input"}


def check_answers(data: dict, rows: list[dict], questions: list[str] | None = None) -> dict:
    """Validate drafted or edited answers. Raises ValueError if they do not fit the questions or the findings."""
    try:
        entries = data["answers"]
        texts = [e[k] for e in entries for k in ("question", "answer")]
        statuses = [e["status"] for e in entries]
        used = {i for e in entries for i in e["finding_ids"]}
    except (KeyError, TypeError) as e:
        raise ValueError(f"answers are incomplete: {e}") from e
    if not entries or not all(isinstance(t, str) and t.strip() for t in texts):
        raise ValueError("answers contain an empty text")
    if questions is not None and [e["question"] for e in entries] != questions:
        raise ValueError("the answers do not match the questions")
    if not all(s in ANSWER_STATUS for s in statuses):
        raise ValueError("status must be answered or needs-input")
    unknown = used - {r["id"] for r in rows}
    if unknown:
        raise ValueError(f"answers refer to unknown findings: {sorted(unknown)}")
    return data


_SKIPPED = (("folders", "Folders left out (hidden, or third-party and build folders)"), ("too_large", "Files over 1 MB"),
            ("long_lines", "Files with very long lines, which were only partly read"),
            ("unreadable", "Files that could not be read as text"), ("links", "Links to other files"))


def skipped_count(cov: dict) -> int:
    return sum(len(cov[k]) for k, _ in _SKIPPED) + sum(cov["other_types"].values())


def coverage_lines(cov: dict, limit: int = 20) -> list[str]:
    """What a scan left out, as plain sentences."""
    out = []
    for key, label in _SKIPPED:
        names = cov[key]
        if names:
            more = f" and {len(names) - limit} more" if len(names) > limit else ""
            out.append(f"{label}: {', '.join(names[:limit])}{more}.")
    if cov["other_types"]:
        kinds = sorted(cov["other_types"].items(), key=lambda x: (-x[1], x[0]))
        more = f" and {len(kinds) - limit} more types" if len(kinds) > limit else ""
        out.append("File types that are not checked: " + ", ".join(f"{k} ({n})" for k, n in kinds[:limit]) + more + ".")
    if cov["marked_non_security"]:
        out.append(f"{cov['marked_non_security']} Python hash calls that the code marks as not used for security "
                   "(usedforsecurity=False). They are not listed as findings.")
    return out


def ordered(rows: list[dict], explanations: dict | None) -> list[dict]:
    """Attach explanations and apply their order, but never across urgency levels or ahead of non-test findings."""
    if not explanations:
        return rows
    rank = {e["id"]: (i, e) for i, e in enumerate(explanations["findings"])}
    merged = [{**r, **{k: rank[r["id"]][1][k] for k in (*TEXT_FIELDS, "effort")}} for r in rows]
    return sorted(merged, key=lambda r: (VERDICTS.index(r["verdict"]), r["is_test"], rank[r["id"]][0]))


def default_summary(counts: dict) -> str:
    return (f"{counts['replace-now']} findings should be replaced now, independent of quantum computers. "
            f"{counts['transition-2030']} rely on public-key cryptography that needs a post-quantum migration plan. "
            "Start with the first group, then protect key exchange, because recorded traffic can be decrypted later.")


def _locations(r: dict) -> str:
    extra = len(r["locations"]) - 4
    return ", ".join(r["locations"][:4]) + (f" +{extra} more" if extra > 0 else "")


def _roadmap(rows: list[dict]) -> list[tuple[str, str]]:
    def names(pred):
        return ", ".join(dict.fromkeys(r["title"] for r in rows if not r["is_test"] and pred(r)))
    steps = [
        ("First 30 days", "Replace what is already unsafe", names(lambda r: r["verdict"] == "replace-now")),
        ("Within 90 days", "Turn on hybrid post-quantum key exchange where your software supports it",
         names(lambda r: r["verdict"] == "transition-2030" and r["rule"] == "kex")),
        ("Plan now, NIST dates from the end of 2027", "Move signatures, certificates and key transport",
         names(lambda r: r["verdict"] == "transition-2030" and r["rule"] != "kex")),
    ]
    return [(when, f"{what}: {which}.") for when, what, which in steps if which]


def to_html(company: str, score: int, assessments: list[dict], explanations: dict | None = None,
            ai_used: bool = False, notice: str = "", coverage: dict | None = None, answers: dict | None = None,
            reviewed_by: str = "") -> str:
    e = html.escape
    rows = ordered(items(assessments), explanations)
    counts = uspolicy.summary(assessments)["counts"]
    lead = explanations["executive_summary"] if explanations else default_summary(counts)
    tiles = "".join(f'<div class="tile"><b style="color:{COLOR[v]}">{counts[v]}</b>{LABEL[v]}</div>' for v in VERDICTS)

    cards = []
    for n, r in enumerate((r for r in rows if r["verdict"] != "acceptable"), 1):
        text = ""
        if explanations:
            text = (f'<p>{e(r["meaning"])}</p><p><b>Why it matters:</b> {e(r["why_it_matters"])}</p>'
                    f'<p><b>First step:</b> {e(r["first_step"])}</p>')
        effort = f' <span class="sub">Effort: {EFFORT[r["effort"]]}</span>' if explanations else ""
        cards.append(
            f'<section class="card"><h3>{n}. {e(r["title"])}{" (tests only)" if r["is_test"] else ""}</h3>'
            f'<p><span class="pill" style="background:{COLOR[r["verdict"]]}">{LABEL[r["verdict"]]}</span>{effort}</p>{text}'
            f'<p><b>Required change:</b> {e(r["action"])}</p>'
            f'<p class="sub">Found in <code>{e(_locations(r))}</code><br>Reference: {e(r["reference"])}</p></section>')
    good = "".join(f'<li><b>{e(r["title"])}</b>: {e(r["action"])}</li>' for r in rows if r["verdict"] == "acceptable")
    road = "".join(f"<tr><th>{w}</th><td>{e(t)}</td></tr>" for w, t in _roadmap(rows))
    how = ("A rules engine found and rated every item. AI drafted the management summary, the explanations, the effort "
           "estimates and the order within each urgency level. The AI received algorithm names, ratings and counts, but no "
           "source code, keys, file names, host names or company name."
           if ai_used else "A rules engine found and rated every item. No AI was used for this report.")
    title = "Supplier Cryptography Evidence Pack" if answers else "Quantum Readiness Report"
    qa = ""
    if answers:
        names = {r["id"]: r["title"] for r in rows}
        open_count = sum(a["status"] == "needs-input" for a in answers["answers"])
        qa = ("<h2>Draft answers for your customer</h2>"
              + (f"<p>{open_count} of {len(answers['answers'])} answers need information that a scan cannot show.</p>" if open_count else "")
              + "".join(
                  f'<section class="card"><h3>{e(a["question"])}</h3><p><span class="pill" style="background:'
                  f'{COLOR["acceptable" if a["status"] == "answered" else "transition-2030"]}">{ANSWER_STATUS[a["status"]]}</span></p>'
                  f'<p>{e(a["answer"])}</p>'
                  + (f'<p class="sub">Based on: {e(", ".join(dict.fromkeys(names[i] for i in a["finding_ids"])))}</p>' if a["finding_ids"] else "")
                  + "</section>" for a in answers["answers"]))
        if ai_used:
            how += " AI also drafted the answers, from the same data and the customer's questions."
    if coverage is None:
        scope = "<p>A list of skipped files was not supplied with these results.</p>"
    elif coverage["files_scanned"] or skipped_count(coverage):
        scope = (f"<p>{coverage['files_scanned']} files were checked. Programs, containers and network equipment are not covered.</p>"
                 + "".join(f"<p class=\"sub\">{e(x)}</p>" for x in coverage_lines(coverage)))
    else:
        scope = "<p>Only public servers were checked. Source code and settings files were not part of this scan.</p>"
    review = (f"Reviewed by {e(reviewed_by)}." if reviewed_by else
              "Draft. Not yet reviewed by a person." if explanations or answers else "")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}: {e(company)}</title><style>
@page {{ size: letter; margin: 15mm; }}
body {{ font:16px/1.55 system-ui,sans-serif; color:#101828; max-width:820px; margin:auto; padding:28px 20px; }}
h1 {{ font-size:30px; line-height:1.2; margin:0 0 4px; }} h2 {{ font-size:21px; margin:36px 0 10px; }} h3 {{ font-size:17px; margin:0; }}
.sub {{ color:#475467; font-size:14px; }} .notice {{ background:#f2f4f7; padding:10px 14px; border-radius:8px; }}
.tiles {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:10px; margin:22px 0; }}
.tile {{ border:1px solid #d0d5dd; border-radius:8px; padding:10px 14px; font-size:13px; }} .tile b {{ display:block; font-size:27px; }}
.card {{ border:1px solid #d0d5dd; border-radius:8px; padding:16px 18px; margin:12px 0; break-inside:avoid; }} .card p {{ margin:8px 0 0; }}
table {{ border-collapse:collapse; width:100%; }} th,td {{ border-bottom:1px solid #d0d5dd; padding:9px 12px 9px 0; text-align:left; vertical-align:top; }}
th {{ width:9.5em; }} code {{ font-size:13px; overflow-wrap:anywhere; }}
.pill {{ color:#fff; border-radius:9px; padding:2px 9px; font-size:12px; white-space:nowrap; print-color-adjust:exact; -webkit-print-color-adjust:exact; }}
@media print {{ body {{ padding:0; font-size:12.5px; }} h2 {{ break-after:avoid; }} }}
</style></head><body>
<h1>{title}</h1><div class="sub">{e(company)}, {dt.date.today().isoformat()}{f". {review}" if review else ""}</div>
{f'<p class="notice">{e(notice)}</p>' if notice else ""}
<div class="tiles"><div class="tile"><b>{score}/100</b>Readiness score</div>{tiles}</div>
<h2>Summary for management</h2><p>{e(lead)}</p>
{f"<h2>Roadmap</h2><table>{road}</table>" if road else ""}
{qa}
<h2>What to fix, in order</h2>{"".join(cards) or "<p>Nothing to fix was found.</p>"}
{f"<h2>Already acceptable</h2><ul>{good}</ul>" if good else ""}
<h2>What was not scanned</h2>{scope}
<h2>Dates behind this report</h2><p>{e(uspolicy.TIMELINE_NOTE)}</p>
<h2>Method and limits</h2><p>{how}</p>
<p>Detection is pattern-based: it can miss cryptography or misclassify it. Counts in the tiles exclude test code and library hints. The roadmap dates are suggestions, except where a reference is named.</p>
<p class="sub">{e(uspolicy.DISCLAIMER)}</p></body></html>"""
