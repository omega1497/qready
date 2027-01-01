"""qready command-line interface."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import click

from . import __version__
from .scanner import new_coverage, scan_path, without_source
from .tls import check_tls
from .risk import prioritise, summarise
from .cbom import to_cbom
from .report import to_markdown, to_html


@click.group()
@click.version_option(__version__)
def main():
    """qready - find quantum-vulnerable cryptography and plan the migration."""


def _collect(path, tls_targets, ssh_targets, include_tests):
    """Shared scan pipeline for `scan` and `plan`: returns (findings, target label, what was not scanned)."""
    if not path and not tls_targets and not ssh_targets:
        raise click.UsageError("Give a PATH and/or at least one --tls or --ssh host")
    findings = []
    coverage = new_coverage()
    target_parts = []
    if path:
        click.echo(f"Scanning {path} ...", err=True)
        findings += scan_path(path, coverage)
        target_parts.append(Path(path).resolve().name)
    for t in ssh_targets:
        from .sshprobe import check_ssh
        host, _, port = t.partition(":")
        click.echo(f"Checking SSH {host}:{port or 22} ...", err=True)
        findings += check_ssh(host, int(port or 22))
        target_parts.append(f"ssh:{host}")
    for t in tls_targets:
        host, _, port = t.partition(":")
        click.echo(f"Checking TLS {host}:{port or 443} ...", err=True)
        findings += check_tls(host, int(port or 443))
        target_parts.append(host)
    if not include_tests:
        findings = [f for f in findings if not f.is_test]
    from .readiness import skipped_count
    if skipped_count(coverage):
        click.echo(f"{coverage['files_scanned']} files checked, {skipped_count(coverage)} files or folders not checked.", err=True)
    return findings, " + ".join(target_parts), coverage


def _write_plan(out: Path, plan: dict, target: str) -> None:
    from .fixplan import fix_plan_markdown, plan_to_json
    (out / "fix-plan.json").write_text(json.dumps(plan_to_json(plan, target), indent=2, ensure_ascii=False),
                                       encoding="utf-8")
    (out / "fix-plan.md").write_text(fix_plan_markdown(plan, target), encoding="utf-8")


@main.command()
@click.argument("path", type=click.Path(exists=True), required=False)
@click.option("--tls", "tls_targets", multiple=True, help="host[:port] to check live TLS (repeatable)")
@click.option("--ssh", "ssh_targets", multiple=True, help="host[:port] to check a live SSH server (repeatable)")
@click.option("--out", "out_dir", type=click.Path(), default="qready-report", show_default=True)
@click.option("--include-tests/--exclude-tests", default=True, show_default=True,
              help="Include findings in test/example code (they get low priority).")
@click.option("--ai", "use_ai", is_flag=True, help="Generate an AI migration plan (needs ANTHROPIC_API_KEY).")
@click.option("--no-paths", is_flag=True, help="With --ai: do not send file paths to the AI.")
@click.option("--policy", type=click.Choice(["none", "bsi", "us"]), default="none", show_default=True,
              help="Assess findings against a policy (bsi = BSI TR-02102, German; "
                   "us = NIST with CNSA 2.0 column, English us-report.html).")
@click.option("--fail-on", type=click.Choice(["none", "broken", "quantum-vulnerable"]), default="none",
              show_default=True, help="Exit code 1 if such findings exist outside tests (for CI).")
def scan(path, tls_targets, ssh_targets, out_dir, include_tests, use_ai, no_paths, policy, fail_on):
    """Scan PATH (repo or folder) and/or live TLS endpoints."""
    findings, target, coverage = _collect(path, tls_targets, ssh_targets, include_tests)

    findings = prioritise(findings)
    summary = summarise(findings)
    from .fixplan import build_plan
    # The fix plan carries BSI deadlines, so it must not leak into US deliverables.
    plan = build_plan(findings) if policy != "us" else None
    us = None
    if policy == "us":
        from . import uspolicy
        us = uspolicy.assess_all(findings)
    for f, fix in zip(findings, plan["per_finding"] if plan else []):
        if fix:
            f.extra["fix"] = {k: fix[k] for k in ("fix_rule", "tier", "frist")}

    ai_plan = None
    if use_ai:
        from .ai import generate_plan
        try:
            click.echo("Generating AI migration plan ...", err=True)
            ai_plan = generate_plan(summary, include_paths=not no_paths)
        except Exception as e:  # keep the scan useful even if AI fails
            click.echo(f"AI plan skipped: {e}", err=True)

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "cbom.json").write_text(json.dumps(to_cbom(findings, target, plan), indent=2))
    (out / "findings.json").write_text(json.dumps([f.to_dict() for f in findings], indent=2))
    (out / "coverage.json").write_text(json.dumps(coverage, indent=2), encoding="utf-8")
    md = to_markdown(target, findings, summary, ai_plan, coverage=coverage)
    if policy == "bsi":
        from .policy import apply_policy, policy_summary, policy_markdown_de
        assessments = apply_policy(findings, "bsi")
        psum = policy_summary(assessments)
        bsi_md = policy_markdown_de(psum, assessments, target, plan=plan)
        (out / "bsi-report.md").write_text(bsi_md, encoding="utf-8")
        from .bsireport import to_html_de
        (out / "bsi-report.html").write_text(to_html_de(target, summary, psum, assessments, plan=plan), encoding="utf-8")
        md += "\n" + bsi_md
        _write_plan(out, plan, target)
        c = psum["counts"]
        click.echo(f"BSI TR-02102: not recommended {c.get('not-recommended', 0)}, "
                   f"acceptable until 2031 {c.get('acceptable-until-2031', 0)}, "
                   f"until 2035 {c.get('acceptable-until-2035', 0)}, recommended {c.get('recommended', 0)}", err=True)
    if us is not None:
        (out / "us-report.md").write_text(uspolicy.to_markdown(target, us), encoding="utf-8")
        (out / "us-report.html").write_text(uspolicy.to_html(target, summary["score"], us), encoding="utf-8")
        us_summary = uspolicy.summary(us)
        (out / "us-policy.json").write_text(json.dumps({"summary": us_summary, "assessments": us}, indent=2),
                                            encoding="utf-8")
        c = us_summary["counts"]
        click.echo(f"US policy: replace now {c['replace-now']}, migrate by 2030 {c['transition-2030']}, "
                   f"review {c['review']}, acceptable {c['acceptable']}", err=True)
    (out / "report.md").write_text(md, encoding="utf-8")
    (out / "report.html").write_text(to_html(target, findings, summary, ai_plan))

    s = summary["by_status"]
    click.echo(f"\nQuantum readiness: {summary['score']}/100 (grade {summary['grade']})")
    click.echo(f"  broken: {s.get('broken', 0)}  quantum-vulnerable: {s.get('quantum-vulnerable', 0)}  "
               f"weakened: {s.get('weakened', 0)}  quantum-safe: {s.get('quantum-safe', 0)}")
    for g in summary["plan"][:5]:
        click.echo(f"  -> {g['algorithm']}: {g['count']} uses in {len(g['files'])} files (priority {g['max_priority']})")
    click.echo(f"\nReports written to {out}/ (report.html, report.md, cbom.json, findings.json" + (", bsi-report.html, fix-plan.md" if policy == "bsi" else ", us-report.html, us-report.md, us-policy.json" if policy == "us" else "") + ")")

    if fail_on != "none":
        bad = {"broken"} if fail_on == "broken" else {"broken", "quantum-vulnerable"}
        if any(f.status in bad and not f.is_test for f in findings):
            sys.exit(1)


@main.command()
@click.argument("path", type=click.Path(exists=True), required=False)
@click.option("--tls", "tls_targets", multiple=True, help="host[:port] to check live TLS (repeatable)")
@click.option("--ssh", "ssh_targets", multiple=True, help="host[:port] to check a live SSH server (repeatable)")
@click.option("--out", "out_dir", type=click.Path(), default="qready-plan", show_default=True)
@click.option("--include-tests/--exclude-tests", default=False, show_default=True,
              help="Include findings in test/example code in the plan.")
@click.option("--openssl-version", default=None, metavar="VERSION",
              help="OpenSSL version linked by the web server (from `nginx -V`), enables the Tier A/B gate.")
@click.option("--openssh-version", default=None, metavar="VERSION",
              help="OpenSSH version on the server (from `ssh -V`), enables the Tier A/B gate.")
def plan(path, tls_targets, ssh_targets, out_dir, include_tests, openssl_version, openssh_version):
    """Write a German remediation plan (Maßnahmenplan) for PATH and/or live hosts. Changes no files."""
    from .fixplan import build_plan
    findings, target, coverage = _collect(path, tls_targets, ssh_targets, include_tests)
    findings = prioritise(findings)
    context = {k: v for k, v in (("openssl", openssl_version), ("openssh", openssh_version)) if v}
    p = build_plan(findings, context)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    _write_plan(out, p, target)
    c = p["counts"]
    click.echo(f"\nMaßnahmenplan: Tier A {c['A']} (sicher automatisierbar), Tier B {c['B']} (Patch mit Prüfung), "
               f"Tier C {c['C']} (Planung/Beratung)")
    click.echo(f"Plan written to {out}/ (fix-plan.md, fix-plan.json). No scanned files were modified.")


@main.command()
@click.argument("path", type=click.Path(exists=True), required=False)
@click.option("--tls", "tls_targets", multiple=True, help="host[:port] to check live TLS (repeatable)")
@click.option("--ssh", "ssh_targets", multiple=True, help="host[:port] to check a live SSH server (repeatable)")
@click.option("--findings", "findings_file", type=click.Path(exists=True, dir_okay=False),
              help="Build the report from a findings.json instead of scanning, e.g. one sent by a customer.")
@click.option("--company", default=None, help="Name on the report (default: the scan target).")
@click.option("--ai", "use_ai", is_flag=True,
              help="Let Claude draft the explanations. Sends algorithm names, ratings and counts only.")
@click.option("--explanations", type=click.Path(exists=True, dir_okay=False),
              help="Use a reviewed explanations.json from an earlier --ai run instead of calling the AI.")
@click.option("--questions", type=click.Path(exists=True, dir_okay=False),
              help="With --ai: text file with a customer's questions, one per line. AI drafts the answers. "
                   "The questions are sent as written.")
@click.option("--answers", type=click.Path(exists=True, dir_okay=False),
              help="Use a reviewed answers.json from an earlier --questions run.")
@click.option("--reviewed-by", default="", help="Name of the person who checked the report. Without it, drafts are marked as drafts.")
@click.option("--notice", default="", help="Extra note at the top, e.g. for a sample report.")
@click.option("--out", "out_dir", type=click.Path(), default="qready-readiness", show_default=True)
def report(path, tls_targets, ssh_targets, findings_file, company, use_ai, explanations, questions, answers, reviewed_by,
           notice, out_dir):
    """Write a client-ready Quantum Readiness Report (English, NIST-aligned)."""
    from . import readiness, uspolicy
    if use_ai and explanations:
        raise click.UsageError("Use either --ai or --explanations")
    if questions and not use_ai:
        raise click.UsageError("--questions needs --ai")
    if answers and use_ai:
        raise click.UsageError("Use either --ai or --answers")
    if reviewed_by and use_ai:
        raise click.UsageError("Review the drafts first, then run again with --explanations or --answers and --reviewed-by")
    if findings_file:
        if path or tls_targets or ssh_targets:
            raise click.UsageError("Use either --findings or a scan target")
        from .models import Finding
        try:
            findings = [Finding(**d) for d in json.loads(Path(findings_file).read_text(encoding="utf-8"))]
        except (TypeError, ValueError) as e:
            raise click.ClickException(f"Not a qready findings file: {e}")
        target = Path(findings_file).resolve().parent.name
        notes = Path(findings_file).with_name("coverage.json")
        try:
            coverage = {**new_coverage(), **json.loads(notes.read_text(encoding="utf-8"))} if notes.exists() else None
        except (TypeError, ValueError) as e:
            raise click.ClickException(f"Not a qready coverage file: {e}")
    else:
        findings, target, coverage = _collect(path, tls_targets, ssh_targets, True)
    findings = prioritise(findings)
    score = summarise(findings)["score"]
    assessments = uspolicy.assess_all(findings)
    rows = readiness.items(assessments)
    texts = replies = None
    try:
        if answers:
            replies = readiness.check_answers(json.loads(Path(answers).read_text(encoding="utf-8")), rows)
        elif questions:
            from .ai import answer
            asked = [q.strip() for q in Path(questions).read_text(encoding="utf-8").splitlines() if q.strip()]
            if not asked:
                raise ValueError("the questions file is empty")
            click.echo("Drafting answers with AI ...", err=True)
            replies = answer(rows, uspolicy.summary(assessments)["counts"], asked, coverage)
        if explanations:
            texts = readiness.check_explanations(json.loads(Path(explanations).read_text(encoding="utf-8")), rows)
        elif use_ai and rows:
            from .ai import explain
            click.echo("Drafting explanations with AI ...", err=True)
            texts = explain(rows, uspolicy.summary(assessments)["counts"])
    except (RuntimeError, ValueError) as e:
        raise click.ClickException(f"Explanations or answers not usable: {e}")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if texts:
        (out / "explanations.json").write_text(json.dumps(texts, indent=2, ensure_ascii=False), encoding="utf-8")
    if replies:
        (out / "answers.json").write_text(json.dumps(replies, indent=2, ensure_ascii=False), encoding="utf-8")
    if coverage is not None:
        (out / "coverage.json").write_text(json.dumps(coverage, indent=2), encoding="utf-8")
    (out / "cbom.json").write_text(json.dumps(to_cbom(findings, target, None), indent=2), encoding="utf-8")
    (out / "findings.json").write_text(json.dumps([without_source(f) for f in findings], indent=2), encoding="utf-8")
    (out / "readiness-report.html").write_text(
        readiness.to_html(company or target, score, assessments, texts, ai_used=bool(texts), notice=notice,
                          coverage=coverage, answers=replies, reviewed_by=reviewed_by),
        encoding="utf-8")
    click.echo(f"Report written to {out}/readiness-report.html")
    if use_ai and texts:
        again = f"--explanations {out}/explanations.json" + (f" --answers {out}/answers.json" if replies else "")
        click.echo(f"Check the drafts before sending the report. Edit the JSON files, then run again with {again} "
                   '--reviewed-by "Your name"')


@main.command()
@click.argument("domains_file", type=click.Path(exists=True))
@click.option("--out", "out_dir", type=click.Path(), default="qready-index", show_default=True)
@click.option("--title", default="Quantum Readiness Index", show_default=True)
@click.option("--workers", default=8, show_default=True)
@click.option("--force", is_flag=True, help="Write results even if TLS interception is detected.")
def index(domains_file, out_dir, title, workers, force):
    """Passive TLS survey of many domains (CSV with a 'domain' column, or one domain per line)."""
    from .index import run_index
    try:
        s = run_index(domains_file, out_dir, title, workers=workers, force=force,
                      echo=lambda m: click.echo(m, err=True))
    except RuntimeError as e:
        raise click.ClickException(str(e))
    click.echo(f"\n{title}: measured {s['measured']} of {s['total']} domains")
    click.echo(f"  Hybrid PQC key exchange: {s['pq_kex_supported']} of {s['pq_measured']} ({s['pq_kex_supported_pct']}%)")
    click.echo(f"  TLS 1.3: {s['tls13']} ({s['tls13_pct']}%)   cert keys: {s['cert_algorithms']}")
    click.echo(f"\nResults in {out_dir}/ (results.csv, summary.md, summary.json)")


if __name__ == "__main__":
    main()
