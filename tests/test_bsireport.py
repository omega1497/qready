from pathlib import Path

from qready.scanner import scan_path
from qready.risk import prioritise, summarise
from qready.policy import apply_policy, policy_summary
from qready.bsireport import to_html_de

DEMO = Path(__file__).resolve().parent.parent / "examples" / "demo-mittelstand"


def test_demo_report_german_html():
    findings = prioritise(scan_path(DEMO))
    assessments = apply_policy(findings, "bsi")
    page = to_html_de("demo<x>", summarise(findings), policy_summary(assessments), assessments)
    assert page.startswith("<!DOCTYPE html>") and 'lang="de"' in page
    assert "Handlungsbedarf" in page and "MD5" in page and "keine Zertifizierung" in page
    assert "library:" not in page and "demo<x>" not in page
