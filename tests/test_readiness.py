import json
import sys
import types
from pathlib import Path

import pytest
from click.testing import CliRunner

from qready import ai, readiness, uspolicy
from qready.cli import main
from qready.scanner import scan_path

DEMO = Path(__file__).parent.parent / "examples" / "demo-mittelstand"


@pytest.fixture(scope="module")
def assessments():
    return uspolicy.assess_all(scan_path(str(DEMO)))


@pytest.fixture(scope="module")
def rows(assessments):
    return readiness.items(assessments)


def texts(rows, **change):
    d = {"executive_summary": "Summary.", "findings": [
        {"id": r["id"], "meaning": "m", "why_it_matters": "w", "first_step": "f", "effort": "S"} for r in rows]}
    return {**d, **change}


def test_ids_unique_and_stable(assessments, rows):
    ids = [r["id"] for r in rows]
    assert len(ids) == len(set(ids)) > 5
    assert ids == [r["id"] for r in readiness.items(assessments)]


def test_payload_has_no_paths(rows):
    sent = json.dumps(ai.explain_payload(rows, {}))
    for r in rows:
        for loc in r["locations"]:
            assert loc not in sent and loc.rsplit(":", 1)[0] not in sent
    assert "demo-mittelstand" not in sent


def test_explanations_must_match_scan(rows):
    good = texts(rows)
    assert readiness.check_explanations(good, rows) is good
    extra = good["findings"] + [{**good["findings"][0], "id": "invented"}]
    for bad in (texts(rows, findings=extra), texts(rows, findings=good["findings"][1:]),
                texts(rows, findings=good["findings"] + good["findings"][:1]), texts(rows, executive_summary=" "),
                texts(rows, findings=[{**f, "effort": "XL"} for f in good["findings"]]), {}, []):
        with pytest.raises(ValueError):
            readiness.check_explanations(bad, rows)


def test_ai_order_cannot_cross_urgency(rows):
    t = texts(rows)
    t["findings"].reverse()
    got = [(r["verdict"], r["is_test"]) for r in readiness.ordered(rows, t)]
    assert got == [(r["verdict"], r["is_test"]) for r in rows]
    assert [r["id"] for r in readiness.ordered(rows, t)] != [r["id"] for r in rows]


def test_html_escapes_and_says_if_ai_was_used(assessments, rows):
    t = texts(rows, executive_summary="<script>x</script>")
    page = readiness.to_html("A & <b>", 24, assessments, t, ai_used=True)
    assert "<script>" not in page and "A &amp; &lt;b&gt;" in page and "AI drafted" in page
    assert "No AI was used" in readiness.to_html("A", 24, assessments)


def fake_sdk(monkeypatch, reply, stop="end_turn"):
    calls = []

    def create(**kw):
        calls.append(kw)
        block = types.SimpleNamespace(type="text", text=json.dumps(reply))
        return types.SimpleNamespace(stop_reason=stop, content=[block])
    err = type("AnthropicError", (Exception,), {})
    names = ("AuthenticationError", "RateLimitError", "APIStatusError", "APIConnectionError")
    sdk = types.SimpleNamespace(AnthropicError=err, **{n: type(n, (err,), {}) for n in names}, Anthropic=lambda: (
        types.SimpleNamespace(beta=types.SimpleNamespace(messages=types.SimpleNamespace(create=create)))))
    monkeypatch.setitem(sys.modules, "anthropic", sdk)
    return calls


def test_cli_ai_then_reviewed_file(monkeypatch, tmp_path, rows):
    calls = fake_sdk(monkeypatch, texts(rows))
    r = CliRunner().invoke(main, ["report", str(DEMO), "--ai", "--company", "Acme", "--out", str(tmp_path)])
    assert r.exit_code == 0, r.output
    assert len(calls) == 1 and "Acme" not in json.dumps(calls[0])
    saved = tmp_path / "explanations.json"
    edited = json.loads(saved.read_text())
    edited["executive_summary"] = "Edited by a person."
    saved.write_text(json.dumps(edited))
    r = CliRunner().invoke(main, ["report", str(DEMO), "--explanations", str(saved), "--out", str(tmp_path / "2")])
    assert r.exit_code == 0 and len(calls) == 1
    assert "Edited by a person." in (tmp_path / "2" / "readiness-report.html").read_text()


@pytest.mark.parametrize("stop", ["refusal", "max_tokens", "schema_enforcement_failed"])
def test_cli_stops_on_unusable_ai_output(monkeypatch, tmp_path, rows, stop):
    fake_sdk(monkeypatch, texts(rows), stop)
    r = CliRunner().invoke(main, ["report", str(DEMO), "--ai", "--out", str(tmp_path / "x")])
    assert r.exit_code != 0 and stop in r.output and not (tmp_path / "x").exists()


def test_cli_without_ai(tmp_path):
    r = CliRunner().invoke(main, ["report", str(DEMO), "--out", str(tmp_path)])
    assert r.exit_code == 0 and "No AI was used" in (tmp_path / "readiness-report.html").read_text()
    assert not (tmp_path / "explanations.json").exists()


def test_report_from_findings_file_matches_direct_scan(tmp_path):
    run = lambda *a: CliRunner().invoke(main, ["report", "--company", "Acme", *a])
    assert run(str(DEMO), "--out", str(tmp_path / "a")).exit_code == 0
    r = run("--findings", str(tmp_path / "a" / "findings.json"), "--out", str(tmp_path / "b"))
    assert r.exit_code == 0, r.output
    assert (tmp_path / "a/readiness-report.html").read_text() == (tmp_path / "b/readiness-report.html").read_text()
    bad = tmp_path / "bad.json"
    bad.write_text('[{"x": 1}]')
    assert run("--findings", str(bad), "--out", str(tmp_path / "c")).exit_code != 0


def test_demo_explanations_match_demo_scan(rows):
    data = json.loads((DEMO.parent / "demo-explanations.json").read_text(encoding="utf-8"))
    readiness.check_explanations(data, rows)
