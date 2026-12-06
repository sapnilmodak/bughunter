"""PDF and Excel reports: proven and review items stay apart, scanned text is inert."""

import asyncio
import io
import json
import zipfile

import pytest
from openpyxl import load_workbook

from siorf.code_audit.engine import CodeAuditEngine
from siorf.code_audit.professional_export import build_professional_pdf, build_professional_xlsx


def _zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return buffer.getvalue()


def _results(proven=1, review=1, **extra):
    def item(n, confidence, severity="high"):
        return {"evidence_id": f"E-{n:04d}", "file": "app/<a&b>.py", "line": n, "severity": severity,
                "confidence": confidence, "issue": '=HYPERLINK("http://evil.test","x") <b>unclosed',
                "snippet": "if a < b && c > d:\n\x00    run(user) " + "x" * 700, "fix_suggestion": "Validate input",
                "dataflow_steps": [{"line": 1, "content": "<source>"}]}

    comments = [item(n, "confirmed") for n in range(1, proven + 1)]
    comments += [item(n, "needs_review", "medium") for n in range(proven + 1, proven + review + 1)]
    return {"filename": "demo.zip", "final_verdict": "Not production ready", "buyer_ready_statement": "Fix <it> & go",
            "pr_comments": comments, **extra}


def _workbook(results):
    content, _, extension = build_professional_xlsx(results, title="Report")
    assert extension == "xlsx"
    return load_workbook(io.BytesIO(content))


def test_workbook_separates_proven_from_review_and_tracks_only_proven():
    wb = _workbook(_results(proven=2, review=3))
    assert wb.sheetnames[:4] == ["Summary", "Proven Findings", "Review Items", "Remediation Tracker"]
    ids = lambda name: [c.value for c in wb[name]["A"][4:] if c.value]  # noqa: E731
    assert ids("Proven Findings") == ["E-0001", "E-0002"]
    assert ids("Review Items") == ["E-0003", "E-0004", "E-0005"]
    assert ids("Remediation Tracker") == ["E-0001", "E-0002"]
    assert wb["Remediation Tracker"].data_validations.dataValidation


def test_scanned_text_never_becomes_a_formula():
    wb = _workbook(_results())
    formulas = [(ws.title, c.value) for ws in wb for row in ws.iter_rows() for c in row if c.data_type == "f"]
    assert formulas and all(title == "Summary" for title, _ in formulas)
    assert all(value.startswith(("=COUNTIF(", "=B")) for _, value in formulas)


@pytest.mark.parametrize("results", [
    _results(), _results(proven=0, review=0), {}, _results(proven=130, review=260),
])
def test_pdf_builds_for_hostile_empty_and_large_results(results):
    content, media_type, _ = build_professional_pdf(results, title="Report")
    assert media_type == "application/pdf" and content.startswith(b"%PDF")


def test_capped_list_is_disclosed():
    wb = _workbook(_results(proven=1, review=1, tier_counts={"confirmed": {"high": 1}, "needs_review": {"medium": 900}}))
    text = " ".join(str(c.value) for row in wb["Summary"].iter_rows() for c in row if c.value)
    assert "Showing 1 of 900" in text


def test_private_key_body_never_reaches_the_snippet():
    body = "MIICXAIBAAKBgQDNwqLEe9wgTXCbC7" * 3
    line = f"const privateKey = '-----BEGIN RSA PRIVATE KEY-----\\r\\n{body}\\r\\n-----END RSA PRIVATE KEY-----'"
    results = asyncio.run(CodeAuditEngine().analyze_upload(_zip({"lib/key.ts": line + "\n"}), "k.zip"))
    hits = [f for f in results["findings"] if f["rule_id"] == "private_key_block"]
    assert hits and "[private key redacted]" in hits[0]["snippet"]
    assert body[:20] not in json.dumps(results)


def _all_text(wb):
    return " ".join(str(c.value) for ws in wb for row in ws.iter_rows() for c in row if c.value)


def test_japanese_workbook_has_japanese_labels_and_working_formulas():
    content = build_professional_xlsx(_results(proven=2, review=1), title="Code Audit Professional Report", lang="ja")[0]
    wb = load_workbook(io.BytesIO(content))
    assert wb.sheetnames[:4] == ["サマリー", "実証済み検出事項", "要レビュー項目", "対応管理表"]
    text = _all_text(wb)
    assert "本番投入不可" in text and "コード監査レポート" in text and "未対応" in text
    formulas = [c.value for row in wb["サマリー"].iter_rows() for c in row if c.data_type == "f"]
    assert any("'実証済み検出事項'!" in f for f in formulas)
    assert wb["実証済み検出事項"]["B5"].value == "高"


def test_japanese_does_not_leak_into_the_next_english_report():
    build_professional_xlsx(_results(), title="Code Audit Professional Report", lang="ja")
    assert "Proven Findings" in _workbook(_results()).sheetnames


@pytest.mark.parametrize("lang", ["en", "ja"])
def test_pdf_in_both_languages_with_mixed_scripts(lang):
    results = _results(proven=2, review=2)
    results["pr_comments"][0]["issue"] = "日本語 text and \u0939\u093f <tag>"
    content, media_type, _ = build_professional_pdf(results, title="Code Audit Professional Report", lang=lang)
    assert media_type == "application/pdf" and content.startswith(b"%PDF")


def test_unknown_language_is_refused():
    with pytest.raises(ValueError):
        build_professional_pdf(_results(), lang="hi")
