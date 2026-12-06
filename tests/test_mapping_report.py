import re
from datetime import UTC, datetime

from app.config import REPORT_TEMPLATE, ROOT
from app.mapping import MAPPINGS, OWASP_LINKS, finding
from app.models import CheckResult, ScanResult
from app.report import render_json, render_markdown, sort_findings


def test_mapping_and_links():
    ids = {"tls", "headers", "hsts", "https_redirect", "disclosure", "cookies",
           "dmarc", "spf", "caa", "security_txt", "blocked_redirect"}
    assert MAPPINGS.keys() == ids
    for identifier in ids:
        mapped = finding("test", identifier, "Test", "fail", "", "")
        assert mapped.iso
        assert all((ROOT / OWASP_LINKS[code]).is_file() for code in mapped.owasp)


def test_report_structure():
    result = ScanResult(
        domain="example.com", scanned_at=datetime.now(UTC), overall_rating="🟡", score=90,
        checks=[CheckResult(check="http_headers", findings=[
            finding("http_headers", "hsts", "HSTS", "fail", "a|b\n## bad {{TOKEN}} <script>", "Enable HSTS"),
        ])],
    )
    output = render_markdown(result)
    headings = re.compile(r"^## .+$", re.MULTILINE)
    assert headings.findall(output) == headings.findall(REPORT_TEMPLATE.read_text())
    assert output.startswith("# CISO Report Template")
    assert "### Automated scan findings" in output
    assert "❌ Nonconformant" in output
    assert "{{" not in output
    assert r"a\|b" in output
    assert "<script>" not in output
    assert ScanResult.model_validate_json(render_json(result)) == result


def test_sort_findings_orders_by_status_then_severity():
    expected = [
        ("fail", "high"), ("fail", "low"), ("warn", "medium"),
        ("warn", "info"), ("info", "high"), ("pass", "high"), ("pass", "info"),
    ]
    ordered = [
        finding("http_headers", "hsts", f"Finding {index}", status, "", "", severity)
        .model_copy(update={"severity": severity})
        for index, (status, severity) in enumerate(expected)
    ]
    tied = ordered[0].model_copy(update={"title": "Another high failure"})
    scrambled = [ordered[5], tied, ordered[3], ordered[0], ordered[6],
                 ordered[4], ordered[1], ordered[2]]

    sorted_findings = sort_findings(scrambled)
    assert [(f.status, f.severity) for f in sorted_findings[1:]] == expected
    assert sorted_findings[:2] == [tied, ordered[0]]


def test_markdown_findings_table_is_sorted():
    result = ScanResult(
        domain="example.com", scanned_at=datetime.now(UTC), overall_rating="🟡", score=90,
        checks=[
            CheckResult(check="http_headers", findings=[
                finding("http_headers", "headers", "Headers", "pass", "", ""),
                finding("http_headers", "hsts", "HSTS", "fail", "", "", "low"),
            ]),
            CheckResult(check="tls", findings=[
                finding("tls", "tls", "TLS warning", "warn", "", "", "medium"),
                finding("tls", "tls", "TLS information", "info", "", ""),
                finding("tls", "tls", "TLS failure", "fail", "", "", "high"),
            ]),
        ],
    )
    original_json = render_json(result)
    table = render_markdown(result).split("| Check | Finding | Status |", 1)[1]
    rows = table.split("\n\n", 1)[0].splitlines()[2:]
    assert [tuple(row.split(" | ")[2:4]) for row in rows] == [
        ("fail", "high"), ("fail", "low"), ("warn", "medium"),
        ("info", "info"), ("pass", "info"),
    ]
    assert render_json(result) == original_json


def test_sort_findings_unknown_values_sort_last():
    base = finding("http_headers", "hsts", "Base", "fail", "", "", "high")
    unknown_status = base.model_copy(update={"status": "unknown", "severity": "high"})
    unknown_severity = base.model_copy(update={"status": "fail", "severity": "critical"})
    known_fail_info = base.model_copy(update={"status": "fail", "severity": "info"})
    known_pass_info = base.model_copy(update={"status": "pass", "severity": "info"})

    assert sort_findings([]) == []
    sorted_findings = sort_findings([unknown_status, known_pass_info, unknown_severity, known_fail_info])
    assert [(f.status, f.severity) for f in sorted_findings] == [
        ("fail", "info"),
        ("fail", "critical"),
        ("pass", "info"),
        ("unknown", "high"),
    ]


def test_webui_sorts_findings():
    script = (ROOT / "app" / "static" / "app.js").read_text(encoding="utf-8")
    assert "sortFindings(data.checks.flatMap((c) => c.findings))" in script
    assert "const STATUS_ORDER = {fail: 0, warn: 1, info: 2, pass: 3};" in script
    assert "const SEVERITY_ORDER = {high: 0, medium: 1, low: 2, info: 3};" in script
