import re
from datetime import UTC, datetime

from app.config import REPORT_TEMPLATE, ROOT
from app.mapping import MAPPINGS, OWASP_LINKS, finding
from app.models import CheckResult, ScanResult
from app.report import render_json, render_markdown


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
