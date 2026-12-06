import html
import re

from . import __version__, config
from .mapping import OWASP_LINKS
from .models import Finding, ScanResult

UNASSESSED = "_Not assessed by automated scan — owner: CISO_"
TOKEN = re.compile(r"\{\{([A-Z0-9_]+)\}\}")

STATUS_ORDER = {"fail": 0, "warn": 1, "info": 2, "pass": 3}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (
        STATUS_ORDER.get(f.status, len(STATUS_ORDER)),
        SEVERITY_ORDER.get(f.severity, len(SEVERITY_ORDER)),
    ))


def _cell(value: str) -> str:
    value = html.escape(" ".join(value.split()))
    value = re.sub(r"([\\|`*_[\]~])", r"\\\1", value)
    return value.replace("{", "&#123;").replace("}", "&#125;")


def render_markdown(result: ScanResult) -> str:
    template = config.REPORT_TEMPLATE.read_text(encoding="utf-8")
    findings = [f for check in result.checks for f in check.findings]
    ranks = {"high": 3, "medium": 2, "low": 1, "info": 0}
    risks = sorted((f for f in findings if f.status in {"fail", "warn"}),
                   key=lambda f: (ranks[f.severity], f.status == "fail"), reverse=True)[:5]
    date = result.scanned_at.date().isoformat()
    counts = {status: sum(f.status == status for f in findings) for status in ("fail", "warn", "pass", "info")}
    summary = ", ".join(f"{count} {status}" for status, count in counts.items())
    replacements = {
        "ORGANISATION": result.domain, "PERIOD_START": date, "PERIOD_END": date,
        "EVIDENCE_CUTOFF": result.scanned_at.isoformat(), "CLASSIFICATION": "Internal",
        "REPORT_VERSION": __version__, "PREPARER": "Automated posture check",
        "RAG_AND_RATIONALE": f"{result.overall_rating} — public posture check, {summary}.",
        "HIGHLIGHTS_AND_CHANGES": f"{len(result.checks)} checks recorded {summary}.",
    }
    for index, risk in enumerate(risks, 1):
        token = "{{RISK_" + str(index) + "}}"
        template = template.replace(f"{token} | {{{{RATING}}}}", f"{_cell(risk.title)} | {risk.severity}")

    statuses = {"pass": 1, "warn": 2, "fail": 3}
    labels = {1: "✅ Conformant", 2: "⚠️ Partial", 3: "❌ Nonconformant"}
    control_status = {}
    for f in findings:
        for control in f.iso:
            control_status[control] = max(control_status.get(control, 0), statuses.get(f.status, 0))

    def annotate(match):
        line, control = match[0], match[1]
        label = labels.get(control_status.get(control), UNASSESSED)
        return line.replace("{{STATUS}}", label)

    template = re.sub(r"^\| (A\.\d+\.\d+)\b.*\{\{STATUS\}\}.*$", annotate, template, flags=re.MULTILINE)
    template = TOKEN.sub(lambda match: replacements.get(match[1], UNASSESSED), template)
    appendix = [
        "### Automated scan findings", "",
        f"**Domain** {result.domain} · **Scanned at** {result.scanned_at.isoformat()} · **Score** {result.score}/100",
        "", "Annex A statuses describe the observed technical evidence for the mapped controls.", "",
        "| Check | Finding | Status | Severity | Evidence | Recommendation | OWASP | Annex A |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for f in sort_findings(findings):
        cells = [f.check, f.title, f.status, f.severity, f.evidence, f.recommendation, ", ".join(f.owasp), ", ".join(f.iso)]
        appendix.append("| " + " | ".join(map(_cell, cells)) + " |")
    appendix.extend(["", "#### OWASP summary", ""])
    for code in sorted({code for f in findings for code in f.owasp}):
        count = sum(code in f.owasp for f in findings)
        appendix.append(f"- [{code}]({OWASP_LINKS[code]}) — {count} findings")
    return template.rstrip() + "\n\n" + "\n".join(appendix) + "\n"


def render_json(result: ScanResult) -> str:
    return result.model_dump_json(indent=2)
