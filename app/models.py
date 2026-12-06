from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    domain: str


class Finding(BaseModel):
    id: str
    check: str
    title: str
    severity: Literal["high", "medium", "low", "info"]
    status: Literal["pass", "warn", "fail", "info"]
    evidence: str
    recommendation: str
    owasp: list[str] = Field(default_factory=list)
    iso: list[str] = Field(default_factory=list)


class CheckResult(BaseModel):
    check: str
    findings: list[Finding]


class ScanResult(BaseModel):
    domain: str
    scanned_at: datetime
    overall_rating: Literal["🔴", "🟡", "🟢"]
    score: int
    checks: list[CheckResult]
