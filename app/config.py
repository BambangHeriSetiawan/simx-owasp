from pathlib import Path

CONNECT_TIMEOUT = 5
READ_TIMEOUT = 5
SCAN_TIMEOUT = 20
MAX_REDIRECTS = 3
MAX_BODY = 64 * 1024
USER_AGENT = "SIMX-Posture/0.1"
ROOT = Path(__file__).resolve().parent.parent
REPORT_TEMPLATE = ROOT / "docs/iso-27001/ciso-report-template.md"
