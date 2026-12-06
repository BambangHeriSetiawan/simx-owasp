# OWASP Top 10 Web Application Security Risks

A developer and reviewer guide to the OWASP Top 10:2021. Start with the overview, then use the category guides to identify trust boundaries, choose prevention controls and plan verification.

The examples are for education. Use synthetic fixtures in an environment you control and adapt the defensive snippets to your application's dependencies and deployment.

# Fitur Utama
- **OWASP Top 10:2021 Guide** (`docs/owasp-top-10/`): Panduan lengkap A01–A10 beserta CWE, skenario serangan,
contoh kode rentan vs. aman, dan kontrol mitigasi.
- **ISO/IEC 27001:2022 CISO Report Template** (`docs/iso-27001/ciso-report-template.md`): Template laporan
CISO mencakup Clauses 4–10, 93 kontrol Annex A (2022), RTP, SoA, insiden, NC/CAPA, internal audit, management
review, KPI/KRI, dan roadmap.
- **Domain Posture Check Web App** (`app/`): Aplikasi FastAPI dengan proteksi SSRF untuk memeriksa TLS/SSL,
HTTP security headers & cookie flags, DNS hygiene (SPF/DMARC/CAA), dan `security.txt`, lalu memetakan temuan
ke OWASP Top 10:2021 & ISO/IEC 27001:2022 serta mengekspor laporan `.md` dan `.json`.


## Contents

- [Overview and 2025 cross-reference](docs/owasp-top-10/00-overview.md)
- [A01 Broken Access Control](docs/owasp-top-10/A01-broken-access-control.md)
- [A02 Cryptographic Failures](docs/owasp-top-10/A02-cryptographic-failures.md)
- [A03 Injection](docs/owasp-top-10/A03-injection.md)
- [A04 Insecure Design](docs/owasp-top-10/A04-insecure-design.md)
- [A05 Security Misconfiguration](docs/owasp-top-10/A05-security-misconfiguration.md)
- [A06 Vulnerable and Outdated Components](docs/owasp-top-10/A06-vulnerable-and-outdated-components.md)
- [A07 Identification and Authentication Failures](docs/owasp-top-10/A07-identification-and-authentication-failures.md)
- [A08 Software and Data Integrity Failures](docs/owasp-top-10/A08-software-and-data-integrity-failures.md)
- [A09 Security Logging and Monitoring Failures](docs/owasp-top-10/A09-security-logging-and-monitoring-failures.md)
- [A10 Server Side Request Forgery (SSRF)](docs/owasp-top-10/A10-server-side-request-forgery.md)

## Templates

- [CISO Report Template — ISO/IEC 27001:2022](docs/iso-27001/ciso-report-template.md)

## References

- [OWASP Top 10:2021](https://top10.owasp.org/2021/)
- [OWASP Top 10:2025](https://top10.owasp.org/2025/)
- [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/)

Run `bash scripts/check-docs.sh` to validate the guide locally.

## Posture Check Web App

From the repository root, using Python 3.11 or later:

```sh
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 -m uvicorn app.main:app
```

Open http://127.0.0.1:8000, enter a public domain, and download the CISO
report as Markdown or JSON after the check completes. Use the app for domains
you own or are authorized to assess. It uses ordinary DNS lookups, HTTP GETs
and a TLS handshake to observe publicly exposed configuration. The framework
mappings describe observed evidence and support a broader compliance review.

```sh
python3 -m pytest -q
bash scripts/check-docs.sh
```
