# OWASP Top 10:2021 overview

[Back to README](../../README.md)

The Open Worldwide Application Security Project (OWASP) publishes community-developed application security resources. Its Web Application Top 10 is an awareness guide for developers, reviewers and security teams. Use it to prioritize conversations about risk and use a verification standard such as OWASP ASVS for broader coverage.

OWASP used contributed incidence and coverage data and CVE-derived exploitability and impact measures. Eight positions were selected using data and two through the community survey, which surfaced risks that testing data can miss. The incidence figures describe the contributed testing data and should be interpreted with differences in test coverage in mind. [2021 methodology](https://top10.owasp.org/2021/Introduction/)

Start with the risk relevant to your feature, use the scenarios in a controlled fixture, and turn the remediation items into review and test criteria.

| ID | Name | Key CWEs | Typical impact |
| --- | --- | --- | --- |
| A01 | [Broken Access Control](A01-broken-access-control.md) | CWE-22, CWE-352, CWE-639 | Unauthorized reads and writes |
| A02 | [Cryptographic Failures](A02-cryptographic-failures.md) | CWE-319, CWE-321, CWE-327 | Disclosure of credentials and data |
| A03 | [Injection](A03-injection.md) | CWE-78, CWE-79, CWE-89 | Unintended interpreter behavior |
| A04 | [Insecure Design](A04-insecure-design.md) | CWE-209, CWE-653, CWE-799 | Abuse of legitimate workflows |
| A05 | [Security Misconfiguration](A05-security-misconfiguration.md) | CWE-16, CWE-611, CWE-614 | Exposure through unsafe deployment defaults |
| A06 | [Vulnerable and Outdated Components](A06-vulnerable-and-outdated-components.md) | CWE-937, CWE-1035, CWE-1104 | Known flaws in production dependencies |
| A07 | [Identification and Authentication Failures](A07-identification-and-authentication-failures.md) | CWE-306, CWE-307, CWE-384 | Account takeover |
| A08 | [Software and Data Integrity Failures](A08-software-and-data-integrity-failures.md) | CWE-345, CWE-353, CWE-494 | Unauthorized artifacts and state changes |
| A09 | [Security Logging and Monitoring Failures](A09-security-logging-and-monitoring-failures.md) | CWE-117, CWE-223, CWE-532 | Delayed detection and investigation |
| A10 | [Server Side Request Forgery (SSRF)](A10-server-side-request-forgery.md) | CWE-918 | Internal service access |

## 2025 cross-reference

This guide uses the 2021 edition for numbering. In 2025, A01 remains Broken Access Control and includes SSRF from 2021 A10. Misconfiguration moves from A05 to A02, and the scope of A06 expands into A03 Software Supply Chain Failures. Cryptographic Failures, Injection and Insecure Design move to A04, A05 and A06 respectively. A07 becomes Authentication Failures, A08 becomes Software or Data Integrity Failures, and A09 becomes Security Logging and Alerting Failures. A10 introduces Mishandling of Exceptional Conditions. [2025 introduction](https://top10.owasp.org/2025/Introduction/)
