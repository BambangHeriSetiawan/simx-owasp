# A10:2021 – Server Side Request Forgery (SSRF)

[Back to README](../../README.md)

## Overview

SSRF allows untrusted input to influence an outbound server request. The server may have access to private services or cloud metadata unavailable to users. Validate destination identity and enforce the policy at connection time.

OWASP ranks this category 10 in the 2021 edition. It maps 1 CWE and reports 2.72% average incidence and 2.72% maximum incidence in its contributed testing data.

## Common Weaknesses (CWEs)

| CWE ID | Name | Short explanation |
| --- | --- | --- |
| [CWE-918](https://cwe.mitre.org/data/definitions/918.html) | Server-side request forgery | An attacker influences the server's outbound destination. |
| [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | Improper Input Validation | Insufficient validation can allow unexpected outbound destinations. |
| [CWE-601](https://cwe.mitre.org/data/definitions/601.html) | URL Redirection to Untrusted Site ('Open Redirect') | A redirect can send a request outside the approved destinations. |
| [CWE-441](https://cwe.mitre.org/data/definitions/441.html) | Unintended Proxy or Intermediary ('Confused Deputy') | A server forwards a request using network privileges unavailable to the caller. |

OWASP officially maps only CWE-918 to A10:2021. The other rows describe closely related weaknesses.

## Attack Scenarios

1. **Cloud metadata exposure**
   - Preconditions — A cloud workload can access its instance metadata and has a user-controlled fetcher.
   - Action in the test model — A fixture selects a simulated metadata service as the destination.
   - Example input — A destination labeled `metadata-fixture`
   - Impact — Workload credentials could be exposed.

2. **Redirect crosses a trust boundary**
   - Preconditions — The fetcher validates only its first URL.
   - Action in the test model — An approved test endpoint redirects to an internal fixture.
   - Example input — A synthetic upstream returning an HTTP 302 to a test service
   - Impact — An internal service could receive a request.

3. **DNS rebinding**
   - Preconditions — Validation and connection resolve a hostname separately.
   - Action in the test model — A controlled DNS fixture changes its answer between lookups.
   - Example input — A fixture DNS record with different authorized test answers over time
   - Impact — The connection could bypass the original address policy.

## Vulnerable vs. Secure Code Examples

### Example 1

**❌ Vulnerable**

```python
import requests

response = requests.get(request.args['url'], allow_redirects=True, timeout=5)
```

**✅ Secure**

```python
import requests

feeds = {'news': 'https://feeds.example.test/news.json'}
with requests.get(feeds[feed_id], allow_redirects=False, timeout=(2, 5),
                  stream=True, proxies={'https': 'http://egress-proxy:3128'}) as response:
    if response.status_code != 200:
        raise ValueError('Unexpected upstream status')
    body = response.raw.read(256 * 1024 + 1)
    if len(body) > 256 * 1024:
        raise ValueError('Upstream response too large')
```

A fixed mapping and disabled redirects constrain requested destinations. Deploy with mandatory egress enforcement that checks resolved addresses and blocks direct connections.

### Example 2

**❌ Vulnerable**

```yaml
MetadataOptions:
  HttpTokens: optional
  HttpPutResponseHopLimit: 2
```

**✅ Secure**

```yaml
MetadataOptions:
  HttpTokens: required
  HttpPutResponseHopLimit: 1
```

IMDSv2 requires a token and a hop limit of one constrains the metadata token response. Egress restrictions remain necessary for general SSRF prevention.

## Prevention & Remediation

### Design

- [ ] Prefer destination IDs mapped to approved services. Separate the fetch worker from privileged workloads.

### Code

- [ ] Reject redirects or revalidate every hop. Apply time and response size limits and strip inbound credentials.

### Configuration

- [ ] Enforce destination allowlists at the egress proxy, resolve and connect to the same validated address, and block private, loopback and link-local ranges across IPv4 and IPv6. Require IMDSv2 or disable unused metadata access.

### Operations

- [ ] Audit egress denials and keep workload credentials narrowly scoped.

## Detection & Testing

Use a synthetic internal destination and controlled DNS in integration tests. Verify egress denial for redirects, mixed DNS answers and private address families, and confirm direct traffic cannot bypass the proxy.

## References

- [OWASP A10:2021](https://top10.owasp.org/2021/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/)
- [OWASP Server Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)

[Previous](A09-security-logging-and-monitoring-failures.md) · [Next](../../README.md)
