# A09:2021 – Security Logging and Monitoring Failures

[Back to README](../../README.md)

## Overview

Security events need actionable context and a dependable alerting path. Log authentication outcomes, authorization denials, high-risk changes and their outcomes while minimizing personal and secret data.

OWASP ranks this category 9 in the 2021 edition. It maps 4 CWEs and reports 6.51% average incidence and 19.23% maximum incidence in its contributed testing data.

## Common Weaknesses (CWEs)

| CWE ID | Name | Short explanation |
| --- | --- | --- |
| [CWE-117](https://cwe.mitre.org/data/definitions/117.html) | Improper log output neutralization | Untrusted text can corrupt event boundaries. |
| [CWE-223](https://cwe.mitre.org/data/definitions/223.html) | Omitted security-relevant information | Events lack investigation context. |
| [CWE-532](https://cwe.mitre.org/data/definitions/532.html) | Sensitive information in logs | Logging exposes credentials or private data. |
| [CWE-778](https://cwe.mitre.org/data/definitions/778.html) | Insufficient logging | Important actions go unrecorded. |

## Attack Scenarios

1. **Unobserved login abuse**
   - Preconditions — Authentication failures generate no security events.
   - Action in the test model — A fixture generates a small series of login failures.
   - Example input — `POST /login` with invalid fixture credentials
   - Impact — Responders receive no signal.

2. **Log injection**
   - Preconditions — A logger concatenates input into line-based messages.
   - Action in the test model — A fixture display name contains a line break.
   - Example input — A display name with an embedded line break
   - Impact — A collector may misread event boundaries.

3. **Leaked credentials**
   - Preconditions — A debug logger records request headers.
   - Action in the test model — A test sends a dummy bearer token.
   - Example input — `Authorization: Bearer demo-token`
   - Impact — Anyone reading collected logs could obtain reusable credentials.

## Vulnerable vs. Secure Code Examples

### Example 1

**❌ Vulnerable**

```javascript
logger.warn({ event: 'login_failed', headers: req.headers, body: req.body }, 'Authentication failed');
```

**✅ Secure**

```javascript
logger.warn({ event: 'login_failed', requestId: req.id,
  accountId: knownAccountId, outcome: 'denied' }, 'Authentication failed');
```

Explicit fields give responders a stable event type and correlation while keeping credentials out of the record.

### Example 2

**❌ Vulnerable**

```python
security_logger.info(f"event=profile_update actor={actor_id} name={display_name}")
```

**✅ Secure**

```python
import json

security_logger.info('%s', json.dumps({
    'event': 'profile_update', 'actor_id': actor_id,
    'outcome': 'success', 'request_id': request_id,
}))
```

The serializer escapes control characters in values. Configure the handler to emit the JSON as one record.

## Prevention & Remediation

### Design

- [ ] Define event schemas, ownership and alert response objectives.

### Code

- [ ] Serialize one record per event, cap field sizes and use allowlisted fields. Keep tokens, passwords and session IDs out of logs.

### Configuration

- [ ] Centralize logs with access controls, retention, synchronized clocks and tamper protection.

### Operations

- [ ] Alert on suspicious sequences and missing log streams. Exercise incident response with synthetic events.

## Detection & Testing

Use Semgrep to catch request-body and secret logging. Verify event delivery, redaction, dashboard rendering and human acknowledgement through an alert drill.

## References

- [OWASP A09:2021](https://top10.owasp.org/2021/A09_2021-Security_Logging_and_Monitoring_Failures/)
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)

[Previous](A08-software-and-data-integrity-failures.md) · [Next](A10-server-side-request-forgery.md)
