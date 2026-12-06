# A01:2021 – Broken Access Control

[Back to README](../../README.md)

## Overview

Authorization must evaluate the authenticated principal, action, and resource on every request. A valid login or a hidden UI link does not establish permission.

OWASP ranks this category 1 in the 2021 edition. It maps 34 CWEs and reports 3.81% average incidence and 55.97% maximum incidence in its contributed testing data.

## Common Weaknesses (CWEs)

| CWE ID | Name | Short explanation |
| --- | --- | --- |
| [CWE-22](https://cwe.mitre.org/data/definitions/22.html) | Path traversal | Untrusted filenames can escape a storage boundary. |
| [CWE-352](https://cwe.mitre.org/data/definitions/352.html) | Cross-site request forgery | Ambient credentials can authorize unwanted state changes. |
| [CWE-639](https://cwe.mitre.org/data/definitions/639.html) | User-controlled authorization key | An object identifier substitutes for an ownership check. |
| [CWE-862](https://cwe.mitre.org/data/definitions/862.html) | Missing authorization | A protected operation has no policy check. |
| [CWE-863](https://cwe.mitre.org/data/definitions/863.html) | Incorrect authorization | A policy permits actions outside the caller's scope. |

## Attack Scenarios

1. **IDOR**
   - Preconditions — A customer can view their own invoice.
   - Action in the test model — A request references a fixture owned by another customer.
   - Example input — `GET /invoices/fixture-other-tenant`
   - Impact — A foreign invoice could be disclosed.

2. **Forced browsing**
   - Preconditions — An administrative action exists behind a hidden menu.
   - Action in the test model — A regular account requests the administrative route directly.
   - Example input — `GET /admin/reports` as a regular fixture user
   - Impact — Privileged operations could run.

3. **Path traversal**
   - Preconditions — Downloads accept caller-supplied names.
   - Action in the test model — A fixture references a location outside the download root.
   - Example input — Download reference `[outside-root fixture]`
   - Impact — Private files could be exposed.

## Vulnerable vs. Secure Code Examples

### Example 1

**❌ Vulnerable**

```javascript
const invoice = await invoices.findOne({ id: req.params.id });
if (!invoice) return res.sendStatus(404);
```

**✅ Secure**

```javascript
const invoice = await invoices.findOne({ id: req.params.id, tenantId: req.user.tenantId, ownerId: req.user.id });
if (!invoice) return res.sendStatus(404);
```

The query enforces tenant and ownership together. This route assumes authentication middleware populated `req.user`.

### Example 2

**❌ Vulnerable**

```javascript
const payload = jwtDecode(token);
if (payload.role !== 'billing_admin') return res.sendStatus(403);
```

**✅ Secure**

```javascript
const { payload } = await jwtVerify(token, trustedPublicKey, {
  algorithms: ['RS256'], issuer: issuerUrl, audience: 'billing'
});
if (payload.exp == null) return res.sendStatus(401);
if (payload.role !== 'billing_admin') return res.sendStatus(403);
```

Verification binds claims to a trusted signer and expected token context before authorization.

## Prevention & Remediation

### Design

- [ ] Deny access by default and model tenant, ownership, and role boundaries.

### Code

- [ ] Check permission at the service boundary. Map file IDs to authorized stored objects and keep paths server-controlled.

### Configuration

- [ ] Restrict credentialed CORS to exact trusted origins and enforce CSRF protection on cookie-authenticated writes.

### Operations

- [ ] Review role assignments and alert on spikes in denied access.

## Detection & Testing

Compare two tenants and two roles in integration tests. Use Burp or ZAP with separate test sessions to confirm denied requests. Review JWT issuer, audience, expiry and algorithm checks.

## References

- [OWASP A01:2021](https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)

[Previous](00-overview.md) · [Next](A02-cryptographic-failures.md)
