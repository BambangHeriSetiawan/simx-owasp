# A07:2021 – Identification and Authentication Failures

[Back to README](../../README.md)

## Overview

Authentication covers credential verification, recovery and session lifecycle. Apply equivalent controls to alternate login paths, including mobile, SSO callbacks and support workflows.

OWASP ranks this category 7 in the 2021 edition. It maps 22 CWEs and reports 2.55% average incidence and 14.84% maximum incidence in its contributed testing data.

## Common Weaknesses (CWEs)

| CWE ID | Name | Short explanation |
| --- | --- | --- |
| [CWE-306](https://cwe.mitre.org/data/definitions/306.html) | Missing authentication for critical function | A protected action lacks identity verification. |
| [CWE-307](https://cwe.mitre.org/data/definitions/307.html) | Excessive authentication attempts | Online guessing faces no meaningful throttling. |
| [CWE-384](https://cwe.mitre.org/data/definitions/384.html) | Session fixation | A pre-login identifier survives authentication. |
| [CWE-613](https://cwe.mitre.org/data/definitions/613.html) | Insufficient session expiration | A stale session remains usable. |
| [CWE-640](https://cwe.mitre.org/data/definitions/640.html) | Weak password recovery | Recovery bypasses normal identity assurance. |

## Attack Scenarios

1. **Credential stuffing**
   - Preconditions — A fixture account reuses a dummy password and lacks MFA.
   - Action in the test model — A small synthetic batch models repeated login attempts.
   - Example input — `POST /login` for two synthetic accounts
   - Impact — A reused password can grant access.

2. **Session fixation**
   - Preconditions — The app keeps the same session ID after login.
   - Action in the test model — A test client records the anonymous ID before and after sign-in.
   - Example input — `POST /login` with a pre-login test session cookie
   - Impact — A known anonymous ID can become authenticated.

3. **Recovery replay**
   - Preconditions — Reset tokens can be used repeatedly.
   - Action in the test model — A test client submits the same dummy token after successful recovery.
   - Example input — Two `POST /password-reset/complete` requests using the same fixture token
   - Impact — An old token can grant later account access.

## Vulnerable vs. Secure Code Examples

### Example 1

**❌ Vulnerable**

```javascript
req.session.userId = verifiedUser.id;
req.session.save(function (saveError) {
  if (saveError) return next(saveError);
  res.sendStatus(204);
});
```

**✅ Secure**

```javascript
req.session.regenerate(function (err) {
  if (err) return next(err);
  req.session.userId = verifiedUser.id;
  req.session.save(function (saveError) {
    if (saveError) return next(saveError);
    res.sendStatus(204);
  });
});
```

Issue the new session after all authentication factors succeed. Rotation prevents the anonymous ID from carrying logged-in state.

### Example 2

**❌ Vulnerable**

```sql
SELECT user_id FROM password_resets
WHERE token_hash = :token_hash AND consumed_at IS NULL
  AND expires_at > CURRENT_TIMESTAMP;
-- Application resets password and marks token consumed later:
UPDATE password_resets SET consumed_at = CURRENT_TIMESTAMP
WHERE token_hash = :token_hash;
```

**✅ Secure**

```sql
UPDATE password_resets
SET consumed_at = CURRENT_TIMESTAMP
WHERE token_hash = :token_hash AND consumed_at IS NULL
  AND expires_at > CURRENT_TIMESTAMP
RETURNING user_id;
```

A conditional update consumes a token once even during concurrent requests. Change the password and revoke existing sessions in the same transaction.

## Prevention & Remediation

### Design

- [ ] Require MFA or passkeys where warranted and threat model account recovery.

### Code

- [ ] Consume high-entropy reset tokens in the same transaction as the password change. Store passwords with a salted adaptive hash.

### Configuration

- [ ] Set secure, HttpOnly cookies and idle and absolute expiry. Use progressive throttling across account and network dimensions without enabling permanent lockout abuse.

### Operations

- [ ] Detect distributed login failures and revoke sessions on confirmed compromise.

## Detection & Testing

Use Burp or ZAP with test accounts to inspect cookie exchange and session rotation. Verify logout, concurrent recovery, MFA enrollment and throttling manually.

## References

- [OWASP A07:2021](https://top10.owasp.org/2021/A07_2021-Identification_and_Authentication_Failures/)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

[Previous](A06-vulnerable-and-outdated-components.md) · [Next](A08-software-and-data-integrity-failures.md)
