# A02:2021 – Cryptographic Failures

[Back to README](../../README.md)

## Overview

Sensitive data needs protection in transit and at rest. Weak algorithms, reused nonces, misplaced keys, and weak password hashing undermine otherwise sound controls.

OWASP ranks this category 2 in the 2021 edition. It maps 29 CWEs and reports 4.49% average incidence and 46.44% maximum incidence in its contributed testing data.

## Common Weaknesses (CWEs)

| CWE ID | Name | Short explanation |
| --- | --- | --- |
| [CWE-319](https://cwe.mitre.org/data/definitions/319.html) | Cleartext transmission | Secrets travel unencrypted. |
| [CWE-321](https://cwe.mitre.org/data/definitions/321.html) | Hard-coded cryptographic key | A shared key ships with the application. |
| [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | Broken or risky algorithm | An obsolete primitive fails to provide expected security. |
| [CWE-328](https://cwe.mitre.org/data/definitions/328.html) | Weak hash | A fast or broken hash is used for a security decision. |
| [CWE-916](https://cwe.mitre.org/data/definitions/916.html) | Insufficient password hash effort | Offline guesses are too cheap. |

## Attack Scenarios

1. **Plaintext transport**
   - Preconditions — A sensitive route accepts HTTP.
   - Action in the test model — A synthetic client submits a dummy secret over cleartext.
   - Example input — A synthetic sign-in request to `http://app.example.test/`
   - Impact — An intermediary can read the request.

2. **Weak password storage**
   - Preconditions — A test database stores MD5 hashes.
   - Action in the test model — A reviewer models an attacker obtaining the hash table.
   - Example input — A fixture record labeled `hash_scheme=md5`
   - Impact — Low-entropy passwords are susceptible to offline guessing.

3. **ECB and embedded keys**
   - Preconditions — Exports use deterministic block encryption and an application-wide key.
   - Action in the test model — A reviewer compares repeated records and models source disclosure.
   - Example input — Two dummy exports containing repeated blocks
   - Impact — Patterns are visible and exposure of the key can compromise all exports.

## Vulnerable vs. Secure Code Examples

### Example 1

**❌ Vulnerable**

```python
import hashlib

stored_hash = hashlib.md5(password.encode('utf-8')).hexdigest()
```

**✅ Secure**

```python
from argon2 import PasswordHasher

password_hasher = PasswordHasher()
stored_hash = password_hasher.hash(password)
# On login, verify with password_hasher.verify(stored_hash, supplied_password).
# Handle mismatch as a generic authentication failure.
```

Argon2id uses random salts and costly verification. Tune parameters against production resource limits.

### Example 2

**❌ Vulnerable**

```nginx
server {
    listen 80;
    server_name app.example.test;
    location / { proxy_pass http://unix:/run/app.sock; }
}
```

**✅ Secure**

```nginx
server {
    listen 443 ssl;
    server_name app.example.test;
    ssl_certificate /etc/tls/fullchain.pem;
    ssl_certificate_key /etc/tls/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000" always;
    location / { proxy_pass http://unix:/run/app.sock; }
}
```

TLS protects the connection to the TLS terminator. Configure clients to use HTTPS from the first request and enable HSTS after HTTPS is ready.

## Prevention & Remediation

### Design

- [ ] Classify data and minimize retention. Use authenticated encryption such as AES-GCM with unique nonces per key.

### Code

- [ ] Use Argon2id or bcrypt for password storage and migrate legacy hashes after verified login or reset.

### Configuration

- [ ] Keep keys in a managed vault and enforce TLS with certificate and hostname validation on outbound connections.

### Operations

- [ ] Rotate keys and certificates, audit decryption access, and rehearse key compromise response.

## Detection & Testing

Use Semgrep to flag MD5 password hashing, embedded keys, and disabled TLS verification. Check negotiated protocols on owned endpoints and verify ciphertext tampering is rejected.

## References

- [OWASP A02:2021](https://top10.owasp.org/2021/A02_2021-Cryptographic_Failures/)
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)

[Previous](A01-broken-access-control.md) · [Next](A03-injection.md)
