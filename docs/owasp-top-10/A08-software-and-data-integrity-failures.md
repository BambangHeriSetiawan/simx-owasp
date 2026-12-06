# A08:2021 – Software and Data Integrity Failures

[Back to README](../../README.md)

## Overview

Integrity requires proof that software and security-sensitive data came from an approved source and were not modified. Build trust, update trust and deserialization safety are separate controls.

OWASP ranks this category 8 in the 2021 edition. It maps 10 CWEs and reports 2.05% average incidence and 16.67% maximum incidence in its contributed testing data.

## Common Weaknesses (CWEs)

| CWE ID | Name | Short explanation |
| --- | --- | --- |
| [CWE-345](https://cwe.mitre.org/data/definitions/345.html) | Insufficient data authenticity verification | An untrusted source can supply accepted data. |
| [CWE-353](https://cwe.mitre.org/data/definitions/353.html) | Missing integrity checking | Modification may go undetected. |
| [CWE-494](https://cwe.mitre.org/data/definitions/494.html) | Code download without integrity checks | An update may run without verification. |
| [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | Deserialization of untrusted data | Input can instantiate unintended objects or behavior. |
| [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | Untrusted functionality inclusion | External code executes across a trust boundary. |

## Attack Scenarios

1. **Unsigned update**
   - Preconditions — An updater trusts any artifact served at a configured URL.
   - Action in the test model — A fixture substitutes a benign unsigned binary.
   - Example input — Artifact `fixture-update.bin` without a signature
   - Impact — The same channel could deliver unauthorized code.

2. **Unsafe deserialization**
   - Preconditions — An import allows polymorphic object creation.
   - Action in the test model — A fixture includes an unknown type discriminator.
   - Example input — JSON object with `"type": "unknown-fixture"`
   - Impact — The parser may instantiate unintended classes.

3. **CI/CD poisoning**
   - Preconditions — A release job trusts artifacts from unreviewed builds.
   - Action in the test model — A synthetic pull request produces a changed artifact.
   - Example input — Artifact produced by an unreviewed test pull request
   - Impact — Unreviewed code could be promoted and signed.

## Vulnerable vs. Secure Code Examples

### Example 1

**❌ Vulnerable**

```python
import pickle

data = pickle.loads(body)
```

**✅ Secure**

```python
import json

if len(body) > 4096:
    raise ValueError('Request too large')
data = json.loads(body)
if not isinstance(data, dict) or set(data) != {'display_name'}:
    raise ValueError('Invalid document')
if not isinstance(data['display_name'], str) or not 1 <= len(data['display_name']) <= 80:
    raise ValueError('Invalid display name')
```

JSON decoding yields data structures, and validation limits allowed fields before use.

### Example 2

**❌ Vulnerable**

```bash
curl -fsSL "https://updates.example.test/release.tar.gz" -o "$artifact"
tar -xzf "$artifact" -C /opt/app
```

**✅ Secure**

```bash
openssl dgst -sha256 -verify /etc/updater/release-public.pem \
  -signature "$signature" "$artifact" || exit 1
# Promote the verified bytes from protected staging only.
```

Verification authenticates the signed artifact under a provisioned trusted key. Enforce release freshness and prevent staging writes between verification and installation.

## Prevention & Remediation

### Design

- [ ] Separate untrusted builds from signing and releases. Define a trusted provenance and rollback policy.

### Code

- [ ] Use bounded schema-validated data formats and verify update signatures before installation.

### Configuration

- [ ] Pin CI actions to reviewed commits, minimize token permissions, and apply Subresource Integrity to fixed third-party browser assets.

### Operations

- [ ] Rotate compromised signers, revoke affected releases and audit provenance against approved source revisions.

## Detection & Testing

Use Semgrep for unsafe deserializers. Confirm rejected signatures, modified bytes and unauthorized CI origins in fixture builds. Review replay and downgrade behavior separately.

## References

- [OWASP A08:2021](https://top10.owasp.org/2021/A08_2021-Software_and_Data_Integrity_Failures/)
- [OWASP Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)

[Previous](A07-identification-and-authentication-failures.md) · [Next](A09-security-logging-and-monitoring-failures.md)
