# A05:2021 – Security Misconfiguration

[Back to README](../../README.md)

## Overview

Application and infrastructure defaults can expose debug data, management features, and parsers. A repeatable baseline must apply across production, staging and ephemeral environments.

OWASP ranks this category 5 in the 2021 edition. It maps 20 CWEs and reports 4.51% average incidence and 19.84% maximum incidence in its contributed testing data.

## Common Weaknesses (CWEs)

| CWE ID | Name | Short explanation |
| --- | --- | --- |
| [CWE-16](https://cwe.mitre.org/data/definitions/16.html) | Configuration weakness | Runtime settings weaken the security posture. |
| [CWE-611](https://cwe.mitre.org/data/definitions/611.html) | XML external entities | A parser can resolve resources outside the document. |
| [CWE-614](https://cwe.mitre.org/data/definitions/614.html) | Missing Secure cookie attribute | A browser may send a cookie over cleartext. |
| [CWE-756](https://cwe.mitre.org/data/definitions/756.html) | Missing custom error page | Default responses can expose implementation details. |
| [CWE-1004](https://cwe.mitre.org/data/definitions/1004.html) | Missing HttpOnly cookie attribute | Client scripts can read a sensitive cookie. |

## Attack Scenarios

1. **Default credentials**
   - Preconditions — A fixture deployment enables its management interface.
   - Action in the test model — An operator models access with a vendor-default identity.
   - Example input — Management login for the synthetic `demo-admin` account
   - Impact — Administrative access becomes easier to obtain.

2. **Verbose errors**
   - Preconditions — Debug mode is enabled in a shared environment.
   - Action in the test model — Invalid test input causes an unhandled exception.
   - Example input — `GET /reports?limit=not-a-number`
   - Impact — Stack traces can reveal internals.

3. **Public storage**
   - Preconditions — A test bucket allows anonymous reads.
   - Action in the test model — An unauthenticated fixture client reads a synthetic object.
   - Example input — `GET /fixtures/demo-object.txt` with no credentials
   - Impact — Private files can become public.

4. **XXE**
   - Preconditions — An XML import feature accepts documents with external references.
   - Action in the test model — A fixture submits a document declaring a harmless external test resource.
   - Example input — An XML fixture labeled `external-reference-test`
   - Impact — A permissive parser could access files or networks.

## Vulnerable vs. Secure Code Examples

### Example 1

**❌ Vulnerable**

```python
from lxml import etree

parser = etree.XMLParser(resolve_entities=True, load_dtd=True)
root = etree.fromstring(xml_bytes, parser=parser)
```

**✅ Secure**

```python
from defusedxml.ElementTree import fromstring

if len(xml_bytes) > 64 * 1024:
    raise ValueError('XML document too large')
root = fromstring(xml_bytes, forbid_dtd=True, forbid_entities=True, forbid_external=True)
```

The parser refuses declarations and external references. Apply a request size cap at the edge as well.

### Example 2

**❌ Vulnerable**

```yaml
PublicAccessBlockConfiguration:
  BlockPublicAcls: false
  IgnorePublicAcls: false
  BlockPublicPolicy: false
  RestrictPublicBuckets: false
```

**✅ Secure**

```yaml
PublicAccessBlockConfiguration:
  BlockPublicAcls: true
  IgnorePublicAcls: true
  BlockPublicPolicy: true
  RestrictPublicBuckets: true
```

S3 public-access controls reject or ignore public grants. Pair them with narrow IAM grants and audit existing object access.

## Prevention & Remediation

### Design

- [ ] Separate management traffic and ship hardened defaults.

### Code

- [ ] Return generic error bodies with correlation IDs and reject DTDs for inbound XML.

### Configuration

- [ ] Remove default accounts, disable debug features, enforce private buckets, and set HSTS and content-type protections at the edge.

### Operations

- [ ] Detect drift against the deployment baseline and inventory externally exposed endpoints.

## Detection & Testing

Scan infrastructure definitions with Trivy and verify headers and error handling with ZAP. Test parser rejection and storage access with anonymous synthetic clients.

## References

- [OWASP A05:2021](https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/)
- [OWASP XML External Entity Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)

[Previous](A04-insecure-design.md) · [Next](A06-vulnerable-and-outdated-components.md)
