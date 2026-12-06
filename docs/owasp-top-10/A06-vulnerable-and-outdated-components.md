# A06:2021 – Vulnerable and Outdated Components

[Back to README](../../README.md)

## Overview

Dependencies include transitive libraries, runtime images and infrastructure. Log4Shell illustrates how a vulnerable library can be buried in a distribution and remain after source dependencies are updated.

OWASP ranks this category 6 in the 2021 edition. It maps 3 CWEs and reports 8.77% average incidence and 27.96% maximum incidence in its contributed testing data.

## Common Weaknesses (CWEs)

| CWE ID | Name | Short explanation |
| --- | --- | --- |
| [CWE-937](https://cwe.mitre.org/data/definitions/937.html) | 2013 vulnerable components category | Historical mapping for known vulnerable dependencies. |
| [CWE-1035](https://cwe.mitre.org/data/definitions/1035.html) | 2017 vulnerable components category | Historical mapping for known vulnerable dependencies. |
| [CWE-1104](https://cwe.mitre.org/data/definitions/1104.html) | Use of unmaintained third-party components | Upstream fixes may be unavailable. |

## Attack Scenarios

1. **Transitive Log4j exposure**
   - Preconditions — A fixture packages an outdated Log4j release indirectly.
   - Action in the test model — A modeled attacker supplies data that reaches an affected logging path.
   - Example input — Log event with message `inventory fixture`
   - Impact — Depending on configuration and release, code execution could result.

2. **Stale container**
   - Preconditions — A patched application still ships on an outdated base image.
   - Action in the test model — A modeled request reaches the affected runtime component.
   - Example input — `GET /health` against the candidate image as a deployment probe
   - Impact — Runtime compromise remains possible.

3. **Abandoned package**
   - Preconditions — A production parser depends on an unsupported package.
   - Action in the test model — A test fixture exercises an input path covered by a published advisory.
   - Example input — Document fixture associated with a dependency advisory
   - Impact — No upstream fix is available for that dependency line.

## Vulnerable vs. Secure Code Examples

### Example 1

**❌ Vulnerable**

```yaml
steps:
  - run: npm install
```

**✅ Secure**

```yaml
steps:
  - run: npm ci
  - run: npm audit --omit=dev --audit-level=high
```

The lockfile fixes the resolved tree and the audit checks production dependencies against known advisories.

### Example 2

**❌ Vulnerable**

```bash
npm audit --package-lock-only
docker push "$RELEASE_IMAGE_TAG"
```

**✅ Secure**

```bash
trivy image --severity HIGH,CRITICAL --exit-code 1 "$RELEASE_IMAGE_DIGEST"
```

Scanning the deployed digest includes image layers outside the application manifest.

## Prevention & Remediation

### Design

- [ ] Assign ownership and replacement deadlines for unsupported components.

### Code

- [ ] Commit dependency locks, review transitive changes, and use Dependabot or an equivalent update service.

### Configuration

- [ ] Pin build and deployment images to approved digests and scan the exact release artifact.

### Operations

- [ ] Generate an SBOM per release, map inventory to advisories and prioritize affected deployments by reachability and exposure.

## Detection & Testing

Use OWASP Dependency-Check for Java and npm audit for Node. Validate scanner coverage against a representative build artifact and verify staged upgrades before redeploying.

## References

- [OWASP A06:2021](https://top10.owasp.org/2021/A06_2021-Vulnerable_and_Outdated_Components/)
- [OWASP Vulnerable Dependency Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html)

[Previous](A05-security-misconfiguration.md) · [Next](A07-identification-and-authentication-failures.md)
