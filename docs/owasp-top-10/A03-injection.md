# A03:2021 – Injection

[Back to README](../../README.md)

## Overview

Injection happens when a database, shell, LDAP server, or browser interprets untrusted data as syntax. ORM query builders help when used with bindings. Raw queries and interpolated identifiers still require review.

OWASP ranks this category 3 in the 2021 edition. It maps 33 CWEs and reports 3.37% average incidence and 19.09% maximum incidence in its contributed testing data.

## Common Weaknesses (CWEs)

| CWE ID | Name | Short explanation |
| --- | --- | --- |
| [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | OS command injection | Untrusted text reaches shell syntax. |
| [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | Cross-site scripting | Untrusted data becomes browser markup or script. |
| [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | SQL injection | Values change the structure of a SQL statement. |
| [CWE-90](https://cwe.mitre.org/data/definitions/90.html) | LDAP injection | Untrusted text changes directory filter semantics. |
| [CWE-564](https://cwe.mitre.org/data/definitions/564.html) | Hibernate SQL injection | Interpolated ORM queries interpret untrusted text. |

## Attack Scenarios

1. **SQL query boundaries**
   - Preconditions — A read-only search uses raw SQL construction.
   - Action in the test model — A test client supplies a name containing punctuation, such as O’Connor.
   - Example input — `GET /profiles?name=O%E2%80%99Connor`
   - Impact — Query errors or unintended matches indicate weak separation.

2. **Command boundaries**
   - Preconditions — A media worker invokes a tool using shell text.
   - Action in the test model — A fixture filename includes whitespace and punctuation.
   - Example input — Filename `sample holiday photo.jpg`
   - Impact — The tool may receive unexpected arguments or the shell may interpret input.

3. **Browser output**
   - Preconditions — A comment is rendered as HTML.
   - Action in the test model — A test comment contains innocuous markup such as `<b>sample</b>`.
   - Example input — Comment `<b>sample</b>`
   - Impact — If markup renders, the sink may allow attacker-controlled active content.

4. **LDAP filter boundaries**
   - Preconditions — A directory lookup uses string concatenation.
   - Action in the test model — A fixture username contains a directory filter metacharacter.
   - Example input — Fixture username containing a literal parenthesis
   - Impact — Directory search semantics can change.

## Vulnerable vs. Secure Code Examples

### Example 1

**❌ Vulnerable**

```javascript
const query = `SELECT display_name FROM profiles WHERE email = '${req.query.email}'`;
const result = await pool.query(query);
```

**✅ Secure**

```javascript
const result = await pool.query(
  'SELECT display_name FROM profiles WHERE email = $1',
  [req.query.email]
);
```

Binding keeps input in a value position. Choose identifiers from a fixed allowlist if sorting is configurable.

### Example 2

**❌ Vulnerable**

```javascript
import { exec } from 'node:child_process';

exec(`file --brief ${uploadedFilename}`, handleResult);
```

**✅ Secure**

```javascript
import { execFile } from 'node:child_process';

// This absolute path comes from trusted, server-managed storage.
execFile('/usr/bin/file', ['--brief', '--', storedUploadPath], {
  timeout: 2000, maxBuffer: 8192
}, handleResult);
```

A fixed executable and argument array avoid shell parsing. The option terminator prevents a path from being interpreted as a flag.

## Prevention & Remediation

### Design

- [ ] Separate untrusted input from interpreter syntax and grant service accounts narrow permissions.

### Code

- [ ] Bind SQL values, allowlist dynamic identifiers, use LDAP filter encoding or a filter builder, and use textContent or contextual output encoding for HTML.

### Configuration

- [ ] Enforce CSP with a nonce-based script policy as defense in depth. Keep process spawning sandboxed and use fixed executable paths.

### Operations

- [ ] Track raw SQL, process creation and HTML sinks during review.

## Detection & Testing

Use Semgrep for interpolated queries and unsafe sinks. In an isolated environment, use ZAP or Burp to inspect encoding and compare literal input handling across search, render and process boundaries.

## References

- [OWASP A03:2021](https://top10.owasp.org/2021/A03_2021-Injection/)
- [OWASP Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)

[Previous](A02-cryptographic-failures.md) · [Next](A04-insecure-design.md)
