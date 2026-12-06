# A04:2021 – Insecure Design

[Back to README](../../README.md)

## Overview

Insecure design arises when a required security invariant is absent from the workflow. Threat model trust boundaries and document abuse cases before implementation, including concurrency and retries.

OWASP ranks this category 4 in the 2021 edition. It maps 40 CWEs and reports 3.00% average incidence and 24.19% maximum incidence in its contributed testing data.

## Common Weaknesses (CWEs)

| CWE ID | Name | Short explanation |
| --- | --- | --- |
| [CWE-209](https://cwe.mitre.org/data/definitions/209.html) | Sensitive error messages | Failure behavior may reveal internals. |
| [CWE-653](https://cwe.mitre.org/data/definitions/653.html) | Insufficient compartmentalization | One breached function reaches unrelated assets. |
| [CWE-799](https://cwe.mitre.org/data/definitions/799.html) | Unrestricted interaction frequency | Abusive activity can consume disproportionate resources. |
| [CWE-840](https://cwe.mitre.org/data/definitions/840.html) | Business logic errors | Domain rules permit unintended outcomes. |
| [CWE-841](https://cwe.mitre.org/data/definitions/841.html) | Improper workflow enforcement | Required stages can be skipped or reordered. |

## Attack Scenarios

1. **Coupon replay**
   - Preconditions — A promotion has a one-use rule.
   - Action in the test model — Two fixture checkouts attempt the same redemption concurrently.
   - Example input — Two identical `POST /checkout` requests for a test coupon
   - Impact — A non-atomic check can grant duplicate credits.

2. **Skipped approval**
   - Preconditions — Refunds require approval.
   - Action in the test model — A fixture calls the settlement operation while the refund is pending.
   - Example input — `POST /refunds/test-refund/settle` with a pending fixture
   - Impact — Funds can move before review.

3. **Reservation exhaustion**
   - Preconditions — Holds require no durable account limit.
   - Action in the test model — One test account creates holds up to the fixture inventory.
   - Example input — `POST /reservations` for units in a synthetic inventory
   - Impact — Other users lose access to capacity.

## Vulnerable vs. Secure Code Examples

### Example 1

**❌ Vulnerable**

```sql
SELECT COUNT(*) FROM coupon_redemptions
WHERE account_id = :account_id AND coupon_id = :coupon_id;
-- Application checks count == 0, then runs INSERT in a separate step:
INSERT INTO coupon_redemptions (account_id, coupon_id)
VALUES (:account_id, :coupon_id);
```

**✅ Secure**

```sql
ALTER TABLE coupon_redemptions
  ADD CONSTRAINT one_redemption UNIQUE (account_id, coupon_id);
```

The database enforces uniqueness even under concurrent requests. Record the redemption and discount in one transaction.

### Example 2

**❌ Vulnerable**

```sql
UPDATE refunds
SET status = 'settled'
WHERE id = :refund_id;
```

**✅ Secure**

```sql
UPDATE refunds
SET status = 'settling'
WHERE id = :refund_id AND status = 'approved'
RETURNING id;
```

The update claims an approved refund atomically. Require one updated row and enqueue the settlement in the same transaction.

## Prevention & Remediation

### Design

- [ ] Document business invariants and abuse cases in the threat model.

### Code

- [ ] Make inventory, accounting and transitions atomic. Use idempotency keys and a transactional outbox for retries and external effects.

### Configuration

- [ ] Apply per-user and global quotas with bounded hold lifetimes.

### Operations

- [ ] Alert on reconciliation differences and unusual redemption or reservation rates.

## Detection & Testing

Test workflows out of sequence and under concurrent retries. Use Burp for manual state-transition tests and assert the database and downstream side effects, including rollback paths.

## References

- [OWASP A04:2021](https://top10.owasp.org/2021/A04_2021-Insecure_Design/)
- [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html)

[Previous](A03-injection.md) · [Next](A05-security-misconfiguration.md)
