# ChapelFlow Auth 2.0 — rollout

This first hardening increment retains existing role rules, MFA, password hashing, cookies and verification policy.

- Apply accounts migration 0019 before starting the new API build. Existing accounts have a nullable session identifier; legacy tokens remain usable until that account signs in again. A successful new login invalidates older access and refresh tokens.
- Refresh and login use a per-account PostgreSQL row lock; refresh replay is rejected. Session revocation invalidates Auth 2.0 access tokens.
- Registration commits its inactive verification state along with the member record. Email enqueue happens only after commit; a failed enqueue does not misreport a successful registration as failed. Users can request a resend. Durable outbox and broker monitoring remain follow-up work.
- Frontend stops repeated refresh attempts on terminal rejection and preserves retryability for transient errors.
- Before merging: check all migrations and CI, take a database backup, validate Redis and worker configuration, verify staging with all roles and MFA, and benchmark login/signup/refresh p95. Never run load tests against production without an approved test window.
- Rollback: redeploy the prior application code without reversing additive migration 0019. Be aware rollback also removes Auth 2.0 access-token invalidation, so prefer a forward fix for security regressions.
- Follow-up: regional latency measurements, production connection pool sizing, case-insensitive email uniqueness migration after duplicate audit, durable email outbox, admin health metrics, cross-tab refresh coordination, and production smoke testing.
