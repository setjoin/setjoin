# WORM Compliance — SEC 17a-4(f), FINRA 4511(c), CFTC 1.31(c)-(d)

> Setjoin uses S3 Object Lock for blob retention. Confirm the effective policy and the protected version before relying on it.
> **Code** — [Rust boot storage setup](../../server/crates/boot/src/storage.rs), [Rust HTTP blob upload](../../server/crates/domains/blobs/src/http/blobs.rs), and [Rust blob retention](../../server/crates/domains/blobs/src/retention.rs) record `blob.worm_arm` retries in PostgreSQL.
> **Verification:** [Verification commands](../guides/VERIFICATION_COMMANDS.md#push-ecies-and-worm-retention-checks)
> **References:** [SECURITY.md](../ref/SECURITY.md) (email security), [DATABASE_SECURITY.md](../standards/DATABASE_SECURITY.md) (query security)

---

## What Is WORM?

WORM stands for *write once, read many*. In this guide the protected unit is
an object **version**. The applicable retention schedule depends on the
organization, jurisdiction and record type. Review the [source rules](#references)
before configuring storage. A software default or passing test does not
establish compliance.

### Key WORM Properties

1. Check the retention mode and deadline on the specific version.
2. New versions can coexist with a protected version.
3. A delete marker can hide a protected version from ordinary reads.
4. Evaluate legal holds separately from time-based protection.

### Legal Hold

A legal hold can continue to protect a version after its retention date.
A hold and a retention period operate independently. See
[Amazon S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html).

---

## How Our Implementation Works

### Architecture

The [HTTP upload handler](../../server/crates/domains/blobs/src/http/blobs.rs)
tracks a durable `blob.worm_arm` job when retention applies. It promotes the
temporary object to its canonical key before applying retention.

```text
Promote object → apply retention on canonical key → record the lock
                     │                                   │
                     └── on either failure, expedite the pending retry
```

A successful upload can return HTTP 201 with a retry outstanding. Inspect
the specific object version and the [retention work queue](../../server/crates/domains/blobs/src/retention.rs)
to establish protection. A write response alone cannot prove a lock.

### Components

| Current owner | Responsibility |
| --- | --- |
| [Rust boot](../../server/crates/boot/src/lib.rs) | Starts bucket checks when the storage subsystem and WORM are active. |
| [Storage setup](../../server/crates/boot/src/storage.rs) | Creates a missing bucket and submits the Object Lock policy. |
| [Blob retention](../../server/crates/domains/blobs/src/retention.rs) | Applies retention to a canonical key and defines the retry identity. |
| [Compliance adapter](../../server/crates/http-adapters/src/compliance.rs) | Coordinates legal holds for message objects. |

The [retired gateway design](https://github.com/setjoin/setjoin/blob/3ae8ca5bdececc6b849022c4b845a61415af1fe1/docs/compliance/WORM_COMPLIANCE.md#components)
documents the old Go components and their startup checks.

### Compliance Mode vs Governance Mode

| Property | Compliance | Governance |
|---|---|---|
| Delete locked object | **Never** — even root/administrator | Requires `BypassGovernanceRetention` permission |
| Verification | Inspect the protected version and its retain-until date | Also check who has bypass privileges |
| Administration | Irreversible within retention period | Reversible by authorized principals |
| Bypass header | Not accepted | `x-amz-bypass-governance-retention: true` |

Choose the mode using the approved retention policy and the actual provider's
capabilities. Verify both configuration and enforcement.

### Startup Safety Check

When object storage is active and WORM is configured, the
[boot sequence](../../server/crates/boot/src/lib.rs) calls
[`ensure_worm_bucket` and `init_worm`](../../server/crates/boot/src/storage.rs).
A missing bucket triggers a creation request with Object Lock enabled. The
server then submits the configured default retention policy. Bucket bootstrap
errors, invalid settings and rejected policy writes prevent startup.

The retired Go gateway's `StartupWORMCheck` used a different mechanism.
A successful start does not establish the retention state of older versions.

---

## Shared Responsibility Model

WORM compliance is a **shared responsibility** between the software platform and the deploying organization.

<a id="platform-responsibility-prism-mailserver"></a>

### Platform Responsibility (Setjoin)

- Validate the configured mode and retention period on the storage startup path.
- Request the bucket policy and apply object retention after upload promotion.
- Track a durable retry when the per-object operation or lock recording fails.
- Keep [legal holds](../../server/crates/domains/compliance/DOX.md) distinct from upload retention.

### Customer Responsibility

- **Physical security**: The storage backend (SeaweedFS, AWS S3, MinIO) must be physically secured and access-controlled.
- **Credential management**: S3 access keys must be rotated, scoped to least privilege, and never hardcoded.
- **Network security**: The S3 endpoint must be protected by firewall rules, TLS, and VPC boundaries where applicable.
- **Audit logging**: S3 access logs must be enabled, shipped to a SIEM, and retained for the regulatory period.
- Obtain the independent assessment required for the deployment.
- **Legal hold procedures**: The organization must define and follow procedures for placing, tracking, and releasing legal holds.
- **Database records**: Message metadata (subject, from, to, timestamps) in PostgreSQL is not WORM-protected by this mechanism. The customer must implement PostgreSQL-level protections (audit logging, restricted access, replication) as part of their compliance posture.

### Not Included by This Mechanism

- **PostgreSQL records** — The `messages`, `message_tags`, and related tables are not protected by S3 Object Lock. They reside in a separate database and are subject to normal database access controls. See [DATABASE_SECURITY.md](../standards/DATABASE_SECURITY.md) for database query security standards.
- Parsed email headers stored in PostgreSQL lie outside S3 Object Lock.
- **User metadata**: Account records, login history, and configuration data are not WORM-protected.

---

## Configuration Guide

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `WORM_MODE` | Empty | Enables `compliance` or `governance` mode when set. |
| `WORM_RETENTION_DAYS` | `2557` | Default duration in days. Set a positive value for your retention policy. |
| `WORM_LEGAL_HOLD_ENABLED` | Enabled with WORM | Controls object legal-hold handling in the compliance adapter. |

### Enabling WORM

```bash
# Example only. Verify the approved duration before applying it.
export WORM_MODE=compliance
export WORM_RETENTION_DAYS=2557   # example duration in days
export WORM_LEGAL_HOLD_ENABLED=true
```

### Custom Retention Periods

Set `WORM_RETENTION_DAYS` to the approved number of days. Check the effective
policy on the provider, including any retention already in force.

### Non-Regulated Deployments

For internal retention policies where regulatory immutability is not required:

```bash
export WORM_MODE=governance
export WORM_RETENTION_DAYS=365
```

### Disabling WORM

Leaving `WORM_MODE` unset disables Setjoin's WORM setup. Existing provider
policies, version locks and holds can remain in force.

### Bucket Setup (One-Time)

Grant the deployment the permissions its storage provider requires for bucket
creation and Object Lock configuration. Setjoin can create a missing bucket
with locking enabled. For existing buckets verify versioning, provider support
and policy permissions before enabling WORM. On AWS, follow the
[Object Lock configuration procedure](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html).
Verify existing versions independently of the default for new writes.

---

## Verification

<a id="1-write-a-blob-and-attempt-deletion"></a>
<a id="2-check-retention-status"></a>
<a id="3-check-legal-hold-status"></a>
<a id="4-attempt-legal-hold-placement"></a>
<a id="5-verify-the-gateway-will-not-start-with-mismatched-config"></a>

### Testing Immutability

Use an isolated bucket with disposable, versioned objects. Record the
provider, version ID, receipt, effective mode and retain-until date. Match
them to the upload and the corresponding job. Check the provider's
version-specific response under the approved test procedure. On Amazon S3,
[a delete marker](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)
can conceal an object while its protected version remains intact.

The [previous manual checklist](https://github.com/setjoin/setjoin/blob/3ae8ca5bdececc6b849022c4b845a61415af1fe1/docs/compliance/WORM_COMPLIANCE.md#testing-immutability)
refers to the retired gateway. Keep live storage verification separate from
the fixture tests below.

### Automated Verification (Unit Tests)

Use the [verification catalog](../guides/VERIFICATION_COMMANDS.md#push-ecies-and-worm-retention-checks)
to run the `setjoin-blobs` configuration and timestamp tests. They exercise
the retention settings without contacting a bucket.

### Integration Test

Follow the [upload retention check](../guides/VERIFICATION_COMMANDS.md#push-ecies-and-worm-retention-checks)
on a fresh test database. The [fixtures](../../server/bins/setjoind/tests/blob_upload.rs)
cover both retention modes and the pending retry after a refusal. They cannot
establish real bucket configuration, deletion protection, legal hold enforcement
or regulatory certification.

---

## Certification Path

The repository documents technical controls and test coverage. Determine
the applicable assessment and evidence requirements for the deployment
with a qualified reviewer.

<a id="recommended-auditor"></a>

### What the Auditor Will Examine

| Area | Evidence to obtain |
| --- | --- |
| Startup | Mode, effective retention days and provider policy response |
| Uploads | Version IDs, retention state and any outstanding retries |
| Holds | Application records and corresponding storage-provider state |
| Recovery | Protection of restored versions, with separate database controls |

### Certification Process

Scope the deployment, inventory covered records, retain test results and
obtain the required assessment. Include access controls and recovery tests.

### Important Note

An automated fixture run cannot certify a storage provider or deployment.

---

## Limitations

### Blob Storage Only

WORM protection applies exclusively to objects stored in the S3-compatible blob backend (SeaweedFS, AWS S3, MinIO, etc.). The following are **not** WORM-protected:

| Data | Location | Protected by WORM? | Mitigation |
|---|---|---|---|
| Email raw body blobs | S3 | Depends on the stored version | Verify provider retention |
| Email attachments | S3 | Depends on the stored version | Verify provider retention |
| Message metadata | PostgreSQL `messages` table | No | RLS, audit logging, replication |
| Parsed headers | PostgreSQL `message_headers` table | No | RLS, audit logging, replication |
| Tags and folders | PostgreSQL `message_tags` table | No | RLS, audit logging, replication |
| User accounts | PostgreSQL `users` table | No | RLS, audit logging, replication |
| Audit log | PostgreSQL `audit_log` table | No | WAL archiving, external replication |
| Configuration | PostgreSQL `system_config` table | No | Change tracking, version history |
| Backups (optional) | S3 (backup bucket) | Yes — if `BACKUP_OBJECT_LOCK` is configured | — |

### Provider Compatibility

Verify the actual provider and version with the checks above. An S3-compatible
API alone gives no assurance of Object Lock support. In particular, verify
retention and hold behavior on the installed SeaweedFS version.

The [former provider matrix](https://github.com/setjoin/setjoin/blob/3ae8ca5bdececc6b849022c4b845a61415af1fe1/docs/compliance/WORM_COMPLIANCE.md#provider-compatibility)
records historical assumptions. It does not qualify a provider or version.

<a id="object-lock-must-be-enabled-at-bucket-creation"></a>

### Bucket creation and existing buckets

[Amazon S3 supports existing buckets](https://aws.amazon.com/about-aws/whats-new/2023/11/amazon-s3-enabling-object-lock-buckets/).
Plan any irreversible change separately and review older versions before
depending on a new default policy.

### Retention Period Cannot Be Shortened

Once an object is locked in compliance mode, its retention period cannot be reduced — only extended. This is inherent to the S3 Object Lock specification and is the defining characteristic of compliance mode.

### No Cryptographic Chain of Custody

This implementation does not include a Merkle tree or blockchain-based chain of custody. It relies on S3 Object Lock as the immutability primitive. For deployments requiring cryptographic proof of non-tampering, an external blockchain anchoring service would need to be integrated.

---

## Operational Procedures

### Placing a Legal Hold

Use the authorized case workflow. Record the affected version IDs and verify
their hold status at the provider. See the [compliance adapter](../../server/crates/domains/compliance/DOX.md).

### Releasing a Legal Hold

Require authorization for the specific case. Verify the affected versions
and any remaining time-based retention after the release.

### Extending Retention

Confirm the intended deadline on each affected version and preserve both
the original and updated provider receipts.

### Monitoring WORM Status

The retired Go gateway exposed `GET /admin/storage/retention`. The
[historical response](https://github.com/setjoin/setjoin/blob/3ae8ca5bdececc6b849022c4b845a61415af1fe1/docs/compliance/WORM_COMPLIANCE.md#monitoring-worm-status)
does not describe a current endpoint. Use the
[version-specific checks](#testing-immutability) and review the durable
retry state before relying on a retention receipt.

---

## References

- [SEC Rule 17a-4(f)](https://www.ecfr.gov/current/title-17/chapter-II/part-240/section-240.17a-4) — Electronic records retention for broker-dealers
- [FINRA Rule 4511(c)](https://www.finra.org/rules-guidance/rulebooks/finra-rules/4511) — Books and records preservation
- [CFTC Rule 1.31(c)-(d)](https://www.ecfr.gov/current/title-17/chapter-I/part-1/section-1.31) — Regulatory records
- [AWS S3 Object Lock Documentation](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)
- [Amazon S3 Object Lock configuration](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html)
- [SECURITY.md](../ref/SECURITY.md) — Email security implementation status
- [DATABASE_SECURITY.md](../standards/DATABASE_SECURITY.md) — Database query security standards
