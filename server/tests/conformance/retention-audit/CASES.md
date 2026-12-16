# Retention and audit HTTP cases (#290, #760)

Run `suite_chat` with the `retention_audit::` filter against a disposable
PostgreSQL database. The [Compliance domain](../../../crates/domains/compliance/DOX.md)
owns 14 registrations here. The live fixtures cover content search and purge
as well as the retention and audit consoles.

| Registration under `/api/admin` | Checks |
| --- | --- |
| GET and POST `/retention/policies` | Global and domain visibility, empty and nullable descriptions, current authority and creation |
| PUT and DELETE `/retention/policies/{id}` | Ownership, pre-image, null patch fields, action changes, repeats and rollback |
| GET and PUT `/retention/logs` | Global gate, missing and invalid values, replacement, configuration notifications and failed reads |
| POST `/retention/prune` | Eligible rows, WORM exclusions and propagation of database errors |
| GET `/audit` | Filters, pagination, empty results, nullable fields, malformed user IDs and query encoding |
| GET `/audit/csv` | Formula escaping, multiline cells, nullable target type and complete rows |
| GET `/audit/verify` | Trusted audit keys, bounds, empty range and invalid chain |
| GET and PUT `/audit/policy` | Reason-header gate, mandatory body reason, valid area lists, policy read failure and atomic audit |
| POST `/content-search/search` | KQL, sender-only search, mailbox and date filters, malformed input, failed row decoding and 64 KiB body cap |
| POST `/content-search/delete` | Held, duplicate, missing and cross-mailbox IDs, reason length, rollback and delivery events |

## Authority

Retention policy listing includes global policies and those in the
authenticated domain. Domain administrators can change only their own
policies. The log console, audit console and content operations require
global authority. Check the audited denial for scoped or missing grants,
including a token whose signed claims outlive the current permission.

The audit console requires `audit.read` for reads and `audit.export` for CSV
and policy writes. Verify the sensitive-action denial for a missing required
header. Failure to read that requirement returns 500. A policy audit failure
must roll back both the audit policy and the retention policy changes in
their respective transactions (#437). Restore the previous chain cutover,
audit settings and log-retention values after the fixture.

## Wire and committed state

Keep literal malformed request bodies and URIs. Require one complete JSON
object, exact field names and typed list elements. Invalid dates, malformed
KQL, NUL and unclosed quotes return 400. Compare the whole response,
including exact CSV cells. The empty policy-list GET and the bad-query GET
are separate cases.

Compare all affected rows and untouched columns for both principals.
Log setting replaces four values and emits four ordered `config_changed`
events. Purge preserves held messages and accounts for duplicate and missing
targets. Exercise holds stamped on individual messages as well as mailbox
flags changed after delivery. Check message and tag counters, mailbox email
state, `destroyed` journal entries, admin audit and both tag channels.

The route sweep verifies local dispatch for all 14 registrations. Fourteen
COMMIT cuts cover both sides of seven write forms. Each returns HTTP 503
without an operation ID. Check exact committed or rolled-back effects and an
unchanged receipt set. Read the affected resource as the original caller on a
fresh connection, then issue a different request without replaying the write.
See `sql/tests/rust_retention_audit.pg` for the reducer checks.
