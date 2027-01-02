# Self-service identity in setjoind (#494, #760)

The mail listener owns the F21 self-service registrations.
`admin-adapters/src/identity_self_service.rs` verifies admission, selects
the principal and delegates to the identity domain. `identity_migration.rs`
and `identity_smime.rs` handle job and certificate requests. Bind all
ownership to the verified user or primary mailbox. A query id or submitted
address can name a target only.

## HTTP and transaction boundaries

Use the shared JSON reader and closed object types. Reject a second
value, duplicate fields, unknown names, invalid text and positional
objects. Limit app password, webhook, read receipt, IMAP test and
migration commands to 1 MiB. Compose DLP accepts 2 MiB. Reject malformed
URL encoding and parse complete integer ids with range checks. Return
the shared problem document for failures without exposing database
errors or private material.

Mutations use actor-bound transactions with explicit commit. Only a
confirmed commit releases a generated value or a successful write result.
An unknown outcome returns 503 without an operation ID. Do not replay
the write. These commands add no extra business audit, JMAP state bump
or notification.

## App passwords and webhooks

List only the user's rows. An app password is a random `mail-ap-` value
returned once. Store its SHA-256 digest. The limit is ten active entries.
Revoke by user and id. A missing, foreign or already revoked id returns
404. Zero-row revokes and webhook deletes write no operation receipt.

Check the webhook count before body decoding. Return 503 when it
cannot be established and 409 at twenty subscriptions. Require a public
HTTP(S) URL, unique catalog events and self scope. Resolve hostnames
during registration and reject missing answers or any non-public address.
Delivery applies its own public address check. Store the sealed signing
secret under the configured codec. Never include current or previous
secrets or ciphertext in list responses. Delete only an owned subscription.
Missing or foreign rows return 404.

## Directory and compose

An explicit org-chart target requires `users.read`. Use live governed
permissions for admins. Return 403 for denied access or a target outside
the actor's domain. The dedicated worker verifies domain reach in each
profile, manager and report query. A failed lookup returns 500. Never
present a partial chart.

MailTips verifies delegate rights on the worker credential. It uses the
request credential to read sender preferences, local domains and
mailbox-scoped vacation dates. Preserve duplicate recipients, group
external warnings in domain order and expose only dates for absences.
A failed query or row decode returns 500. DLP checks short-circuit
before decoding when the feature is disabled. Otherwise run the
mailbox-scoped `dlp_evaluate_draft` without recording a violation.
An unavailable policy check returns 503.

`send_read_receipt` enforces ownership, consent, the ask/always/never
preference and deduplication. Publish the receipt and outbound MIME
together, leaving read status and JMAP state unchanged. Malformed
or overflowing message ids return 400 before lookup. An unreachable
message follows the reducer's database error path.

## S/MIME

Empty certificate lists return `{"certs":null}`. List metadata only.
Reject invalid multipart text with 400 before persistence. A query
label takes precedence over a form label. Malformed, missing or
mismatched keys are invalid. A database failure returns 500.

Bound personal uploads to 5 MiB. Parse the first certificate and
private key, verify the pair and encrypt the key with `pgp_sym_encrypt`.
An expired personal certificate can be retained. Upload, default switch
and deletion lock the authenticated owner's enabled user row before
reading certificates. The next statement uses a fresh `READ COMMITTED`
snapshot, so the first committed upload stays default when two labels
arrive concurrently. A missing owner or incompatible isolation level
aborts the command. Preserve the original timestamp and default status
on replacement. `rust_identity_smime_cert_delete` atomically promotes a
survivor when necessary. `rust_identity_smime_cert_default` changes only
the user's rows. Roll back every flag on a lookup or update error.

Bound recipient imports to 2 MiB. Require an unexpired, encryption-capable
certificate with a subject alternative email address. Deduplicate by
owner, email and fingerprint. Preserve first-seen time, certificate
and validity dates on conflict. Keep the current label on blank replacement.
Omit absent labels or dates from lists. Missing or foreign targets for
delete or default return 404.

## Migration

A non-guest principal with zero owned mailboxes may use the migration
routes with user authority only. Preserve live revocation checks and
refuse a lifecycle-denied mailbox. Starting a migration requires an
owned mailbox. Repeat ownership checks on insert. A missing mailbox
returns 400. Reject bulk, impersonation, M365 and per-job private
network exceptions. Keep explicit aliases for `source_type`,
`conflict_strategy`, `imap_config` and `ews_config` alongside `sourceType`,
`conflictStrategy`, `imapConfig` and `config`. Reject duplicate aliases
or competing credential shapes.

Allow EWS or combinations of IMAP, ICS and VCF. Seal the configuration
with the migration codec and explicit self-service provenance. An
active job blocks a second admission with 409. Only a committed pending
id reaches the shared orchestrator. Start IMAP only with TLS or STARTTLS.
Refuse plaintext in the connection test. The test uses the shared dialer
and a 30-second overall deadline. Return a sanitized connection result
without creating a job.

Status shows the newest non-completed job, including failed and
cancelled jobs. Omit sealed configuration. History deletion removes
only owned completed, failed and cancelled jobs and cascades their
source records. Repeated deletion can return a zero count.

### Latest migration receipt

Only `GET /auth/me/migration?projection=latest` with that exact raw query opts in.
`HEAD`, other selectors and combined parameters retain the existing response.
The reader uses the same verified principal and returns one owned job. Pending,
testing, fetching, importing and paused jobs take precedence over terminal jobs.
Within each group, newest creation time wins, then greatest ID. A successful
response carries `Cache-Control: no-store`. An empty history yields
`{"projection":"latest","status":"none"}`. A job yields exactly `projection`,
`status`, a positive decimal string `id`, `sources` and `progress`. A failed query
or invalid job identity returns an error. A browser talking to an older server
must never infer completion from disappearance.

`sources` lists distinct values in `imap`, `ics`, `vcf`, `ews`, `m365` order. The reader
splits on `|` and trims each part. An empty or unrecognized part, or a source over
128 bytes, makes the entire list unknown (`[]`). Exchange categories do not
establish a component breakdown.

`progress` contains only available nonnegative safe integer counters from
`connector.items_done`, `connector.items_failed`, `connector.imported`,
`ics.imported`, `ics.skipped`, `vcf.imported` and `vcf.skipped`. Empty categories
are omitted. The whole object can be empty. Missing counts remain unknown.
The connector reports no trustworthy total, so it cannot establish a percentage.

### Migration controls

Cancel selects the newest active or paused job. Pause selects a fetching
or importing job. Resume selects a paused job. Cancel acknowledges the
signal with 204 and pause or resume with 202. The worker owns subsequent
state changes. A missing or foreign job returns 404. Database lookup
failures and stale jobs without a running task return 500.

Check upload ownership before reading up to 64 MiB of multipart data.
Store the first ICS and VCF files in that order. Empty files produce no
PUT. A storage failure returns 500. An accepted ICS remains stored if
the later VCF write fails.

## Verification

Run `setjoind` integration target `suite_admin` with the
`identity_self_service::` filter and a disposable database per test.
Use `REQUIRE_DB=1` with owner, app and worker credentials. Check real
HTTP responses, both users' state, absence of operation receipts and notifications
after each request. The suite also verifies interrupted commits, MIME and
receipt clocks, sealed test values, signed storage requests, job settlement,
failed SQL lookups and rollback. The concurrent upload case waits for two
HTTP requests to queue on the same owner and verifies both stored labels,
their default flags and the untouched foreign certificate.
