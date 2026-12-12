# F05 Exchange replacement oracle (#294)

Recorder rules (skipped cases, presets, client IP): `server/DOX.md#frozen-go-recording-workflow`.

`bins/setjoind/tests/exchange.rs` drives the actual front door. Each case owns two
accounts with distinct user/mailbox IDs, domain scopes, projects/runs and explicit
child records. It removes its own rows, restores toggles/reason policy and deletes
only its audit/receipt range. Cases run serially. Use the assigned disposable schema
and `TEST_DB_DSN`, `DB_DSN`, `DB_DIRECT_DSN`, `DB_APP_DSN`, `REQUIRE_DB=1`:

```
cargo test --locked -p setjoind --test suite_serial_mailsec_jmap --test suite_misc -- exchange:: exchange_startup:: exchange_worker_startup:: --test-threads=1
```

Recording sets `GOFREE_RECORD_GO_BINARY` (covered frozen Go), `GOFREE_GO_SOURCE`
(the actual source SHA), optionally `GOFREE_GO_COVERAGE_DIR`, and an owned
`GOFREE_RESOURCE_PREFIX` / `GOFREE_RESOURCE_LEDGER`. The Go process runs in the
CI image with all shared-effect workers off. `GOFREE_VERIFY_GO=1` checks Go against
existing recordings without rewriting them. `GOFREE_ORACLE_LEARN=1` prints a
preview only. Ordinary replay has no Go upstream, forces this slice ON, and checks
its proxied-to-Go counter is zero. Goldens are immutable. Per-route status mutants
change the real HTTP response, and F05's four family mutants remain in `mailboxes`.

Responses compare every header and body byte after declared identity/time
normalization; snapshots compare committed rows, audit and both Exchange notify
channels. Rust operation receipts are excluded as shared recovery metadata.
Idempotency payload digests are checked against the independently specified Go
struct field order. Claim projection hashes are verified against their stored
JSONB text before normalizing the digest that embeds generated run IDs. Audit
collections normalize identities independently, preserving Go's JSON key order.

Go parity: registry is installation-wide, and registry/project lists ignore unused
query parameters. Scoped run lists hide foreign rows with `[]`. All are still
permission gated. Post-parity security/bug fixes (`#216`, SECFIX5) are pinned in
`divergences.json` with `security/` and `reviewed/` expectations while immutable
Go goldens stay unchanged.

Historical Go/SQL bugs recorded in immutable `goldens/` (now fixed in Rust/SQL):

- `exchange_assessment_domain_authorized` previously ignored role-group
  `domain_scope` (fixed by SECFIX5, pinned to `security/`).
- `V301__exchange_runs_drop_project_generation_unique.sql` drops the broken
  `(project_id, generation)` unique constraint so `transition-generation-clash`
  succeeds 200 (pinned to `reviewed/`).
- `GET /admin/exchange-replacement/runs/{runId}/audit` now returns 404
  `assessment run not found` for foreign/missing runs (`audit-foreign`, pinned
  to `reviewed/`).

Artifact cases decrypt the stored EK01 envelope independently, verify the
installation/tenant/project/kind/SHA binding, compare the plaintext and every
stored crypto metadata field, and only then normalize random bytes. Publication
cases additionally verify Ed25519, the ordered canonical receipt and its ID,
subject digest and SQL signature metadata. Public test-only SM2 and Ed25519 keys
in `fixtures/` satisfy Go's SMx startup and executable worker tests; never deploy
them. No real key is recorded. Standard, SMx and hybrid are separate Go cases.

`exchange_oracle/worker.rs` seeds both tenants, invokes frozen Go's actual drain
through `drain/exchange_deletion_tick_test.go.txt`, and compares the one-tick DB,
audit, notification and S3 observations without Go during replay. Receipts and
tombstone suffixes are validated before normalizing dynamic IDs or signatures.
Use `GOFREE_ORACLE_CONTAINER_PREFIX=gofree-mbox3` and the assigned disposable DB
when recording. The worker deliberately ignores the assessment feature toggle.
