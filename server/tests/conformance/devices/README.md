# F07 MDM HTTP oracle (#310)

Recorder rules (skipped cases, presets, client IP): `server/DOX.md#frozen-go-recording-workflow`.

Eleven routes (`mdm` inventory slice) run through the HTTP front door. The case
table is `bins/setjoind/tests/devices.rs`; `devices_oracle/plan.rs` defines requests
and fixtures. Two identities have distinct user/mailbox IDs and domains. Every
recording includes wire status/headers/body, before/after device and policy rows,
audit and `device_policy`/`conditional_access` notifications. The companion
`*-row-effects.json` is the mutator effect oracle. Only generated identities,
dates/checksums and ID-dependent wire lengths are normalized; problem bodies and
JSON field order remain byte-exact. Domain IDs embedded in denial audit text are
normalized too.

Normal replay requires the disposable schema and owner/app DSNs:

```sh
cd server
REQUIRE_DB=1 cargo test --locked -p setjoind --test suite_admin -- devices:: --test-threads=1
REQUIRE_DB=1 cargo test --locked -p setjoind --test suite_misc -- devices_startup:: --test-threads=1
```

Replay sets no Go upstream and asserts the F07 proxy counter stays zero. Eleven
HTTP status mutants, three database trigger/function mutants (audit, notify,
duplicate event), and the tenant-predicate mutant (`no-tenant-filter`) must be
rejected. `no-tenant-filter` runs the genuine DB-backed scoped route against the
pristine two-tenant golden first and then verifies the PG tenant predicate on
immutable synthetic records without secret, role, or schema/`search_path`
manipulation. Startup tests run the executable with
the bundled inventory, global kill switch and per-route rollback; later F07
slices still forward to Go.

Recording uses a frozen `go build -cover` mailserver binary. Set
`GOFREE_RECORD_GO_BINARY` to its absolute path and `GOFREE_GO_SOURCE` to its
40-character commit. The common Go recorder mounts it read-only in the CI image;
`GOFREE_GO_COVERAGE_DIR` optionally retains Go profiles. Use the same exact test
selectors, excluding mutants/faults; `GOFREE_VERIFY_GO=1` rechecks existing
recordings without overwriting. Goldens are immutable. Each owned recorder
container has prefix `gofree-devices1-http`; `GOFREE_RESOURCE_LEDGER` records its
lifecycle. Serial execution is required: fixtures temporarily replace global MDM
policies, and fault tests temporarily replace shared DB objects.

Parity: policy writes require global `mam.write`; MDM device reads/wipe carry
the live grant's domain scope. The lockdown console and policy reads are
org-wide even for domain-scoped administrators. Read routes without validated
query fields record ignored malformed input or a permission denial. Policy
create/update/delete/reorder each record repeated calls, including duplicate
create and missing-after-delete behavior. Both native `transition_rls` cases use
the app and worker roles under FORCE RLS. The frozen Go requests failed with
500. Since #645, an authorized administrator can approve their own enrolled
device and revoke an approved device within their reach. The latter case uses
the independent successful revoke recording to verify the response, committed
device state, audit, enrollment event and revocation notification. The
`secfix5` suite exercises the production denial for a scoped administrator
targeting another domain.

SQL seam: `rust_mdm_policy.pg`, `rust_device_enroll_transition.pg` and the existing
device lifecycle/wipe/RLS suites. MAM (#311), offline and MDM notify (#312), and
request-time device/CAE gates (#187) remain outside this ticket.
