# A reviewed field can change before authority commits

**Source finding at `9c6074047`** — Execute accepts a stored preview digest
after SCIM advances a field generation included in that preview. This violates
`StaleGenerationRejected` under the ticket's strict freshness requirement.
The trace below comes from reading the reducers. TLC and the graph renderer
have not run in this staging task.

## Shortest projected counterexample

Use an existing SCIM member with a source-owned `enabled` field, an active
provisioning link and an unrevoked passkey. The operator is a different,
enabled administrator with continuing reach. The target is unprotected.
The SCIM request has resolved the subject before the race. All starting
generations are normalized to 1.

| Step | Committed operation | Observation |
|---|---|---|
| 1 | Preview directory-to-local A. | `sql/reducers/identity_transition_preview.sql:126` captures source, link and lifecycle generations. Lines 132–142 include `enabled` generation 1 in `attributeChanges`. Line 168 hashes the snapshot. A is previewed at revision 2. |
| 2 | Request authorization for A with the preview digest and fresh elevation. | `sql/reducers/identity_transition_request.sql:95` consumes the proof. Lines 201–213 authorize A at revision 3. |
| 3 | Soft-delete the member through SCIM. | `server/crates/admin-adapters/src/scim.rs:541` submits inactive fields. `server/crates/domains/directory-sync/src/scim/mod.rs:482` selects disable. `sql/reducers/identity_source_entry_apply.sql:332` applies the fields and revokes sessions. `sql/reducers/identity_source_attributes_apply.sql:92` advances the field to 2 and lines 124–128 disable the member. |
| 4 | Execute A with the original digest and a fresh revision-3 elevation. | `sql/reducers/identity_transition_execute.sql:52` compares the supplied and stored digests. Lines 85–90 and 162–181 accept the unchanged transition, lifecycle, source and link generations. Lines 262–311 move authority, detach the link, advance the field again and revoke its grants. Line 411 appends `transition_committed`. |

At the decision in step 4 the reviewed field is **1** and the locked
pre-transfer value is **2**. The transfer's own increment to 3 occurs later.
The account stays disabled. The failure is authorization of a transfer on
stale evidence. The model needs at least one preview, one request, one
intervening field write and one execution to witness this mismatch.
Swapping steps 2 and 3 also works. An enable upsert can advance the field
even when the value stays true.

## Why the guards allow it

- The SCIM wrapper runs one transaction at
  `sql/reducers/identity_source_scim_apply.sql:20`. For an existing subject,
  `sql/reducers/identity_source_entry_apply.sql:308` reads lifecycle ownership
  and lines 409–412 update only link timestamps. The cursor write at
  `sql/reducers/identity_source_batch_finish.sql:181` leaves source generation
  unchanged. The field revision advances independently.
- The passkey branch at `sql/reducers/identity_recovery_available.sql:17`
  still succeeds for a disabled member. The operator's elevation is bound
  to that operator, transition, digest and revision at
  `sql/reducers/identity_transition_elevation_consume.sql:14`. Challenge
  issuance and completion for each proof are caller prerequisites outside
  the four projected operations.
- `sql/reducers/identity_transition_execute.sql:245` collects current field
  **names** for rollback. Execution never compares their generations with
  the reviewed list. The digest still authenticates the original snapshot.
  Its HTTP precondition at
  `server/crates/admin-adapters/src/admin_identity_v2/transitions.rs:298`
  cannot detect later database changes.

## Regression and review

A reducer regression should interleave each SCIM write between authorization
and execution. Require stale-preview rejection before consuming the execution
proof or changing ownership, grants or commit events. Compare the reviewed
field set, generations and override states under the existing fences. Check
that a fresh preview can still commit once. This staging change leaves
production behavior untouched.

For the other checks, inspect both winners and a replay, a source pause and
a late SCIM request against a tombstone. The old-link grant update is at
`sql/reducers/identity_transition_execute.sql:305`. Event insertion and inbox
linkage are at `sql/reducers/identity_source_entry_apply.sql:431` and line 448.
The append-only trigger at `sql/dbschema/V001__baseline.sql:51031` protects
existing rows. Correct references on insert still depend on each writer.

Existing comparison points are `sql/tests/identity_transition_protocol.pg:182`
for stale cancellation, `sql/tests/scim_reducers.pg:101` for stale source
generation and
`server/crates/domains/admin-identity/tests/user_lifecycle_revocation_e2e.rs:305`
for disable and re-enable. The combined schedule above is the new model
regression. Keep the strict invariant selected when checking a future fix.
