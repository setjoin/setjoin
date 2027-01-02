# A SCIM edit invalidates the reviewed transition

At `9c6074047`, a SCIM update could advance a field generation while a
review stayed usable. The original model reproduced this sequence. The
updated execution check rejects the stale review.

## Original counterexample at the earlier revision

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

## Why the original checks missed it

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
- The original execution query collected names only for rollback.
  Checking the supplied digest identified a stored preview but could not
  detect an intervening change to a field.

## Resolution and limits

Execution locks the current fields in field order under the person, source
and link locks. It compares the ordered field names, generations and override
states with the selected preview. Any difference raises BZ235 before step-up
consumption. The rollback list comes from those same rows. A rebind previews
only the attributes of the source being replaced.

The [transition protocol tests](../../../../sql/tests/identity_transition_protocol.pg)
exercise same-value upserts, disables, added and removed fields, override
changes, rejection before proof consumption and fresh review followed by
exact replay. The [rebind tests](../../../../sql/tests/identity_source_rebind.pg)
check transfer and rollback with independent local and target-owned fields.

The model projects one field. It keeps both the older A and a fresh B
eligible to attempt execution. Only the ticket whose review matches the
current field can commit. Removing that check restores the counterexample.
The database cases cover the full set and override states.

## Verified run

TLC reached 138 distinct states in 0.81 seconds with exit 0.
All configured invariants and deadlock checking passed.
All 8 scratch mutations produced their named counterexample with exit 12.

The reachability cases cover a delete followed by an upsert without
reopening the revoked session, refusal of a stale field generation and a
fresh second review winning. TLC may label either directory operation
`Apply`. The view reads the committed operation or reports a blocked
directory write if the event was refused. The PG17 upgrade test
`server/bins/mailctl/tests/identity_transition_race.py` covers the V035
empty rebind snapshot and both outcomes of a competing SCIM transaction.
