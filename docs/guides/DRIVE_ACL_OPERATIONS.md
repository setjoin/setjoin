# Drive ACL operations

This runbook is for an isolated rehearsal or an explicitly approved ACL pilot.
V311 retired the ACL read and write switches. The space's `acl_mode` selects
its enforcement mode. Governance and emergency issuance have separate switches
that default to OFF.

## Safety boundary

- Use `DB_OWNER_DSN` only for reviewed schema/owner work and `DB_WORKER_DSN`
  only for named workers. Never `SET ROLE` on a pooled request connection.
- Freeze writes to the affected space before repair. Keep canonical enforcement
  in every space where narrowing ACLs have been used.
- Diagnostics may record counts, booleans, versions, plan hashes, correlation
  IDs, and bounded hashes of opaque IDs. Do not record paths, filenames,
  content, email/UPN, tokens, DSNs, or raw principal IDs.
- Chat/Meet bindings, Guest caps, classification, export controls, WORM, and
  legal hold remain outer restrictions. ACL repair cannot override them.

## Read-only diagnosis

Confirm the schema and governance switch settings in a read-only session.

```sql
SELECT max(version) AS schema_version FROM schema_migrations;
SELECT key,enabled FROM feature_toggles
 WHERE key IN (
   'feature.drive_access_governance',
   'feature.drive_emergency_access'
 ) ORDER BY key;
```

For the approved opaque space ID bound as `$1`, collect bounded facts.

```sql
SELECT acl_mode FROM drive_spaces WHERE id=$1;
SELECT count(*) AS nodes FROM drive_nodes WHERE space_id=$1;
SELECT count(*) AS closure_rows FROM drive_node_closure WHERE space_id=$1;
SELECT epoch,retained_after_cursor FROM drive_acl_generations WHERE space_id=$1;
SELECT state,count(*) FROM drive_acl_grants WHERE space_id=$1 GROUP BY state;
SELECT count(*) AS inheritance_breaks FROM drive_acl_breaks WHERE space_id=$1;
SELECT reason,count(*) FROM drive_access_invalidations
 WHERE space_id=$1 GROUP BY reason ORDER BY reason;
```

For the approved principal/node pair within that space, compare the result of
`drive_effective_capabilities(user_id, node_id)` in `drive_effective_access.sql`
with the expected permissions. In `acl` mode, also confirm the same allow/deny
results through the normal Drive request path. Record only bounded results.

## Triage map

| Symptom | Check | Bounded response |
|---|---|---|
| unexpected denial after group change | group generation and exact invalidation | refresh membership evidence, then full reconcile the affected principal |
| possible overexposure | ACL epoch, active grants, inheritance breaks | disable writes, quarantine client cache, keep canonical reads enforced |
| stale native cache | invalidation cursor/floor and visibility snapshot epoch | run full reconcile; wipe unauthorized cached objects |
| closure mismatch or cycle alarm | closure counts plus migration/repair dry run | freeze writes; rebuild only in isolated transaction and verify before unfreezing |
| stuck approval/lease | request state, expiry, consumed uses | expire/revoke through reducers; never update terminal state directly |
| rollback request after narrowing | ACL mode, grants, breaks, and `acl_irreversible_at` | keep canonical enforcement and quarantine if needed |

## Dry run, repair, verify

1. Block client and background writes to the affected space and drain in-flight
   mutations. Confirm content, membership, grant, revoke, and inheritance writes
   are blocked. Take the affected service offline if the write freeze cannot be
   enforced for the space.
2. Take a recovery point using the standard backup procedure.
3. Run the relevant repair in dry-run mode or an isolated transaction. Record
   only row counts and hashes. Stop on any cross-space row or unexpected fan-out.
4. Apply the one reviewed reducer/repair operation. Do not directly edit grant,
   closure, approval, lease, audit, or invalidation authority rows.
5. Verify exact canonical allow and deny results against the reviewed grants and
   breaks. For changes to access, confirm the epoch advances, the matching
   invalidation exists, the audit chain verifies, and managed clients reconcile
   visibility and quarantine revoked bytes.
6. Lift the write freeze only after these checks pass and all admitted clients
   can consume ACL invalidations and reconcile at the current epoch.

The deterministic local authority gate is:

```bash
RUN_PREFIX=driveacl-ops bash scripts/dev/drive-acl-smoke.sh all
bash scripts/dev/benchmark-drive-acl.sh
```

The smoke uses a scratch database and cleans its exact resource. Set
`KEEP_ON_FAIL=1` only for an isolated developer database; the retained artifact
under `test-results/drive-acl-smoke/<prefix>/` is synthetic and redacted.

For a disposable full-install rehearsal, `scripts/deploy/ga-fresh-install-smoke.sh`
supports `KEEP_ON_FAIL=1` followed by `RESUME_INSTALL=1`; resume preserves the
same generated test secrets and schema instead of starting over. On a Docker-
hosted Ubuntu test container, `PRELOAD_HOST_EGRESS=1` (default) may stream the
exact pinned Egress digest from the host image cache into nested Podman. A cache
miss falls back to the registry, and no configuration, secret, or customer data
is cached. Cleanup remains exact-prefix only.

## V319 upgrade preflight

V319 aborts if any space remains in `shadow` mode. Before applying it, inventory
those spaces under approved privileged read-only access. Keep opaque space IDs
in the restricted change record.

```sql
SELECT id FROM drive_spaces WHERE acl_mode='shadow' ORDER BY id;
```

For each inventoried space, freeze writes and check the retained V187 evidence
for open mismatches. An empty result means zero open mismatch rows. Review the
comparison count in `drive_acl_shadow_state` and the retained
`drive_acl_cutover_evidence` record. Treat missing evidence or zero recorded
comparisons as unverified. Check current expected allow and deny results with
the canonical evaluator before approving a transition.

```sql
SELECT mismatch_kind,count(*) AS open_mismatches
 FROM drive_acl_shadow_mismatches
 WHERE space_id=$1 AND resolved_at IS NULL
 GROUP BY mismatch_kind ORDER BY mismatch_kind;
```

For a space that passes the canonical evaluator check, run the final cutover
in an approved maintenance transaction. Keep writes and shadow/evidence updates
frozen until it commits. Bind `$1` to the reviewed space ID and `$2` to the
reviewed ACL epoch. These locks and the guarded update must run in the same
transaction.

```sql
SELECT id FROM public.drive_spaces WHERE id = $1 FOR UPDATE;
SELECT epoch FROM public.drive_acl_generations WHERE space_id = $1 FOR UPDATE;
SELECT space_id FROM public.drive_acl_shadow_state WHERE space_id = $1 FOR UPDATE;
SELECT space_id FROM public.drive_acl_cutover_evidence WHERE space_id = $1 FOR UPDATE;

UPDATE public.drive_spaces AS s
SET acl_mode = 'acl'
FROM public.drive_acl_generations AS g,
     public.drive_acl_shadow_state AS sh,
     public.drive_acl_cutover_evidence AS e
WHERE s.id = $1 AND s.acl_mode = 'shadow'
  AND s.chat_channel_id IS NULL AND s.meeting_id IS NULL
  AND g.space_id = s.id AND g.epoch = $2
  AND sh.space_id = s.id AND sh.comparisons > 0
  AND sh.expires_at > clock_timestamp()
  AND e.space_id = s.id AND e.expires_at > clock_timestamp()
  AND e.deterministic_passed = true AND e.ubuntu_passed = true
  AND e.zero_open_mismatches = true
  AND NOT EXISTS (
      SELECT 1 FROM public.drive_acl_shadow_mismatches AS m
      WHERE m.space_id = s.id AND m.resolved_at IS NULL
  )
RETURNING s.id;
```

Commit only if the update returns the reviewed space ID. A space that fails any
predicate must stay in read-only quarantine and must never be promoted using
that evidence. Block client access wherever reads cannot be proven safe. Hold
the upgrade until every shadow space has an approved disposition and the
inventory is empty. Keep narrowed spaces in `acl` and preserve all V187
evidence. After an approved transition, confirm runtime allow and deny results
and require a full managed-client visibility reconcile before reopening the
space. Verify any required quarantine still holds after upgrading.

## Rollback and OFF-state proof

1. Turn emergency and governance issuance OFF through the normal operator control.
2. Freeze writes and quarantine incompatible clients. Keep affected spaces
   read-only while verifying authorization.
3. Keep narrowed spaces in `acl` mode, including spaces with narrowing grants,
   inheritance breaks, or ACL-governed moves. Verify that runtime checks still
   deny access removed by the ACL.
4. Leave governance and emergency issuance OFF after a disposable rehearsal.

Preserve all V184+ Drive ACL tables and all three V187 evidence tables, including
their FORCE RLS policies, through upgrade and rollback. Production enablement
requires a separate operator-approved pilot.
