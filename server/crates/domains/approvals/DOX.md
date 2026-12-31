# Approval governance (F10, #779)

The [HTTP adapter](../../admin-adapters/src/approvals.rs) translates verified
actors and bounded inputs to [typed SQL contracts](src/sql.rs). A target ID
never establishes authority. Keep mailbox and user IDs distinct. Resolve
the principal through shared authz, including on a signed link.

## Scope and admission

Use the app pool and a user-scoped transaction for personal views, policy
administration and ordinary decisions. Keep FORCE RLS and same-statement
ownership checks. Global policy writes require live, unrestricted
`approvals.manage`. Audit readers need `approvals.view` or
`approvals.manage`. Restrict them to the domain granted by a relevant
assignment. A token cannot supply missing authority. Table visibility can
be narrower than HTTP admission. Record a denied console request separately.

The personal queue includes `mail.external_send`, `mail.group_moderation`,
`rbac.jit_activation`, `guest.invite`, `drive.share`, `drive.export` and
`drive.access`. Protected identity, upgrade and mailbox workflows use their
own gates. New consumers require explicit admission. A pending request
must remain unexpired and assigned to a current reviewer. Requesters cannot
review their own items. Cancellation binds the authenticated requester.

## Commands

Read every row fallibly. Fail the entire response on any query or projection
failure. Use interactive writes and validate the exact single result before
commit. Reducers commit the decision, revision, consumer effects, audit and
`approval_decided` notification together. The guest wrapper provisions the
invite on the worker pool. Drive access retains the request limits unless
the reviewer narrows them. An approval needs a canonical nonnegative string
`expectedEpoch`. Reject Drive-only fields for other consumers.

Both held-mail wrappers require the worker pool for cross-mailbox delivery.
Check DLP before submitting external mail for approval. Reject blocked mail
without creating a request. Check the current policy again at release.
A blocking DLP exception leaves the request pending. V017 worker-prepared mail also binds
the original authority and policy. A changed policy on encrypted mail requires
new preparation and raises BZ005. Lost authority or a replaced grant
commits `apply_failed` with the reviewer decision and no successful release receipt.
Neither an approval nor a preview can override a block in First Core GA.
[#852](https://github.com/setjoin/setjoin/issues/852) tracks evaluation after GA.

Only a validated `applied` mail release writes a durable
`mail/external_send` or `mail/group_moderation` receipt. Group release requires
at least one successful member delivery. An empty or failed distribution
returns HTTP 503 (`BZ333`) and keeps the link retryable. A missing receipt
rolls back the delivery. A lost commit returns 503 without replay. Include `X-Operation-ID` only for an uncertain release.

## File migration freeze and cutover

The [H08 Stage A gate](src/file_freeze_gate.rs) (#1154) checks one migration
attempt in memory. Pin the tenant, space, batch, manifest SHA-256 and positive
epoch when preparing. Use a fresh epoch for each attempt. Check the live
binding under the batch lock for every transition and ordinary write.

Freeze blocks writes through reconciliation and cutover approval. Two
distinct reviewers other than the requester must approve the same binding.
Only an approved cutover can complete or roll back. Either outcome releases
the freeze and ends the attempt. The caller verifies reviewer authority and
enforces the result at the writer. Stage A adds no live consumer or storage.

## Global policies

The six editable consumer types are the personal list above excluding
`drive.access`. Apply this filter even when no consumer was requested.
Create takes `consumerType`, a nonblank `name`, object `conditions` and
object `approverSpec`. Omitted `enabled` and `requiresApproval` default
to false. PUT accepts a nonempty subset of the same fields excluding
`consumerType`. Delete accepts no body. Reorder requires `consumerType`
and a complete permutation of positive `orderedIds`, including disabled
policies. Validate the effective policy against the locked stored consumer.

Each command calls a single policy reducer with the verified user and
connection IP. It serializes on the consumer generation and commits the
mutation, generation increment, core before/after audit and one durable
`approval_policy_changed` event. An identical update or reorder still
counts. A missing policy returns 404 and a referenced delete returns 409.

## Inputs and links

[Wire validation](../../admin-adapters/src/approvals/validation.rs) rejects
duplicate decoded keys at any depth, unknown or null fields, malformed text
and trailing data. Approval policy bodies are bounded to 1 MiB and decisions
to 4 KiB. Cancellation has no body.

Use one [boot-configured approval secret](../../boot/DOX.md#host-configuration)
on HTTP and worker hosts. HKDF-SHA256 uses the salt
`setjoin/approval-email/v1` and info
`setjoin/approval-email/signing/hmac-sha256`. The signer authenticates the
padded base64url payload with HMAC-SHA256. Bind version, purpose, request,
actor, decision, exclusive expiry, consumer and revision. A replacement key
invalidates every outstanding link. No other key verifies these claims.

`RUST_WORKERS_ON=approval-notify` requires the dedicated root and a DNS
`HOSTNAME`. The direct listener or shared hub receives `approval_created`.
The worker looks up the exact request and consumer and sends only to live
eligible reviewers with an active primary mailbox. Only held mail and Drive
export or share support email review. GET and HEAD check eligibility without
a decision. POST accepts only an empty body and no query. It locks the bound
request and repeats eligibility in a new statement before calling the
consumer reducer. Expiration is floored to seconds and never extended.
Pass the authenticated exclusive Unix expiry to the five-argument decision
reducer on that transaction. Both Drive paths forward it after the tree
lock. Both held-mail paths preserve it through the worker call. The final
conditional UPDATE checks wall time against request and signed expiry
together. A deadline reached during contention leaves the request pending
and creates no grant, audit or notification. Ordinary member decisions
keep their four-argument entry points. Run `suite_admin` group `approvals::`,
including [expiry across the tree wait](../../../bins/setjoind/tests/approvals/races.rs).
A replay has no second effect. Do not log signed paths or return them in
errors.

## Team migration freeze gate

[H09 Stage A](src/team_freeze_gate.rs) (#1191) runs in memory. Keep one gate
per batch and supply the current tenant, batch, manifest SHA-256 and epoch on
every operation. Finish synchronous dual-writes in `Preparing`. Freeze closes
that path for the rest of the attempt. Begin reconciliation before presenting
two distinct authorized reviewers' decisions together. Both decisions must
match the original binding. Only `ApprovedCutover` can complete or roll back.
Both outcomes are terminal. Use a fresh epoch for a new attempt.

The caller verifies reviewer identity and authority. Stage A adds no live
consumer or durable write. The module's unit tests cover transition order,
write exclusion, binding checks, dual control and terminal outcomes.

## Cross-app evidence and assistant processing

The [Stage B guard](src/governance.rs) (J04 #1013, I16 #1008) runs in memory.
Supply the complete reviewed and live sets of qualified receipts to
`check_evidence` for one tenant, owner and positive generation. Compare
1–640 receipts by app, platform, version, workflow and evidence column.
Each key and receipt ID must be unique. Changed digests, replaced receipts,
renewed windows, revocation and expiry require fresh review. Times are Unix
seconds with an inclusive start and exclusive end.

Call `authorize` with server-verified inputs immediately before each effect.
Every operation requires read access. Acting also requires an act grant.
External processing additionally requires an egress grant for the exact
provider and region. Bind every grant and the human decision to the same
scope, requester, unique operation, effect, location and payload SHA-256.
Hash the canonical action, target, revision, selection, input and disclosed
terms, including the exact result for writeback. Advance the generation
when authority changes.

Verify that the approver is a currently eligible human in the tenant,
distinct from the requester. Supply only affirmative decisions and a reason
of at most 512 UTF-8 bytes with an alphanumeric character and no controls.
Evidence must be valid at approval and use. The host owns authentication,
consent, atomic enforcement, replay prevention and durable audit. The guard
adds no route, provider call, storage or rollout. Unit tests cover receipt
drift, grant combinations, review identity, time boundaries and redaction.

## ERP approval policy (ERP-W3-07, #1985)

The [in-memory guard](src/erp_approval_policy_engine.rs) checks positive amounts
in currency minor units. Thresholds start at zero and increase strictly. Each
threshold reached adds one distinct reviewer in order, excluding the requester.
Recheck the authenticated tenant, mailbox and company, live policy generation,
request and votes before each effect. Revoking the policy, request, a required
grant or a vote halts review even after the last approval. The caller owns
authentication and atomic enforcement. This guard adds no route or storage.

## Verification

Run the `approvals` and `guests` modules of `suite_admin`, the
`approvals_startup` module of `suite_misc` and the Rust SQL contract guard
in the isolated PostgreSQL lane. Cover audit and intent rollback, lost
commits, replay, denial, late projection failure, DLP, queue and recipient
state, actual notification delivery, link rotation and split-host startup.
