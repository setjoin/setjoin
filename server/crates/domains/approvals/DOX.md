# Approvals (F10, #269)

`setjoin-approvals` depends only on foundation crates. The HTTP adapters
translate requests and PL/pgSQL reducers own business mutations. Actor IDs come
from shared authz or the verified approval-email capability. User and mailbox
IDs are distinct. Request-owned IDs identify targets, never authority.

## Scope and admission

Tenant reads and writes run through `TxFactory` capability handles (`UserTx` /
`MailboxTx` over `AppPool`, and `AdminReadTx` / `AdminWriteTx` over `WorkerPool`
for governed policy administration) with static `SqlContract` definitions in
`src/sql.rs` and same-statement ownership predicates. The executor installs
mailbox/user GUCs from verified principals; `app.current_user_id` is required
by approvals' FORCE RLS policies (`approval_requests`, `approval_delegations`).
The global policy collection requires live governed approvals permissions.
Signed permission or domain claims alone never grant policy authority.
The host checks request authority before any mutation.

## Verification

Run `setjoind` tests `suite_admin` (the `approvals` module) and
`suite_misc` (`approvals_startup`) with the disposable PostgreSQL lane. Use the production
audit-key setup. Each case checks the HTTP result and committed rows, including
the effects of each repeated call, core and Drive audits and commit-ordered
messages on `approval_created` and `approval_decided`. A notification test checks
the delivered message, bound links, Inbox counts, changes journal and the
requester's unchanged mailbox. The startup test covers mounted routes and
listener settings.

## Cancellation and decisions

The sealed requester and pending status are predicates of the cancellation
write. The reducer publishes `approval_decided` and emits the core audit in
the same transaction. Foreign or repeated cancellation returns BZ125. Decisions
require visibility under user RLS and a second check of authority in the
consumer reducer. The HTTP adapter coordinates guest invitations with the
Guests domain. HR submission takes its requester from the authenticated actor.
An uncertain receipted command returns 503 with its operation ID.

## Global policies

Policy reads resolve the actor's existing grants and domain scope. The table
RLS requires management rights even when the HTTP list admits `approvals.view`.
The HTTP filter excludes protected identity and upgrade consumers. The denial
audit records the missing grant and path. The policy data reducers currently
run separately from the subsequent administrative audit. The governance
migration in #779 must make these changes atomic.

## Inputs and links

Create, patch, reorder, submit and decide each accept one bounded JSON object
with their own exact field names. Duplicate fields, unsupported fields,
malformed text and trailing data fail before mutation. Preserve JSON object
values for policy conditions and approver specifications until validation.

Policy POST includes `consumerType`. PUT accepts only `name`, `enabled`,
`requiresApproval`, `conditions` and `approverSpec`. Creation assigns priority.
Change it with reorder using `consumerType` and `orderedIds`. The list returns
the saved `approverSpec` object verbatim. A named approver or named manager
fallback uses `user_id` inside that object. A role group uses `role_group_id`.
Webmail translates these references to and from its picker fields.

Approval links currently use padded base64url with HMAC-SHA256 under the server
JWT secret. GET renders a confirmation. POST rechecks the bound request,
approver, decision and expiry before dispatching to supported consumers.
HR, Drive access and guest links render inactive on POST. Keep the signing key
migration tracked in #779.

`RUST_WORKERS_ON=approval-notify` uses the direct database connection for
LISTEN and the worker role for delivery. `approval_created` carries an exact
request ID and consumer type. Skip malformed events, JIT requests and deliveries
without a key or base URL. Reconnect a lost listener and stop outstanding work
on shutdown.
