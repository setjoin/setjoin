---
name: verify-smtp-submission-fence-dkim
description: Check shared draft reply permissions, JMAP lease consumption, SMTP reservation retries, durable queue claims, DLP admission and required DKIM signing.
---

# Verify shared draft and SMTP delivery safety

Last confirmed sync commit: `9c6074047`

Use the pstack `/statechart` skill with [SmtpSubmissionFenceDkim.tla](model/SmtpSubmissionFenceDkim.tla),
[the configuration](model/SmtpSubmissionFenceDkim.cfg) and [the English view](model/SmtpSubmissionFenceDkim.view.mjs).
Keep deadlock checking on. Read [FINDINGS.md](model/FINDINGS.md) before interpreting
the two predicted failures. Record each invariant result separately.

## Source map

Paths are relative to the repository root.

| Decision | Source and symbol |
| --- | --- |
| W151 reply-parent guard under BYPASSRLS | `sql/reducers/mail_draft_replace.sql:5-9,29-47,57-65,75-99,153-179,230-241,263-289,292-298` — `mail_draft_replace` locks grants and source. Its non-full-access branch requires `'read'` before mailbox lookup. The send-only `ELSE` uses only the locked draft and fresh Message-ID. |
| Read-authorized parent and thread | `sql/reducers/resolve_reply_parent.sql:4-7,36-50` — `resolve_reply_parent` requires a unique live mailbox match. `sql/reducers/utils.sql:5-24,28-45` — `compute_thread_id` walks mailbox references or starts a thread. |
| Draft version and release | `sql/reducers/mail_draft_session_open.sql:52-73` — `mail_draft_session_open` starts at one and increments on reopen. `sql/reducers/mail_draft_lease_action.sql:34-49` — `mail_draft_lease_action` clears holder and expiry on release. |
| Delegated JMAP transaction | `server/crates/domains/jmap/src/http/submission.rs:423-462` — `worker_submission_create`. `sql/reducers/jmap_email_submission.sql:51-58,78-91,121-134,159-176,318-328,424-449,469-480` — `jmap_email_submission_set` checks the source and tuple, calls `send` and deletes the successful draft. `sql/reducers/mail_draft_submission_authorize.sql:9-30` — `mail_draft_submission_authorize` checks and attempts to consume the lease. |
| SMTP reservation and protected targets | `server/crates/protocols/smtp/src/submission_fence.rs:106-165,220-263` — `SubmissionScope::reserve` and `Reservation::finish`. `sql/reducers/smtp_submission_reserve.sql:265-290,391-405,427-473` — `smtp_submission_reserve` replans, verifies locked head versions and consumes transaction-local evidence. `sql/reducers/smtp_submit_resolved.sql:17-29,51-62` — `smtp_submit_resolved` checks identity and routing around dispatch. |
| SMTP retry boundary | `server/crates/protocols/smtp/src/submission.rs:932-960,1124-1148,1198-1232,1259-1268` — `submission_settings`, `submit`, `retry_submission`. `server/crates/protocols/smtp/src/lib.rs:144-172` — `accept_data` records the receipt and commits outside the retry loop. |
| Enabled policy and durable staging | `sql/reducers/send.sql:754,992-1021,1255-1262,1303-1308` — extended `send` checks policy before inserting into `outbound_queue_hot`. `sql/reducers/dlp_check_outbound.sql:22-39` — `dlp_check_outbound` raises on block. `sql/reducers/dlp_check.sql:20-24,119-123` — `dlp_check` raises on budget exhaustion. |
| Persistence and dequeue | `sql/dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql:471-485` — logged staging heap. `sql/reducers/drain_outbound_hot.sql:5-12` — `drain_outbound_hot` moves rows in one statement. `server/crates/protocols/smtp/src/outbound/mod.rs:414-445,571-597` — `pending` and `claim`. `sql/reducers/smtp_outbound_claim.sql:11-37` — `smtp_outbound_claim` exchanges the due row version for a token. |
| Signing and transport | `server/crates/protocols/smtp/src/mail_auth/signing.rs:123-145,258-285` — `load_signer` and `sign_outbound`. `server/crates/protocols/smtp/src/outbound/mod.rs:611-660,889-899,935-949` — `deliver_item` passes the returned bytes to `recipients`. |
| Body authorization and recovery | `server/crates/protocols/smtp/src/outbound/lease.rs:41-62,101-137` — `Lease::progress` and `Lease::send`. `server/crates/protocols/smtp/src/outbound/wire.rs:557-599` — `transfer` and `write_body`. `sql/reducers/smtp_outbound_progress.sql:17-58` — `smtp_outbound_progress`. `sql/reducers/smtp_outbound_recover.sql:44-85` — `smtp_outbound_recover`. `sql/reducers/smtp_outbound_settle.sql:41-49,71-100` — `smtp_outbound_settle`. |

## What must hold

| Invariant | Property | User harm if broken |
| --- | --- | --- |
| `TypeOK` | All inputs, outcomes, versions and counters stay within the declared bounds. | A hidden retry or invalid state could make a delivery review misleading. |
| `NoCrossMessageMetadataDisclosure` | Without read access, omission clears links, an exact string match preserves only locked links, and other targets or nonempty references are refused. | A sender could learn about other conversations in a shared mailbox. |
| `NoDuplicateSubmissionAfterFence` | One request commits at most once and only against its current version, even after a retry or lost reply. | A recipient could receive duplicate mail or mail using superseded routing. |
| `DlpMustPassBeforeSend` | A permitting DLP decision precedes any committed queue entry, claim or transfer. | Restricted mail could leave the organization during a block or scanner failure. |
| `NoSendOnRevokedLease` | The submitting editor must hold the current lease. Only a live worker claim can authorize a body. | A former editor or stale worker could send mail after losing authority. |
| `DkimMustPassBeforeSend` | Mail requiring a domain signature must be signed before any body bytes leave. | Recipients may reject or distrust an unsigned message. |

## Bounds and assumptions

- `MaxAttempts = 2` includes the first submission. One authenticated delegate,
  one shared mailbox, one message, one external recipient and one route per
  history. The three initial cases isolate replacement, JMAP submission and
  SMTP submission. Both submission paths use the same delivery model.
- Replacement has seven inputs. Cross the read grant with omitted, matching
  and different `inReplyTo`, then add send-only with nonempty `references`.
  Assume a valid send grant, no full access, a live lease, a fresh operation,
  an old parent and unique readable targets. A missing, null, empty string or
  empty array target has the same send-only outcome. Only an exact string
  can retain the locked parent ID, timestamp and thread or fresh fallback.
- JMAP starts with draft epoch 1 and a complete, non-null tuple at a fixed
  revision. Reopen advances to 2. Expiry and explicit release are separate
  outcomes. The holder records authority at submission. A successful immediate
  send removes the draft in the same transaction. One repeated request can
  arrive before drain.
- SMTP versions 1 and 2 stand for two routing snapshots. The number abstracts
  plan equality. Real verification uses the locked target set and signed head
  digests. One routing change can precede locking. Reservation is private to
  the transaction. Only a confirmed rollback for a retryable error allows
  another attempt. A lost reply models the committed side of uncertainty.
  Unverifiable evidence or an unconfirmed rollback stops local replay.
- Assume enabled DLP, no skip, cleartext and no approval hold. A pass includes
  nonblocking policy actions. Block includes quarantine. Error represents a
  raised evaluation failure. The verdict witnesses the submission transaction.
  The worker trusts that provenance and does no fresh policy scan at dequeue.
- Assume logged storage, durable commits, a due row and a matching selected
  version. One worker holds one token at a time. Pre-body recovery can cycle
  to the same pending row. Equivalent fresh tokens share a state. The live
  bit records validity at the committed body checkpoint, then stays frozen.
  Wire write, saved acceptance and settlement are separate steps.
- Require DKIM for this aligned, locally authored, initially unsigned message
  with one active signing key. Key load and signing failures share one result.
  The requirement comes from this review. The current signer is best effort.
- A conservative bound is 14 edit states plus 10 JMAP and 24 SMTP states
  before successful staging, plus at most 7 submission histories with
  20 queue states each, or 188 states. Recovery adds edges back to pending.
  This is a hand bound for the original configuration.

**Not covered** — Full-access creation, attachments, malformed lease tuples,
grant changes during a locked transaction, cryptographic correctness, other
send paths, scheduled or encrypted mail, forwards, policy changes after commit,
multiple recipients or workers racing a claim, expiry during a wire write,
new SMTP transactions reusing a Message-ID, peer deduplication, storage loss
and eventual delivery.

## Review and maintenance

1. Record revision, bounds, distinct states, deadlocks, action coverage and
   shortest failing traces. Continue exploration past the first violation to
   inspect all initial cases. Require every action and each declared enum
   value, including terminal self-loops. Investigate any missing branch.
2. Check all seven replacements, both stale and released leases, a refused
   duplicate, a changed plan followed by a fresh reservation, two rollbacks,
   a committed row after a lost reply, and both DLP denial modes with no row.
   Follow claim expiry through recovery and a new selection. Confirm signed
   delivery, unsigned transfer and unresolved settlement without replay.
   Check that labels distinguish each retry right and claim state.
3. In a disposable copy only, make a passing control for the two findings.
   In `Admitted` replace `holder \in {"held", "released"}` with `holder = "held"`.
   Add `/\ signing = "signed"` to `BeginBody`. Failed preparations can still
   expire and recover. Require the control to pass with every invariant enabled.
   Start each mutation from a fresh copy of that control.

| Expected failure | Single action-guard mutation | Witness |
| --- | --- | --- |
| `TypeOK` | In `Retry`, change `attempts < MaxAttempts` to `attempts <= MaxAttempts`. | Two confirmed rollbacks allow attempt three. |
| `NoCrossMessageMetadataDisclosure` | In `ReplaceDraft`, change `IF canRead` to `IF TRUE`. | A different target resolves for a send-only editor. |
| `NoDuplicateSubmissionAfterFence` | In `Retry`, replace `stage = "rollback"` with `stage \in {"rollback", "lost"}`. | Lose the first commit reply, reserve again and pass DLP twice in total. |
| `DlpMustPassBeforeSend` | In `Submit`, replace `IF result = "pass"` with `IF result # "block"`. | A scanner error commits a staged row. |
| `NoSendOnRevokedLease` | In `BeginBody`, remove the `/\ live` guard. | A signed preparation expires and still obtains a body checkpoint. |
| `DkimMustPassBeforeSend` | In `BeginBody`, remove the control's `/\ signing = "signed"` guard. | Failed preparation reaches the wire. |

4. Also verify that dropping `commits = 0` from the JMAP arm of `Admitted`
   admits the repeated draft. Keep the original findings separate from
   controls. Update source anchors, guard semantics, view, bounds and scratch
   checks together before advancing the sync commit.
