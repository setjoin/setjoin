# Mail preferences

## Account switch isolation

[U10 Stage A (#989)](../mailboxes/src/account_switch_guard.rs) runs in memory
in `setjoin-mailboxes`. A switch immediately retires the previous view. Only
the latest selection can activate with matching tenant, owner, generation,
mailbox, primary or alias sender, and folder. Check the original ticket and
fresh evidence together before showing results, reading or writing cache,
applying autocomplete, or sending. Logout permanently closes the guard.

Synthetic unit cases cover colliding IDs, late replies and logout. Client
integration, persistent cache removal and Outlook Classic comparison remain
unverified. This models session switching and imports no Outlook profiles.

## Standard client mail

[A14 Stage A (#981)](src/standard_client_mail.rs) runs in memory under
[`setjoin-mailboxes`](../mailboxes/src/lib.rs). It checks effective IMAP,
POP3 and SMTP submission settings and compares one redacted operation across
independent copies of the same scoped synthetic sample. POP3 has no flag or
folder sync. Its delete count requires a committed QUIT. SMTP submission
and mailbox bounce retrieval are separate steps.

The IMAP reconnect case compares 2–8 clients per copy against the reference
flags, folder and subscription digest, counts and one owner Sent copy.
Authentication and quota failures require corrective action. An uncertain
commit requires reconciliation before retry. Missing evidence stays pending.
Live clients, server delivery and Outlook Classic comparison remain unverified.

Remote unit lane from `server/` runs
`cargo test --locked -p setjoin-mailboxes --lib standard_client_mail`.

## Shared mailbox offline access

[A13 Stage A #1015](../mailboxes/src/shared_offline.rs) runs in memory in
`setjoin-mailboxes`. Each message part needs a separate offline grant matching
the tenant, actor, device, mailbox and generation of the shared read. Reconnect
before either right expires or the approved interval since the last live check
ends. Offline opens never extend that interval.

The plan reports remaining seconds and local copy count. A denial closes the
entry and directs the host to hide and purge residual copies. Reconnect requires
a fresh check before display and separate approval of every unsent action.
The guard performs no deletion or submission. Runtime integration and isolated
Outlook Classic comparison remain unverified.

Remote verification from `server/` uses `cargo test --locked -p setjoin-mailboxes --lib shared_offline::tests`.

## Online archive (U12 Stage A, #1021)

[`setjoin_mailboxes::online_archive`](../mailboxes/src/online_archive.rs)
plans one owner-scoped search in the primary or an active, independent archive.
It checks the exact query (up to 512 bytes) and complete results (up to 256
distinct messages) before exposing a source and count. Refresh access on each
display, open and restore. Revocation or a changed binding discards cached
results. Restore requires the current revision and permission to copy to the
bound primary. Storage tiers and Archive tags cannot supply the archive entry.

Synthetic unit coverage only. UI, live search, writes and isolated Outlook
Classic and Exchange protocol comparison remain unverified.

## Classic incremental sync (A10 #1014)

[`setjoin_mailboxes::classic_sync`](src/classic_sync.rs) checks 13 observations
per isolated copy in memory. Server, Classic and Setjoin views must agree on
folder and message identities, read state and attachment digests. Classic keeps
its saved position during outages and catches up on reconnect. An expired
session cannot replay a send. Retries must preserve one receipt, submission
and delivery even after deletion. Positions are normalized within each copy.
[MAPI checkpoints](../../http-wire/DOX.md#mapi-ics-checkpoints) remain separate.

Compare independent copies of one synthetic sample and settings manifest.
Retain redacted steps, builds, client results and differences with the run.
Only approved direct Windows Classic observations can support a verdict.
Record profile changes separately from full cache downloads. Native comparison
remains pending. Remote unit filter in `server/` is
`cargo test --locked -p setjoin-mailboxes --lib classic_sync::tests`.

## Classic directory, delegation and calendar

The [A11 verifier](src/classic_directory_calendar.rs) (#1057, Stage A) builds
as `setjoin_mailboxes::classic_directory_calendar`. It checks two same-name
directory entries, shared folder access and one synthetic series with moved
and cancelled instances. The attendee exposes limited details and the room
or equipment exposes only free/busy. SendAs and SendOnBehalf require
per-attempt recipient `From` and `Sender` checks, then an old-session rejection
and confirmed non-delivery after revocation. A missing `GetUserAvailability`
operation must have a trace for the exact query. Nothing registers a service,
grants rights or sends mail.

[Unit tests](src/classic_directory_calendar_tests.rs) cover offline evidence
only. Approved isolated Windows Classic comparison remains pending. Record
direct access, profile reuse and cache redownload separately. IMAP, EWS alone
and proxy fallback cannot establish direct access.

## Delegation and Sent copies (EX13-05, #1553)

[`delegation_sentcopy_policy`](src/delegation_sentcopy_policy.rs) runs in memory
under `setjoin_user_settings::webmail15`. Each attempt checks the actor, tenant,
company, mailbox and current grant instance. FullAccess permits management only.
SendAs and SendOnBehalfOf each require their own grant and consult only their
own copy flag. A missing flag denies the send. A false flag limits copies to
the delegate and blocks sends under shared-only placement. The
[reducer](../../../../sql/reducers/mail_sent_policy.sql) remains authoritative
at handoff.
