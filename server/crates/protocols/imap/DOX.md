# IMAP listener

The Rust listener runs inside the server process (ARCH-027). It owns authentication and mailbox selection (#343), messages (#344), folders and transfer (#345), and incremental synchronization (#554). The executable wires its listeners, policies, notifications and shutdown in `bins/setjoind/src/imap_runtime.rs`. A replacement must preserve the public behavior verified over the socket under ARCH-041.

## Activation

systemd holds the sockets. Descriptor `imap` on 143 supports STARTTLS and `imaps` on 993 requires implicit TLS. HTTP descriptors are checked independently. A production listener needs the shared `ThreatPolicy::Enforced` gate and `WebhookPolicy::Wired` sink. `Unwired` is a test seam. A non-loopback plain listener or an implicit TLS listener without a certificate cannot start. Recovery reinstalls the previous release together with its matching binaries, sockets, units and configuration.

`production_tls` in `src/tls.rs` enforces the TLS 1.2 floor, the four supported ECDHE-GCM suites for 1.2 and the shared `setjoin-tls` key exchange policy. `X25519MLKEM768` is preferred with X25519 and P-256 fallback. `TLS_PQC=0` disables the hybrid group. Both modes use `setjoin_tls::ReloadingPem` for new handshakes (#559). A failed reload retains the last valid certificate. Handshakes have a 30-second limit.

The listener defaults to `IMAP_MAX_CONNS=500` and `IMAP_PER_USER_MAX_CONNS=10` via `imap.max_conns` and `imap.per_user_max_conns`. A full listener waits before accepting a new connection. Authentication acquires the per-user slot. Shutdown closes active sessions. The shared revocation worker feeds `ProtocolSessionRegistry::apply` and `reconcile` for all-session revocation through `session_revoke` and periodic reconciliation.

## Framing and authentication

#460 retained the in-tree parser in `conn.rs`, `session.rs` and `messages.rs`. The evaluated versions of `imap-codec`, `imap-types` and `imap-next` pulled in unmaintained `chrono ^0.4`, conflicting with the dependency policy. Reconsider the dependency decision separately from the wire contract.

- Commands require CRLF, valid UTF-8 and an ASCII IMAP tag. A line is bounded at 64 KiB, including its terminator. Ordinary command reads time out after 30 minutes. Invalid tags and invalid command text receive `* BAD Invalid command`. Separators between the tag and command are spaces. Quoted arguments preserve internal spaces.
- Configured plaintext sessions advertise `STARTTLS LOGINDISABLED` and reject LOGIN and AUTHENTICATE with `PRIVACYREQUIRED` until TLS succeeds. The upgrade drops buffered plaintext, and a failed handshake ends the connection. Explicit local development can omit the certificate on a loopback-only plain socket.
- Advertise IMAP4rev1 alongside IMAP4rev2 for client compatibility (#224). Authentication adds CONDSTORE and QRESYNC. LOGIN expects two atom or quoted arguments. The listener does not support literal LOGIN arguments. AUTHENTICATE PLAIN sends an empty base64 challenge (`+ \r\n`) and requires its own canonical base64 continuation and UTF-8 credential fields. An inline response without a continuation does not sign in. An oversized continuation receives BAD and closes the session.
- `Server::with_auth_hooks` advertises `AUTH=XOAUTH2` and `AUTH=OAUTHBEARER` only on unauthenticated TLS connections. Both require TLS even on a development listener. The host must implement `AuthHooks::verify_bearer` to validate the token, IMAP scope, revocation and account eligibility. Verification has a five-minute deadline. A timeout, missing hook or default implementation denies access. A supplied authorization identity must match the verifier's canonical email exactly. Both mechanisms use the existing `jwt` audit provider and the same admission checks as LOGIN. Session identity is installed only after admission.
- When OAUTHBEARER omits the authorization identity (`n,,`), the gate checks the verified email for account and IP/account lockouts before recording success. A denial leaves lockouts intact. Failed verification counts against the source IP.
- Bearer SASL accepts inline and continuation responses with up to 16 KiB of canonical base64, an 8 KiB token and a 512-byte identity. Malformed frames receive BAD before verification. A failed attempt sends a base64 JSON challenge. OAUTHBEARER uses `invalid_token` and expects `AQ==` (RFC 7628). XOAUTH2 uses `401` and expects an empty line. The listener consumes the acknowledgement before tagged NO. A client may cancel with `*`. Oversized continuations close the connection.
- `ProtocolSurface::Imap.basic_policy()` verifies app passwords then account passwords. Guest app passwords and TOTP users' account passwords are refused, including on a warm cache (#355-0, #542). The 60-second bounded password cache never stores app passwords. Account email matching is case-sensitive, app-password matching uses lowercase. Weak account hashes are upgraded to the standard profile.
- The shared gate intercepts before verification, records the credential result and evaluates conditional access after success. A valid credential can still be refused mailbox access. Audit addresses are canonical peer IPs without ports. `check_protocol_post_auth` applies revocations, protocol settings, device lockdown, mail entitlement and mailbox lifecycle checks. The executable dispatches `auth.login` and `auth.login_failed` through the shared webhook dispatcher (#457).

## Selection, visibility and synchronization

`Server::new` takes a `TxFactory`. A verified identity receives sealed user and primary mailbox principals. User-scoped lookups resolve the user's IMAP settings and exposed folders, including secondary owned mailboxes under FORCE RLS. SELECT and EXAMINE bind the selected mailbox capability. Reads use `MailboxTx<ReadOnly>` and an explicit owner filter. Mutations require `MutateCapability` and `MailboxTx<ReadWrite>`. A failed SELECT leaves the session unselected. Empty aliases never match. UNSELECT, CLOSE and deleting the selected folder clear selection.

Membership UIDs are per tag (#762). A ready folder uses the membership UID for message addressing and destination allocations. A folder that fails readiness retains its message UID fallback. SELECT and EXAMINE report FLAGS, EXISTS, UIDVALIDITY, UIDNEXT and PERMANENTFLAGS. Deselection emits CLOSED. EXAMINE denies mutation and read-only CLOSE preserves deleted rows.

`V296__imap_modseq_journal_alignment.sql` aligns IMAP MODSEQ with `mailboxes.jmap_email_state + 1`. Empty mailboxes start at 1. ENABLE, SELECT or EXAMINE modifiers and STATUS HIGHESTMODSEQ activate the negotiated mode. FETCH CHANGEDSINCE, SEARCH MODSEQ and STORE UNCHANGEDSINCE use the same state. Conditional STORE reports conflicts in MODIFIED. QRESYNC reads vanished UIDs through `imap_vanished_uids_since` and `jmap_changes_journal`. Finish the entire read transaction before installing a selection or sending snapshot data. A failed read, invalid UID or failed commit returns tagged `NO` without partial `EXISTS`, `VANISHED` or `FETCH` output. A failed SELECT leaves no mailbox selected. MOVE and EXPUNGE announce removals after commit, with VANISHED in QRESYNC mode. Held messages stay visible and a concurrent unseen change suppresses a misleading highest modification sequence.

## Messages and folders

- FETCH, STORE, COPY and MOVE reject malformed sequence sets as a whole. A range can be reversed, overlap is deduplicated and `*` means the highest sequence number or valid UID. UID operations skip missing UIDs.
- FETCH returns the requested items. Non-PEEK body downloads mark unread messages seen through `jmap_email_set_update`. BODY sections, partials, RFC822 data, envelopes and BODYSTRUCTURE use literal byte lengths. Missing subjects, UIDs and address elements do not invalidate the rest of the folder.
- SEARCH returns tagged ESEARCH results with real one-based positions, including rows marked deleted. UID SEARCH returns UIDs. Keyword checks are mailbox-scoped and text matching treats SQL wildcard characters literally. Unknown or incomplete criteria are errors.
- STORE supports replacement, addition, removal, SILENT and conditional modifiers. Unknown operators, unsupported flags and malformed lists are refused. One transaction applies keywords via `jmap_email_set_update` and updates `\Deleted` with the same mailbox predicate and `notify_state_change`. The per-folder counters cover secondary labels too. Successful FETCH and STORE record a separate best-effort audit action. SEARCH records no audit.
- LIST resolves ancestors regardless of sort order and respects visibility, subscriptions and the user's separator. Missing settings expose all eligible folders. STATUS projects the requested MESSAGES, UNSEEN, UIDNEXT, UIDVALIDITY and HIGHESTMODSEQ fields in request order. Missing or unknown items receive BAD. Creation reserves Inbox, Sent, Drafts, Trash and Spam. Creating an existing name is idempotent. Only user folders may be renamed or deleted.
- COPY and MOVE skip deleted targets. Empty selections and unknown destinations succeed without COPYUID. Transfers report ordered UID pairs and destination UIDVALIDITY only after commit.
- COPY and UID COPY accept exactly one destination. Quote mailbox names containing spaces. Quoted names preserve repeated spaces and accept escaped double quotes and backslashes. Malformed names or extra arguments receive BAD before any transfer.
- COPY and UID COPY resolve positions and `*` across all unexpunged rows, including those marked `\Deleted`, then skip deleted targets. The listener rejects more than 4096 selected live messages before mutation. The destination must have capacity for the entire batch and a UIDNEXT no greater than 4294967295. It checks the returned ordinals and the destination's UID mode before commit and emits no EXPUNGE or VANISHED for COPY.
- V036 [`imap_batch_copy`](../../../../sql/reducers/imap_batch_copy.sql) requires an authenticated user, mailbox and tenant. The transaction preamble derives the tenant for a matching owner. A full-access delegate needs an explicit authenticated tenant. SELECT retains its owned-mailbox restriction. The reducer locks publication keys before rechecking the binding, grant, messages, memberships and exposed tags. Each copy, including repeated and same-folder copies, gets its own ID, UID, attachment rows, quota charge and `created` change. It preserves INTERNALDATE, immutable content and applicable holds. An inbound SMTP message with a positive wire size and a canonical `inbound/<sha256>` key can carry all attachments inside the MIME object. Each detached row still requires a matching live blob. The batch writes one `imap_copy` entry to `mailbox_audit_log`. A failure rolls back the entire batch.
- MOVE counts all unexpunged messages in EXPUNGE positions. Location moves call `imap_batch_move_location`. A self-MOVE keeps the old location visible until the swap to preserve [rule attribution](../../../../sql/DOX.md#rule-attribution-and-rescue).
- EXPUNGE and read-write CLOSE call `jmap_email_purge(..., TRUE)`. The purge publishes the destroyed message IDs at a single state per batch. Read-write CLOSE records `imap_close` and suppresses individual EXPUNGE replies.
- APPEND uses a synchronizing literal bounded at 50,000,000 bytes and checks quota before insertion. It stores `(appended)` with no sender and scopes `raw_ref` and `thread_id` as `append-<mailbox_id>-<tag_id>-<uid>`. Invalid UTF-8 or NUL fails the operation. APPENDUID identifies the new membership. EXISTS carries the committed count only when the destination is selected.
- IDLE requires authentication. `Server::with_mailbox_changes` enables IDLE advertisement and live updates. Before `+ idling`, `MailboxChanges::subscribe` receives the authenticated user, selected mailbox and tag IDs for a readable selection. The host supplies an ordered broadcast of committed `MailboxChange` events scoped to that folder. EXISTS carries the absolute count. EXPUNGE carries the one-based position before removal and the UID for QRESYNC VANISHED.
- IDLE accepts a line containing only `DONE` after trimming ASCII whitespace, in any ASCII letter case, even without a selection or after the feed closes. Lag sends BYE and closes to prevent stale sequence numbers. An absolute 30-minute limit applies even during pushes. Revocation, timeout and disconnect release the session. An oversized line receives tagged BAD and its remainder is discarded before accepting a new command. A second overflow ends the session (#294, #449).

## Recoverable Items preflight (#1568, EX13-20)

The [Stage B guard](src/imap_recoverable_hold_guard.rs) is separate from the
live listener path above. Pin the direct owner's generation at SELECT and
recheck the writable selection, ACL and exact version of every target under
the reducer's locks. Missing, incomplete or foreign hold evidence rejects
the batch. EXPUNGE moves deleted memberships to Recoverable Items/Deletions.
If the move would reach the hard quota, keep all originals in place.

Permanent purge requires separate permission and expiry of both the stored
and current retention windows. Legal Hold, Litigation Hold, matching In-Place
Hold, WORM and Delete-Protected Version each veto purge at any usage level.
Before commit, compare all removals, preserved versions, holds, deadlines
and permanent deletions with the plan. Roll back every mismatch. Report
success only after known commit. Verify with `imap_recoverable_hold_guard::tests`.

## Exchange reply addresses (#1554, EX13-06)

Build the [resolver](src/proxy_reply_dn_resolver.rs) from a visible directory
snapshot and its trusted IMCEAEX domain. Recheck the live viewer, tenant,
company, selected mailbox and generation on each call. Advance the generation
on access or directory changes. SMTP aliases, current DNs and X500 history
resolve to one declared primary. Unresolved addresses reject the whole
envelope. This helper leaves live FETCH unchanged.

## Verification and interop

From `server/` run `cargo test --locked -p setjoin-imap -- --test-threads=1` with the disposable PostgreSQL roles in the [verification guide](../../../../docs/guides/VERIFICATION_COMMANDS.md). The template and per-case clones also support the lane's nextest wrapper. Developer hosts need the pinned `setjoin-interop-imap:local` image from `scripts/build-interop-images.sh`. Docker and PostgreSQL are required. Tests launch only disposable clients and leave the image intact.

`oracle/{cases,messages_cases,session_cases}.py` author client inputs. The request lists contain writes, connection changes, fixture actions and transport controls. Each script has its own test and a membership check. `tests/common/peer.rs` reads complete CRLF frames and literal bodies. The test client tracks authentication, selection and durable effects independently. The owner connection handles fixture setup, assertions and cleanup. Protocol queries use the restricted app and worker pools.

- `cargo test --locked -p setjoin-imap --lib` covers bearer parsing, verifier refusal, account and IP lockouts with omitted authorization identities, plaintext rejection and IDLE delivery, lowercase `done`, lag, closure and deadlines. `tests/extra.rs` includes `bearer_idle` socket cases for both TLS modes, error exchanges, policy denial and selected-folder pushes. The verifier and publisher are opt-in host integrations.
- `tests/replay.rs` exercises plain, STARTTLS and implicit TLS sockets with fixture 9343xxx. Assertions include revocation, connection limits, exact authentication events, app-password use, login times and rehashing.
- `tests/signin.rs` drives LOGIN and AUTHENTICATE using the shared gate. It verifies incomplete SASL exchanges, feed updates, IP rules, lockouts, rate windows, conditional access, sign-in events and device audits. A returning device with a NULL country remains known (#296). The reset SQL touches only the designated fixture rows. Append-only audit cleanup uses transaction-local replica mode.
- `tests/messages_replay.rs` uses fixture 9344xxx. The model loads the seeded messages and memberships before starting the listener. It checks flags, counters, audit order and isolation across both mailboxes.
- `tests/copy_lifecycle.rs` checks ordered COPYUID, deleted positions, mixed UID modes, UIDNEXT exhaustion, quoted destinations, repeated and same-folder copies, independent flags and purge in both directions. It fetches the copied inbound multipart MIME through the listener and compares every byte. It waits for actual lock contention to check quota, source deletion, destination rename and grant replacement. Run [COPY pgTAP](../../../../sql/tests/imap_batch_copy.pg) for scope, historical attachments, holds and late audit rollback, plus [UID mapping](../../../../sql/tests/imap_batch_uid_mapping.pg) for order and MOVE regressions.
- `tests/session_replay.rs` uses fixture 9345xxx, two independent connections and owner-authored SQL actions. It checks every row projected by `session-observe.json`, including memberships, tag and mailbox states, journal, orphaned blobs and audit. Generated IDs get distinct creation ordinals shared across the message, membership and journal assertions. Dave and Erin exercise subscription settings. Erin has a 100-byte quota.
- `tests/modseq_sync.rs` checks cross-protocol JMAP and IMAP synchronization. `extra.rs`, `hooks.rs`, `password_policy.rs` and `production_tls.rs` cover framing, admission, secondary ownership, cache behavior, TLS negotiation and certificate rotation.
- `tests/interop*.rs` runs CPython `imaplib` over the real listeners with CA verification for TLS. The session client registers the MOVE verb.
