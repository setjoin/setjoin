# IMAP listener (#343 session/auth, #344 fetch/search/store, #345 folders/copy/append/idle and the swap)

`setjoin-imap` is the Rust IMAP listener, a whole-listener swap that runs inside the
gateway process (no TCP proxy, ARCH-027). It owns every command frozen Go serves:
greeting, implicit TLS and STARTTLS, LOGIN, AUTHENTICATE PLAIN, SELECT/EXAMINE,
UNSELECT, the stateless commands (CAPABILITY, NOOP, LOGOUT, NAMESPACE, ID, ENABLE,
LSUB, SUBSCRIBE/UNSUBSCRIBE), FETCH/SEARCH/STORE and `UID FETCH|SEARCH|STORE|COPY|MOVE`
(#344, `src/messages.rs`), and LIST, STATUS, CREATE, DELETE, RENAME, EXPUNGE, CLOSE,
COPY, MOVE, APPEND and IDLE (#345: `src/folders.rs`, `src/transfer.rs`,
`src/append.rs`). The listener is built and proven, but its activation in the gateway uses the shared threat gate (#420); see "Activation".

## Why not imap-codec/imap-next (#460 decision)

Finalized decision (#460): **do not adopt `imap-codec`/`imap-types`/`imap-next`**;
keep the in-tree hand-written parser (`conn.rs`, `session.rs`, `messages.rs`,
hardened for RFC 3501/9051/4731/7162 by `#554` and Wave 5A `#224`/`#227`/`#231`,
merged in `#646`):

1. `imap-codec` (`2.0.0-alpha.10` and `1.0.0`) and `imap-types` (`2.0.0-alpha.8`)
   carry a non-optional normal dependency on unmaintained `chrono ^0.4`
   (`RUSTSEC-2026-0543`), directly conflicting with `#449` and `server/deny.toml`
   (`unmaintained = "all"` across `Cargo.lock`).
2. `imap-codec` v2 remains in alpha (`2.0.0-alpha.10`) with breaking API churn
   and extra dependency drift (`base64 ^0.23`, `nom`, `bounded-static-derive`).
3. Frozen-Go IMAP oracle transcripts rely on lenient framing (e.g. tabs/Unicode
   spaces separating fields, `{11+}` treated as an ordinary atom, and legacy reply
   quirks such as `* 3 EXISTS `) that strict ABNF rejects or reshapes without a
   dual-path fallback.

## Oracle

`oracle/cases.py` authors client stimuli only. The build-tagged Go recorder
`mailserver/internal/imap/listener_oracle_record_test.go` (`gofree_record`) starts
the unmodified listener on the constrained `setjoin_app` role (`DB_APP_DSN`; the
owner DSN only seeds and observes), drives real TCP/STARTTLS/TLS sockets and writes
`go-sessions.json`: per step the raw reply bytes, per session the audit rows
(`auth_event_log`), `app_passwords.last_used_at`, `users.last_login_at` and rehash
effects. Goldens are immutable after merge; refuse overwrite by design.
Record: `REQUIRE_DB=1 DB_DSN=<owner> DB_APP_DSN=<app> IMAP_ORACLE_DIR=<abs oracle dir>
go test -tags gofree_record ./internal/imap -run '^TestRecordIMAPListener$' -count=1`
(CI image, fresh disposable schema; fixture IDs 9343xxx; disposable credentials).
Authoring trap: `until` is a tag prefix; a first step with `until "*"` matches the
greeting itself, so start such sessions with `step("", "*")`.

Rust replays at the socket (`tests/replay.rs`), byte for byte plus "nothing
unrecorded follows", and compares the recorded effects. Run
`cargo test --locked -p setjoin-imap -- --test-threads=1` with the assigned DSNs and
`REQUIRE_DB=1`. `tests/extra.rs` holds what a corpus cannot (random UID validity,
hostile transports, admission); `tests/hooks.rs` covers the seams below.

## Explicit seams (not allow-all)

- **Threat interceptor (#420).** `ThreatGate` is the exact contract Go's login
  consumes (Intercept, RecordResult, EvaluatePostAuth). `Server::new` takes a
  `ThreatPolicy`: `Enforced(gate)` or `Unwired` (Go's nil interceptor, for tests).
  The shared `setjoin-threat` crate supplies this gate (#420). Gateway activation
  refuses `Unwired` via `Server::threat_enforced()`. `tests/threat_recorded.rs`
  replays frozen-Go LOGIN/AUTHENTICATE policy replies and complete outcome effects.
- **Session revocation.** `ProtocolSessionRegistry` ports Go's registry for
  password sessions (scope=all only). Its feed, the `session_revoke` NOTIFY and the
  periodic reconcile, is the #420 session-denylist task: it must call `apply` and
  `reconcile`. Gateway #420 now feeds both operations with its process-local worker snapshot and NOTIFY stream.
- **Login webhooks.** `AuthWebhooks` is the `mailserver/auth` CloudEvent seam. The gateway's
  `imap_runtime::AuthEvents` hands `auth.login`/`auth.login_failed` to the shared webhook
  `Dispatcher` (#457; Go-recorded fake receiver, `bins/setjoind/tests/imap_auth_webhooks_recorded.rs`).
  `WebhookPolicy::Unwired` drops them and is for protocol tests only; activation refuses it
  (`Server::webhooks_wired()`).

## Post-Go bug fixes & remaining notes (Wave 5A: #224, #227, #231)

- **#224 (listener/auth/framing, `oracle/divergences.json`):** `auth.rs` passes the bare canonical peer IP (without port) to `auth_event_log`; `V303__auth_event_log_providers.sql` adds `threat`, `rate_limit`, and `conditional_access` to `auth_event_log_provider_check`; `setjoin_authz::basic::verify` no longer writes a spurious `login_failed`/`app_password` row on `AppPasswordThenAccountPassword` fallback; `capabilities()` advertises `IMAP4rev1` alongside `IMAP4rev2` for stock `imaplib`/Dovecot interop; `AUTHENTICATE PLAIN` sends RFC-valid empty base64 `+ \r\n`; `session.rs` preserves repeated internal spaces in raw command arguments (fixing quoted `LOGIN` passwords); oversized `AUTHENTICATE` continuations (>64 KiB) reply `BAD` and close the connection; `SELECT ""` and empty `imap_name` never match a tag.
- **#227 (FETCH/SEARCH/STORE, `oracle/divergences.json`):** `FETCH` honors requested data items (`UID`, `FLAGS`, `INTERNALDATE`, `RFC822.SIZE`, `ENVELOPE`, `BODY`/`BODYSTRUCTURE`, `RFC822*`, `BODY[...]`/`BODY.PEEK[...]` with partials, `ALL`/`FAST`/`FULL`, `MODSEQ`), marks `\Seen` on non-PEEK body reads via `jmap_email_set_update`, and emits no trailing space; non-UID `SEARCH` returns real 1-based mailbox sequence numbers (`ROW_NUMBER() OVER (ORDER BY uid NULLS LAST, id)`) including `\Deleted` rows; NULL `subject`/`imap_uid`/address elements decode safely without failing the mailbox; `SEARCH` supports `NOT`, `OR`, `SINCE`/`BEFORE`/`ON`/`SENT*`, `LARGER`/`SMALLER`, `UID`, `CHARSET`, `RETURN`, parentheses, sequence sets, escapes `%`/`_`/`\` in `ILIKE`, mailbox-scopes `KEYWORD`/`UNKEYWORD`, and rejects unknown keys with `BAD`; `STORE` rejects unknown operators with `BAD`.
- **#231 (session commands, `oracle/divergences.json`):** `LIST` handles NULL `parent_id` cleanly and emits all exposed folders with full hierarchy paths and special-use flags; `CLOSE` skips expunge on read-only `EXAMINE` selections and records an `imap_close` audit row on read-write `CLOSE`; `APPEND` scopes `raw_ref` and `thread_id` as `append-<mailbox_id>-<tag_id>-<uid>` to prevent cross-mailbox/folder dedup collisions; malformed `APPEND` literal/flag shapes reply `BAD` instead of closing silently; `UNSELECT` and `DELETE` call `reset_selected()`. (IDLE disconnect slot cleanup `#294` and STARTTLS failure socket closure were already fixed.)
- Remaining notes: password check is case-sensitive on email while app-password lookup is `lower()`; STARTTLS drops pipelined bytes behind it (safe direction); no certificate means no STARTTLS and plaintext LOGIN is allowed; Go's 60 s password-verification cache is ported in `setjoin_authz::basic` (#355-0, bounded, HMAC-keyed, swept on insert; app passwords never cached); self-heal of weak hashes uses the standard profile only.

Owner-approved security divergence (#355-0, `oracle/divergences.json`
`totp-account-password`): a user with `totp_enabled` cannot LOGIN or
AUTHENTICATE with the account password (`NO Authentication failed`); app
passwords still work. Frozen Go admits it. No recorded session uses a TOTP
user, so the goldens are unchanged; `tests/password_policy.rs` pins it,
including on a warm cache.

Deliberate differences with no wire effect: TLS handshakes are bounded at 30 s,
and listener stop aborts sessions (Go lets them finish their next command).
Non-UTF-8 bytes are lossily decoded (Go passes raw bytes to Postgres, which
rejects them as text).

## Verification and interop

`tests/interop.rs` runs the pinned `setjoin-interop-imap:local` image (the existing `test-imap`
image plus a Python layer, built by `scripts/build-interop-images.sh` and pinned in
`.github/ci/images.lock`; the tests never build or remove images, #141) and runs
`tests/interop_client.py` (stock unpatched CPython `imaplib` after #224)
against the plain, STARTTLS and implicit-TLS sockets with CA verification. Docker
is required, never skipped.

## Messages (#344): FETCH, SEARCH, STORE, UID

Port of Go's handlers over the selected tag; `src/messages.rs`. Reads use mailbox-scoped read transactions and the explicit `m.mailbox_id = $2` filter (R1). STORE uses one `MailboxTx<ReadWrite>` transaction for the ordered view, `jmap_email_set_update` keyword
patch, `\Deleted` as `UPDATE messages ... AND mailbox_id` with `notify_state_change`
(`destroyed`/`created`), then the `imap_store` audit row (`record_mailbox_audit`,
autocommit, ignored on failure, after the reply; FETCH writes `imap_fetch`, SEARCH none).
Oracle: `oracle/messages_cases.py` stimuli, `messages-seed.sql`/`messages-cleanup.sql`
fixture (ids 9344xxx, per-session reseed), Go recorder
`listener_oracle_messages_record_test.go` (`TestRecordIMAPMessages`, same record rules
as above) writing `messages-go-sessions.json` with message-flag, tag-counter and
audit effects; `tests/messages_replay.rs` replays bytes plus effects;
`tests/interop_messages.rs` runs imaplib in the `test-imap` image on the same fixture.
Parser edge cases without a socket are unit tests in `messages.rs`.

Remaining notes on messages (#344):
- `\Recent` and keyword tags are never advertised; `STORE .SILENT` is any `.silent`
  suffix; unknown flags/keywords in `STORE` are ignored; `EXAMINE` refuses `STORE`
  before argument parsing. (FETCH item filtering/BODY/RFC822/no-trailing-space,
  SEARCH sequence numbers/boolean keys/escaping/mailbox-scoped KEYWORD, NULL-row
  resilience, and STORE unknown-operator rejection are fixed in Wave 5A `#227`.)

## Folders, transfer, APPEND, IDLE (#345)

Corpus 3 (third, separate from #343/#344; goldens immutable): stimuli
`oracle/session_cases.py` -> `session-requests.json`, fixture `session-seed.sql` /
`session-cleanup.sql` (ids 9345xxx, per-session reseed, Dave/Erin carry LIST settings, Erin
has a 100-byte quota), recorder `listener_oracle_session_record_test.go`
(`TestRecordIMAPSession`, tag gofree_record, same rules as #344) writing
`session-go-sessions.json`. Effects are the rows of `oracle/session-observe.json`
(one SQL text read by both the Go recorder and `tests/session_replay.rs`): messages,
memberships, tags, mailbox counters/states, JMAP journal, orphaned blobs and audit.
Step grammar adds `conn` (second socket) and `shutdown` (half-close). Tag UIDVALIDITY and
`received_at` come from `now()`, so cases pin the former with `sql` actions and never FETCH
appended rows. `tests/interop_session.rs` runs imaplib on the `test-imap` image.

Remaining notes on session commands (#345):
- A missing `user_imap_settings` row means "show all"; a row defaults to subscribed-only (`exposed_tag_ids`).
- CREATE refuses inbox/sent/drafts/trash/spam (an existing name is an OK no-op); RENAME silently ignores system and unknown names; STATUS echoes the requested folder (INBOX as `Inbox`) and takes the first token only.
- COPY/MOVE: a missing target completes with zero moved; duplicate membership (PK on `message_tags`) is `NO [CANNOT]`; MOVE to a `location` group goes through `imap_batch_move_location`. A self-MOVE leaves the old location in place until the reducer swaps it so only a genuine Inbox return records a [rule rescue](../../../../sql/DOX.md#rule-attribution-and-rescue). COPYUID carries a trailing space.
- APPEND: reply `* 0 EXISTS`; subject `(appended)`, no sender, `raw_ref`/`thread_id` scoped as `append-<mailbox_id>-<tag_id>-<uid>` (#231); invalid UTF-8 or NUL is `NO APPEND failed` after the quota check.
- IDLE: continuation is `<tag> + idling`, DONE is trimmed and exact, other lines (also `done`) are ignored, and disconnect ends the session and frees its slots (#294). (LIST NULL `parent_id`, read-only CLOSE/audit, APPEND `raw_ref` collision, malformed APPEND `BAD`, and UNSELECT/DELETE `reset_selected()` are fixed in Wave 5A `#231`.)

Known divergence (no byte effect in recorded sessions): with a notification dispatcher and a
selected mailbox, Go's IDLE can emit `* N EXISTS`/`* 1 EXPUNGE` only on the loop turn after the
client sends a non-DONE line (its non-blocking read actually blocks), and a client that
disconnects mid-IDLE leaves that session spinning forever in Go (the per-user slot leaks). Rust
never sends unsolicited IDLE data and ends the session on disconnect.

## Activation (#345)

Whole-listener swap in the gateway (`bins/setjoind/src/imap_runtime.rs`,
`activation.rs`): systemd holds the sockets (`FileDescriptorName=imap` for 143 with STARTTLS,
`imaps` for 993 implicit TLS; the HTTP descriptor keeps working unnamed or under its unit
name) and Go's listeners are switched off with `GO_LISTENERS_OFF=imap` (Go: `listenerEnabled`
in `mailserver/cmd/mailserverd`). Production TLS is `src/tls.rs` (`production_tls`): TLS 1.2 floor,
Go's four ECDHE-GCM suites and centralized `setjoin-tls` key exchange (`X25519MLKEM768` preferred with `X25519`/`P-256` fallback; `TLS_PQC=0` disables PQC) on top of `aws-lc-rs` (`#748`/`#750`); both implicit IMAPS and
STARTTLS are backed by `setjoin_tls::ReloadingPem` (#559) so atomic PEM rotations take effect
on new handshakes without restarting while corrupt writes retain the last-known-good certificate. Limits: `IMAP_MAX_CONNS` (500) and
`IMAP_PER_USER_MAX_CONNS` (10) per listener, as `imap.max_conns`/`imap.per_user_max_conns`.
Activation refuses to start the gateway when Go's copy is not off, when the threat gate is `Unwired`,
when `imaps` has no certificate, or when a non-loopback plain socket has none.
#420 supplies the shared gate to `main.rs`, configuration listeners, protocol
session-revocation feed and default-ON installer socket wiring when the configured
certificate pair is available. Login webhooks are wired (#457: `start` refuses
without the shared dispatcher). Non-standard-profile password self-heal remains
with its protocol owner. Recovery reinstalls the previous complete release and
its matching binaries, units, descriptor set and configuration; no runtime
return-to-Go switch is installed.


#420 policy corpus: `oracle/threat/go.json` preserves Go's ignored initial SASL
response; `go-complete.json` adds the real continuation; `go-effects.json` adds
complete normalized auth attempts, login events (including unknown users),
device registry, lockout counters and audit rows. The recording adapter is
`mailserver/internal/imap/authrt_oracle_test.go`; AUTHRT_IMAP_EFFECTS_ONLY chooses
the effects supplement. Reset owns only fixture user 9343011 and its loopback
IMAP attempts. Append-only audit cleanup is owner-only, transaction-local replica
mode with exact user/event predicates; user/FK cleanup keeps normal triggers.

Security (#449, owner-approved 2026-11-05): a disconnect during IDLE ends the session and frees its slots; test `extra.rs::disconnect_during_idle_frees_the_connection_slot`, mutant `imap-idle-spins-on-close`.

Wave 1.4 (`#542`): IMAP routes password verification through `ProtocolSurface::Imap.basic_policy()` (`GuestAppPasswords::Refuse`, `TotpAccountPassword::Refuse`, constant-time dummy hash) and post-auth checks through `setjoin_authz::policy_gate::check_protocol_post_auth` (durable `session_revocations`, `feature.device_lockdown`, `check_user_app_entitlement('mail')`, and `mailbox_lifecycle_access_allowed`). Recorded in `oracle/divergences.json`.

Wave 1.8 Phase `546c`: `Server` holds a `TxFactory` supplied to `Server::new` by the gateway runtime. Post-auth LOGIN/AUTHENTICATE PLAIN mints a sealed `UserPrincipal` (`user_imap_settings`) and primary `MailboxPrincipal`; read-only commands (`SELECT`, `EXAMINE`, `LIST`, `STATUS`, `FETCH`, `SEARCH`, `APPEND` destination lookup) require `ReadCapability` (`MailboxTx<ReadOnly>`), and mutating commands (`STORE`, `COPY`, `MOVE`, `EXPUNGE`, `CLOSE`, `APPEND`, `CREATE`, `DELETE`, `RENAME`, `audit`) require `MutateCapability` (`MailboxTx<ReadWrite>`).

Wave 2.7 (`#554`, `V296__imap_modseq_journal_alignment.sql`): IMAP `CONDSTORE` and `QRESYNC` (`ENABLE CONDSTORE|QRESYNC`, `SELECT/EXAMINE ... (CONDSTORE|QRESYNC (...))`, `STATUS ... (HIGHESTMODSEQ)`, `FETCH/UID FETCH ... MODSEQ (CHANGEDSINCE <n> [VANISHED])`, `SEARCH/UID SEARCH MODSEQ <n>`, conditional `STORE/UID STORE ... (UNCHANGEDSINCE <n>)` returning `[MODIFIED ...]`, and `QRESYNC` `EXPUNGE`/`MOVE` `* VANISHED`) share the bijective `mailboxes.jmap_email_state + 1` currency (`0 -> 1` on empty mailboxes, first delivery `1 -> 2`) and read vanished UIDs directly from `jmap_changes_journal` via `imap_vanished_uids_since`. Intentional Wave 2.7 wire divergences from frozen Go (authenticated `CAPABILITY` advertising `CONDSTORE QRESYNC`, RFC 9051 §6.4.8 `MOVE` `* <seq> EXPUNGE` / `* VANISHED`, and `EXPUNGE`/`CLOSE` calling `jmap_email_purge(..., TRUE)`) are recorded in `oracle/divergences.json`; live-DB cross-protocol sync is verified in `tests/modseq_sync.rs`.
