# Federation peer protocol (#346)

`setjoin-federation` owns the server-to-server transport: the wire codec, the mutual-certificate handshake (dial and
accept), the bounded accept loop, the per-peer Receiver/Sender pair, federated
typing, SRV discovery and the reconcile-driven `Service`. The gateway now owns the whole listener through the inherited
`federation` socket (#347). Sequencing, deduplication, allow-list and apply
use reducers on the worker credential (`DB_WORKER_DSN`), so federation tables
(FORCE RLS deny-all to the request role) are reachable only through it.

## Peer contract (ARCH-040 and ARCH-041)

Frames use a four-byte big-endian length followed by one UTF-8 JSON object of
at most 16 MiB. Exact names, complete documents and unique object members are
mandatory. Unknown members in a frame header, hello or sequence command,
positional arrays, malformed UTF-8 and unpaired surrogate escapes close the
stream without acknowledging a message or advancing a cursor. Reconnect at
the last durable sequence and retry a valid frame. The opaque content retains
its original numeric literals. Writers use ordinary JSON string escaping.
Hello defaults an omitted version to 1. Unknown kinds after the handshake and
malformed ephemeral messages have no durable effects.

An unknown content type is stored only as a redacted envelope. NUL in a
stanza or content also takes the redacted path. Advisory ingress checks do not
block progress. Valid duplicate and poison messages receive acknowledgements.
A gap (BZ202) requests replay from `last_applied_seq+1`. A future acknowledgement
or replay request halts the stream. Rewinds have burst 5, refill 1/s and cannot
precede the durable acknowledgement. The in-flight window is 256. Accept
requires at least `dm` scope.

- `Sender::drain` advances `sent` before writing the frame (rolling back on write error) so a prompt valid ack/receipt is never rejected as a forged future ack.
- `spam::payload_safe_for_jsonb` uses an exact JSON escape scanner that rejects both lowercase and uppercase lone surrogates and NUL escapes while accepting valid surrogate pairs in any hex case.
- `Receiver::apply_redacted_applied` sanitizes NUL bytes in `stanzaId`/`contentType` to U+FFFD before binding to PostgreSQL `TEXT`/`JSONB`, so NUL frames consume their sequence via the redacted stand-in and ack without closing the stream.
- `stream::dial` shares a single `connect_timeout` deadline across TCP+TLS connect and the hello write/read exchange.

## Cross-organization peer admission (Stage B, #1189)

[`federation_allowlist_guard`](src/federation_allowlist_guard.rs) binds a local
approval to the tenant, both organizations and their exact directional domain pair.
Supply the verified peer binding and CertificateVerify scheme from the same full
TLS 1.3 handshake. Pin the scheme per approval. Each side enforces its own list.
The guard leaves the listener, feature switch and reducer scope checks unchanged.

Serialize admission and dispatch with withdrawals. Recheck the live stream before
dispatch. Revoke the old pair on a mapping change. Revocation closes its stream
immediately and blocks reapproval through that generation. Drop the guard on
disable or loss of authority and restore withdrawal floors before reconnecting.

## Shared-channel admission (Stage B, #1005 and #1189)

[`shared_channel_guard`](src/shared_channel_guard.rs) checks message metadata in memory.
Exporting it leaves the listener, feature flags, wire format and reducers unchanged.
The caller supplies the authenticated owner and peer, fresh scoped author evidence,
and both directional room grants for each hub and member pair. Resolve the sender
organization independently from the address. Keep remote identities separate from
local accounts. Follow [DES-012](../../../../docs/adr/DES-012-hub-relay-authority-and-room-residency.md)
for hub and spoke attribution. A spoke checks the hub's mirrored roster for other origins.

Apply withdrawals immediately, including while parked or disabled. Parking stops
delivery but preserves authorship. Revocation blocks both. Retain the generation
of each removed member and require a newer generation and fresh bilateral approval
for re-entry. Record coverage gaps without backfill.

Serialize verification and delivery with the live roster and durable peer cursor
across rooms, reconnects and replicas. Only the exact next sequence can succeed.
At the hub, call `Accepted::authorize_fanout` for each destination before enqueueing
the accepted message. Persist observed revocations even on denial. The reducer
still owns deduplication, poison handling, audit and commit. Keep denial reasons
internal. Verify with `cargo test --locked -p setjoin-federation --lib shared_channel_guard`.

## Durable outbox acknowledgements (#779)

The sender binds each peer sequence to the exact frame sent. The first ACK
for that frame records a `federation/outbox` receipt in the same transaction
as the outbox update, monotonic peer cursor and any eligible direct-chat
delivery tick. The cursor bounds sending. An older first ACK outside the cache or
after reconnect resolves the unacknowledged peer and sequence in the outbox.
V335 pins the selected frame's UUID in `sent_operation` before writing to
the stream. Settlement locks and rechecks that operation against the current
content. Pre-upgrade frames without a pin use the retained row. Duplicate ACKs and ephemeral
typing add no receipts.

After an uncertain commit, lock the matching frame in a fresh transaction
and read the peer cursor and scoped receipt again. Confirmation requires
an acknowledged row, its receipt and a cursor at or beyond the sequence.
Only an unchanged, unacknowledged frame without a receipt permits repeating
the local ACK. Missing or conflicting evidence is an error. Recovery never
resends the frame. [Replay tests](tests/replay.rs) exercise both commit cuts.

## Layout

- `src/wire.rs` and the shared `setjoin_contracts::json` decoder — codec, `Frame`, `Hello`, `MsgEnvelope`.
- `src/trust.rs` — `Anchor` (PEM CA), `verify_against_anchor` (webpki chain to
  the pinned CA, any extended key usage, exact DNS SAN match, validity of leaf and
  CA), the dial verifier, the accept-side any-client-cert verifier, `Identity`.
  TLS 1.3 only, resumption and tickets off. Audited crates only (setjoin-tls/aws-lc-rs,
  webpki, x509-parser).
- `src/stream.rs` — `accept_stream`, `dial`, `listen`, `Bounds` (defaults:
  10 s handshake/hello/lookup deadlines, 64 handshakes, 256 streams, 100 ms
  backoff), `PeerStream` (single reader, serialized writer, close wakes the
  reader, the connection slot is released on close).
- `src/receiver.rs`, `src/spam.rs` — inbound `msg` handling and the text detectors (mixed charset, fake HTML).
- `src/sender.rs` — drain/read loops, ack/replay guards, ephemeral handling.
- `src/service.rs` — accept loop dormant while the feature is OFF, reconcile
  (dial loops, outbox NOTIFY wakes, eviction of disabled peers), registries,
  supersede-and-close, `send_typing` and the hub relay. `run_with_listener`
  accepts an already bound or inherited listener.
- `src/discover.rs` — `_setjoin-im._tcp.<domain>` SRV via an injectable `Resolver`.
- `src/db.rs` — `FedDb` seam, `WorkerPool`, `RawJsonb` (verbatim jsonb), `JsonbText`.

## Verification

The input-only generator `oracle/cases.py` supplies 108 named TLS peer scripts
in `oracle/v2-requests.json`. Each has its own `suite_misc` test. The peer
uses the public test identities in `oracle/certs`. The tests verify each
frame, silence, disconnect, timeout, replay range and reconnect. Independent
SQL observations check the exact inbox, cursor, peer, outbox, ingress and chat
effects. Use separate owner, worker and direct credentials with an isolated
PostgreSQL database.

`cargo test --locked -p setjoin-federation --test suite_misc -- interop:: --test-threads=1`
connects two Rust services over loopback mutual TLS. Dialer and acceptor
each send 300 messages. Both directions must land gap-free and durably
acknowledge all rows. Typing emits one `chat_ephemeral` event for the local
channel without per-user fanout or additional inbox or outbox rows.

The service completes its first allow-list LISTEN attempt before
accepting peers, before it can admit a stale authorization. The delayed-real-DB
regression `immediate_revocation_survives_slow_initial_notification_connection`
reuses the disable/eviction script with 500 ms of connection delay;
it rejects the former fire-and-forget startup and passes with the readiness wait.
An initial connection failure still leaves the reconnect loop and periodic
reconcile available. Startup wait and connection attempts honor cancellation.

## Residue reaper (#347)

`reap::Reaper` invokes the existing `federation_reap('7 days')` reducer on
`WorkerPool`, once immediately then hourly. Failures log and leave the next
hourly attempt enabled; cancellation stops a running pass. It does not depend
on the local domain, certificates or `feature.federation`.
`tests/reaper.rs::residue_reap_seed_plus_one_tick` verifies the initial seed,
then proves that two ticks remove only aged applied and acknowledged entries.

## Native activation and delivery (#347)

`runtime::Runtime::prepare` consumes the systemd descriptor named `federation`.
With all of `FEDERATION_LOCAL_DOMAIN` (trimmed/lowercase), `FEDERATION_CERT`
and `FEDERATION_KEY` configured it is ON without a Rust routing flag. Missing
static configuration or invalid leaf material stays inert. Without
an inherited socket it logs an error and leaves federation inert while HTTP keeps
serving. With the socket, complete configuration requires `DB_WORKER_DSN`
for the federation worker pool and `DB_DIRECT_DSN` for notifications.

The process-local feature snapshot subscribes to `config_changed` before its
initial/reconnect read. Notifications are reload hints only, including malformed
payloads; database failure closes admission. Live eviction follows the
20-second reconcile cadence. The service starts dormant with the feature OFF
while the initial LISTEN/read runs independently; an unavailable direct DB
connection cannot block startup. Failed connects warn with the error and retry
delay. Only a post-LISTEN authoritative read opens admission. The first snapshot
wakes outbound reconciliation immediately, preserving prompt initial dialing;
subsequent feature reloads retain the 20-second cadence. Losing only the
notification connection preserves the last valid snapshot.
Reconnect uses 1–30 second exponential backoff. Production
calls the same `Service` as the TLS peer tests.
TLS 1.3 session resumption stays disabled on federation connections.

The gateway's `federation_typing` producer stamps a per-channel one-second
debounce before `chat_typing_signal`, sends only after a committed local signal,
and performs a detached five-second user-scoped channel read with an explicit
visibility/membership predicate. It passes DM, spoke-room and hub-room shapes
to `Service::send_typing`; ephemeral frames never enter the durable outbox.
Gateway `federation_activation` checks real inherited
FDs in the executable, a message and its acknowledgement, graceful shutdown,
startup guards, foreign-user refusal and admitted/debounced HTTP typing over TLS.
It also proves HTTP remains healthy with an absent federation FD or an initial
notification outage, and verifies dormant TLS admission plus logged retries.

`runtime::reaper_from_env` starts the independent reaper when
`RUST_WORKERS_ON=federation-residue-reap` is selected and requires `DB_WORKER_DSN`.
Use assigned disposable DSNs and `REQUIRE_DB=1`. From `server/` run
`cargo test --locked -p setjoin-federation -- --test-threads=1` for protocol
coverage. Run `cargo test --locked -p setjoind --test suite_misc -- federation_activation:: --test-threads=1`
for host activation and `cargo test --locked -p setjoind --test suite_chat -- --test-threads=1`
for chat regression coverage.

On the root/systemd test host, `python3 scripts/deploy/test-federation-systemd.py
<setjoind>` exercises native TLS delivery through a real named systemd
socket as `nobody` with empty capability sets, restarts with durable dedup,
and cleans its transient `gofree-fed2-*` units. It also runs the real installer
renderer with an occupied federation port and proves the optional socket fails
without taking down HTTP, with the missing-leg error in the journal. It requires
psql and explicitly refuses any database except the assigned `gofree_e2e_fed2` fixture.

Gateway startup fixtures (#418) pass the required direct DSN even without peering.
The delayed-first-snapshot case uses an owned worker-only search-path view and
advisory barrier, rather than locking public feature toggles needed by shared
HTTP startup. It verifies the real blocked read before releasing it, then requires
immediate outbound reconcile. Child exit assertions retain stderr diagnostics;
process names honor `GOFREE_RESOURCE_PREFIX`.
