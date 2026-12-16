# Setjoin architecture

Webmail and mail clients talk to a single Rust server, `setjoind`. PostgreSQL
holds the authoritative application state. SeaweedFS stores message and attachment
bytes. Start with [single-node setup](guides/SINGLE_NODE_SETUP.md) to run the
server or [the development build](guides/VERIFICATION_COMMANDS.md#development-build)
to check this source revision locally.

## System Diagram

```text
SvelteKit Webmail, Electron and standards-based clients
       │  HTTPS, JMAP, WebSocket, DAV, SMTP and IMAP
       ▼
systemd sockets ──► setjoind --subsystems=all
                     ├─ HTTP routes, Webmail assets and authentication
                     ├─ protocol listeners and supervised workers
                     ├─ S3 client ────────────► local SeaweedFS
                     ├─ request pool ─────────► PgBouncer ──► PostgreSQL
                     ├─ direct LISTEN ──────────────────────► PostgreSQL
                     └─ worker role ──────────► PgBouncer ──► PostgreSQL
                                                               │
mailctl ──► direct schema owner for DDL ────────────────────────┘
```

[ARCH-031](adr/ARCH-031-go-is-deleted.md) records the removal of Go.
[ARCH-037](adr/ARCH-037-setjoind-modular-monolith-topology.md) defines the
server subsystems. When comparing revisions, the Release-N launchers
`setjoin-server` and `setjoin-auth` belong to the earlier transition. The
[build script](../scripts/ci/build.sh) and [unit catalog](../deploy/generated/unit-catalog.sh)
in this tree use `setjoind`. The `setjoin-auth` Cargo package is a library.
[ARCH-041](adr/ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md) and
[ARCH-042](adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)
describe the cutover and release target. Check [program status](agents/PROGRAM_STATUS.md)
and the exact package before relying on a delivery or rollout claim.

## Repo Structure

| Owner | Responsibility |
|---|---|
| [Rust server](../server/AGENTS.md) | [setjoind](../server/bins/setjoind/DOX.md) composes HTTP, auth, protocols and workers. [Edge](../server/crates/edge-contract/DOX.md) defines route ownership. |
| [PostgreSQL](../sql/AGENTS.md) | Mail and identity share `sql/dbschema/`, `sql/reducers/` and `sql/tests/`. The matching [mailctl](../server/bins/mailctl/DOX.md) handles migrations, operator commands and backup. |
| [Webmail](../webmail/AGENTS.md) and [clients](../clients/AGENTS.md) | SvelteKit builds static assets for the server. Webmail and Electron synchronize client state through authenticated requests. |
| [Deployment](../deploy/AGENTS.md) | Systemd owns the HTTP socket and configured protocol sockets. The installer generates separate settings for the service and operator. |
| [Optional workloads](../server/crates/domains/meet/DOX.md) | LiveKit, Valkey and Egress support Meet. Captions can add FunASR and the isolated `asrbotd` process. Collabora supports Office. Sidecars hold no authoritative state. |

## Transaction boundaries

The [Reducer decision](adr/ARCH-036-80-20-reducer-boundary-and-tokio-postgres-pipelining.md)
keeps hot partitioned writes, per-item savepoints, recursive operations and
multi-statement business logic in PL/pgSQL. Rust owns protocols, authorization
and orchestration. Simple operations can use a typed SQL statement through a
[scoped transaction](../server/crates/pg/DOX.md). Each mutation commits its
data, required state changes, audit and notifications together.

`DB_DSN` uses the constrained `setjoin_app` role via PgBouncer transaction
pooling. Direct notifications use `DB_DIRECT_DSN`. The separate
`setjoin_worker` role serves explicit cross-tenant work through `DB_WORKER_DSN`.
Keep `DB_OWNER_DSN` out of the service. See [database isolation](standards/DATABASE_SECURITY.md).
Durable work survives a missed notification. Supervised workers claim it from
PostgreSQL. A wakeup only tells consumers to check for work or changed state.

## Data Flow: Inbound Email

1. The [SMTP listener](../server/crates/protocols/smtp/DOX.md) handles the
   envelope and TLS, resolves recipients and applies configured mail
   authentication and threat checks. Rust parses MIME and stores blob bytes
   by SHA-256 through the [S3 adapter](../server/crates/domains/blobs/DOX.md).
2. [Inbound delivery](../server/crates/protocols/smtp/src/inbound/DOX.md)
   calls `smtp_inbound_deliver`. The transaction applies [rules](ref/RULES.md),
   records mailbox effects and advances state. A failed transaction cannot
   acknowledge a successful delivery. Mark-and-sweep GC handles unreferenced blobs.
3. The direct notification listener wakes synchronization. A client reads
   changes from its last state and fetches messages through JMAP. IMAP clients
   observe changes to the same mailboxes.

## Data Flow: Client Sends Email

1. Webmail submits through [JMAP EmailSubmission/set](../server/crates/domains/jmap/DOX.md#identity-and-submission-317-328-356).
   SMTP clients use authenticated submission. Both paths verify the sender’s
   authority and apply mail policy before accepting the message.
2. The JMAP and SMTP paths call `jmap_email_submission_set` and
   `smtp_submission_send` respectively. A policy block rejects the message.
   A permitted approval hold queues no outbound delivery until approved.
3. [Outbound workers](../server/crates/protocols/smtp/src/outbound/DOX.md)
   process queued mail, retrieve the message bytes, apply configured signing
   and transport policy, and record delivery or retry outcomes. Queue acceptance
   alone does not establish remote delivery.

## Protocol Compliance

Use the [protocol checks](guides/VERIFICATION_COMMANDS.md#focused-protocol-checks)
and [live conformance suite](../server/tests/conformance/DOX.md) for this revision.
[Customer Exchange qualification](https://github.com/setjoin/setjoin/issues/1)
requires its own client and migration evidence.

### Historical May 2026 audit

The following Wave 9 table records the original audit of 24 protocols
(587 findings, including 148 high, 230 medium and 209 low). The percentages,
libraries and certification references describe the implementation at that time.
They do not measure the Rust server or First Core GA.

| Protocol | Before Audit | After (as of Wave 9) | Key Fixes |
|---|---|---|---|
| **ClamAV** | 28% (non-functional) | ✅ 95% | Fixed `z`→`n` command prefix |
| **DKIM** | 18% | ✅ 75% | Wired SignDKIM, body hash validation, Ed25519, key size enforcement |
| **SPF** | 30% | ✅ 85% | Case-insensitive, NXDOMAIN→none, macro expansion, ptr+exists, DNS limits |
| **DMARC** | 32% | ✅ 70% | Relaxed alignment, tree walk, pct enforcement, temperror handling |
| **TLS** | 54% | ✅ 85% | STARTTLS on 587/25, cert loading on 465/993, MinVersion enforcement |
| **SMTP** | 58% | ✅ 85% | STARTTLS, Received/Return-Path, state machine, MX fallback, dotStuff fix |
| **OIDC** | 53% | ✅ 100% | Full RP (login via external IdPs) + full OP/IdP (other apps login via us). OpenID Foundation certified (zitadel/oidc v3). |
| **TOTP** | 67% | ✅ 85% | Replay protection, per-account lockout, Kerberos TOTP bypass fixed |
| **Kerberos** | 58% | ✅ 70% | Realm enforcement, RequireHostAddr, MaxClockSkew; enctype limited by library |
| **SAML** | 48% | ✅ 75% | Login route registered, SHA-256 signing, assertion replay detection, signing |
| **JMAP Core** | 76% | ✅ 90% | RFC 7807 errors, ResultReference, URL templates, missing methods |
| **iCalendar/CalDAV** | 47% / 40% | ✅ 65% | Value escaping, DTSTAMP, SEQUENCE, UTF-8 folding, MKCALENDAR, DAV:error |
| **vCard** | 22% | ✅ 55% | ADR 7-field, value escaping, REV format, false v4.0 ad removed |
| **LDAP** | 38% | ✅ 70% | Filter parser (AND/OR/NOT), scope enforcement, DN escaping, STARTTLS |
| **IMAP4rev2** | 18% | ✅ 85% | All 23/27 commands: UIDVALIDITY, UIDNEXT, ESEARCH, FETCH/STORE ranges, MOVE/COPY/CLOSE/UNSELECT/NAMESPACE, STARTTLS+AUTHENTICATE |
| **DMARC** | 32% | ✅ 85% | Aggregate reporting (XML + outbound delivery), rua/ruf parsing, per-domain config |
| **MTA-STS** | 0% | ✅ 100% | Policy fetch/parse/cache, MX validation, VerifyConnection enforcement |
| **TLS-RPT** | 0% | ✅ 100% | Session recording, JSON reports, HTTPS POST, DNS discovery |
| **DANE** | 0% | ✅ 100% | DNSSEC resolver (miekg/dns), TLSA 4-mode validation, mandatory STARTTLS |
