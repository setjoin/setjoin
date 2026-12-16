## Slice `dlp`

- `src/http/dlp.rs` handles five admin routes. The root `GET /link-protect`
  interceptor in `crates/http-adapters/src/link_protect.rs` supplies the worker
  store to `src/http/link_protect.rs`. Its two interstitials live in
  `src/http/link_protect_pages.rs`. Pattern and anti-phish reads require
  `requireMailPerm`. Pattern writes need `mail.security`, anti-phish writes
  need `security.write` and audit reads require org-wide `audit.read`.
  A domain-scoped audit request receives an audited 403.
- Family 9 owns [unsaved DLP preview](../../rules/DOX.md#admin-policy-replay) at
  `POST /api/admin/dlp/replay`. Only a global `mail.security` grant can read its
  aggregate counts. This operation leaves the pattern list and violations unchanged.
- Pattern GET lists `is_pattern` rows by priority and ID. A scoped admin sees
  global rows and its domain's rows. Severity maps block, quarantine, notify
  and warn actions to critical, high, medium and low.
- PUT requires a global grant before decoding. Read one complete UTF-8 list
  up to 1 MiB. Each element must be an object containing `name`, `regex`,
  `severity` and boolean `enabled`. A returned positive `id` is accepted for
  round trips and never supplies authority. Preserve meaningful regex spaces.
  Reject blank names and expressions, unsupported severities, nulls, duplicate
  or unknown properties, malformed text and trailing input with 400. Return
  413 for oversized bodies. Only an explicit `[]` clears the list.
- `rust_mailsec_dlp_patterns_replace` clears and inserts in one transaction.
  Pass four arrays for names, enabled flags, actions and regular expressions.
  Their length does not change the bind count. Position determines priority.
  Any failed row rolls back the entire change.
  Return 200 with an empty body on success. The PostgreSQL-backed
  `dlp_replacement_requires_authority_and_a_complete_unambiguous_list` test
  checks ordered readback of 13,108 patterns as well as denial, validation
  errors, rollback and clearing.
- Anti-phish GET reads `antiphish_%` rows. It recognizes `true` and `True`.
  An undecodable exclusion list yields `[]` and a stored null yields `null`.
  PUT accepts one typed object up to 1 MiB, rejects unknown fields and writes
  six settings in one statement. An absent exclusion list stores `null`.
- The audit list accepts `since` in RFC 3339 and a limit of 1..100, default 50.
  The [HTTP timestamp parser](../../../http-wire/DOX.md#input) rejects empty
  or malformed values with 400. A supplied bound is inclusive and truncates
  to microseconds. Omitting the bound keeps the full time range.
  Results use `created_at DESC, id DESC`. Unresolved links retain a null
  `message_id` and a missing `client_ip` becomes `""`. Read failures return
  a 500 problem before any items are sent.
- `GET /link-protect` uses the gateway's configured token version and key
  rotation settings. It runs Safe Browsing when configured, then the
  Spamhaus DBL for the URL host. NXDOMAIN and an empty answer are clean,
  `127.0.1.*` is listed and other failures are scanner errors.
  `link_protect_check_and_audit` decides and audits in one
  transaction scoped to the signed mailbox. Strict mode defaults on.
  A scanner outage leaves the verdict unknown. A failed audit or invalid
  mailbox shows the warning page.
- `tests/mailsec_oracle/dlp.rs` checks the admin routes and persisted rows.
  `tests/mailsec_linkprotect.rs` runs a per-test DBL responder on an ephemeral
  loopback UDP port. It checks the redirect or interstitial, audit, message
  resolution and absence of operation receipts for every click. Safe Browsing mapping uses the
  local HTTP peer in the domain tests (#468).
