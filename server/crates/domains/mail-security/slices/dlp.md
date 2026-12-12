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
  Position determines priority. Any failed row rolls back the entire change.
  Return 200 with an empty body on success. The PostgreSQL-backed
  `dlp_replacement_requires_authority_and_a_complete_unambiguous_list` test
  verifies readback after denial, validation errors, rollback and clearing.
- Anti-phish: GET reads `antiphish_%` rows (value trimmed of `"`, `true`/`True` are true, a list that does not
  decode is `[]`, a stored `null` list renders `null`); PUT caps the body at 1 MiB (`#246`), is one upsert
  statement (Go's six upserts are one batch transaction), and a missing list marshals as `null`.
- Audit list: `since` is Go's `time.Parse(RFC3339)` (a zero time adds no filter), `limit` 1..100 else 50,
  ordered by `created_at DESC, id DESC`, items render `created_at` in the process's local zone; nullable
  `message_id` (serialized as `null`) and `client_ip` (serialized as `""`) rows are preserved instead of
  truncating the list at the first unresolved click (`#246`); the document keys are `count` then `items` (a map).
- Click: the token is `base64(payload).base64(HMAC)` under a key derived per version
  (`JWT_SECRET`, `JWT_LINK_PROTECT_TOKEN_VERSION`, `JWT_LINK_PROTECT_TOKEN_PREVIOUS_SECRET`, all from the
  environment; with `SETJOIN_CONFIG` set and `JWT_SECRET` or `SAFEBROWSING_API_KEY` unset the route forwards to
  Go). Scanners: Safe Browsing when `SAFEBROWSING_API_KEY` is set, then the Spamhaus DBL over DNS
  (`<host>.dbl.spamhaus.org`, NXDOMAIN or an empty answer is clean, `127.0.1.*` is listed, any other failure is a
  scanner error; the host is Go's `url.Parse` authority, never the userinfo). The reducer
  `link_protect_check_and_audit` decides and audits in one receipted transaction scoped to the signed mailbox;
  a failure fails closed to the warn page. Strict mode is `feature_toggles` (default ON when the row is absent);
  with only the DBL it can never change a verdict, because the base verdict is unknown only after a scanner error.
- Oracle: `tests/mailsec_oracle/dlp.rs` (admin routes, global tables moved aside and restored) and the stand-alone
  `tests/mailsec_linkprotect.rs` (fake DBL on 127.0.0.66:53, run as root; Go's container mounts a `resolv.conf`
  naming it; the Go request pool is the owner pool, as for `POST /report`).

Owner review (#468, 2026-11-03): the Safe Browsing scanner is accepted as implemented.
Frozen Go calls Google directly and cannot be recorded without a live API key; the
request and verdict mapping remain tested against a local HTTP peer. The fake-DBL
Go recordings remain authoritative for the rest of the link-protection path.
