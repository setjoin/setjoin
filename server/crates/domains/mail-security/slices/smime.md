## Slice `smime`

- HTTP side: `src/http/smime.rs` (its own `action()` consulted first by the
  shared table). List needs `requireMailPerm`; import and delete need `mail.security`
  (`MAIL_SECURITY`, audited denial, not org-wide-only so a domain-scoped admin is served);
  `GET /user/cert-status` needs only a verified token. The caller's domain scope comes from the
  live governed grants (0 is deployment-wide); `smime_trust_anchors` is global (no RLS) and the
  scope is in each statement's WHERE.
- List is `{"anchors":[...]}` newest first (`created_at DESC`, id as the tie-break); nullable
  `not_before`/`not_after` bounds render as JSON `null` without truncating older rows (#247).
  A read failure returns a 500 problem.
- Import accepts multipart forms up to 1 MiB. Every `label` text field must be
  valid UTF-8, including repeated fields. A malformed value returns a 400 problem
  before the reducer can insert or rename anchors, issue a receipt or send
  `smime_trust_changed`. The first body label wins over a query label. Trim
  whitespace and use `imported` for an absent or blank label. Invalid URL
  encoding or a literal semicolon in the query returns 400.
- The `cert` field must have a filename. Every certificate in the PEM chain
  must parse. Only whitespace may follow the last block and extension OIDs
  must be unique. Check the first certificate for expiry. Insert one row
  per certificate (`rust_mailsec_smime_anchor_import`). A conflict on
  fingerprint and domain renames the anchor. The import and
  `smime_trust_changed` notification commit together. The response is
  `{"fingerprint":<first>,"ok":true}`.
- Delete requires a signed 64-bit integer ID (400 "invalid id"), calls
  `rust_mailsec_smime_anchor_delete` (scope in the DELETE's WHERE; the notification only when a row
  went) and answers `{"ok":true}` or 404 "trust anchor not found".
- `GET /user/cert-status` reports the first certificate from the request's own TLS handshake.
  No peer (including plain HTTP) is `{"status":"none"}`; certificate headers are ignored.
  It returns `valid`, `expired`, or `expiring` when the truncated remaining day count is
  at most 30 (including 0). Only expiring adds `expires_in_days`; all peer responses include
  `expires_at` (UTC) and the last subject CN. This hint skips NotBefore
  checks and user S/MIME lookup. The `divfix` tests exercise TLS peers.
- `smime::trust::TrustCache` combines deployment and domain anchors whose
  DER fingerprints match their rows. The gateway forwards `smime_trust_changed`
  to `SmimeTrustController` in `src/worker/smime_trust.rs` to clear it.
- `tests/mailsec_oracle/smime.rs` checks real validity dates, fingerprints,
  labels, domain scope and transaction effects using fixed public certificates.
  `mailsec_smime.rs` includes a suppressed-notification fixture and a scoped
  delete with the same certificate present in two domains.
