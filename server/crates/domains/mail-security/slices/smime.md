## Slice `smime`

- HTTP side: `src/http/smime.rs` (its own `action()` consulted first by the
  shared table). List needs `requireMailPerm`; import and delete need `mail.security`
  (`MAIL_SECURITY`, audited denial, not org-wide-only so a domain-scoped admin is served);
  `GET /user/cert-status` needs only a verified token. The caller's domain scope comes from the
  live governed grants (0 is deployment-wide); `smime_trust_anchors` is global (no RLS) and the
  scope is in each statement's WHERE.
- List is `{"anchors":[...]}` newest first (`created_at DESC`, id as the tie-break); nullable
  `not_before`/`not_after` bounds render as JSON `null` without truncating older rows (#247);
  bare 500 "database error". Import mirrors `ParseMultipartForm(1 MiB)` (multipart body `label`
  takes precedence over any URL query `?label=` parameter (#247); a bad query escape or `;` is
  "failed to parse form" after the body parsed), `label` trimmed (default "imported"),
  `FormFile("cert")` (a part without a filename is a value: "missing cert file"), then
  `smime.ParseAnchorChain`:
  a port of Go's `pem.Decode` plus `certificate.rs`'s audited Go parsing profile; every block must parse and only whitespace may
  follow, else "not a valid PEM certificate"; v3 extension OIDs must be unique (Go rejects duplicates, including unknown extensions); only the FIRST certificate's expiry is checked
  ("certificate is already expired"). One row per certificate (`rust_mailsec_smime_anchor_import`,
  conflict on (fingerprint, domain) renames the label) plus the `smime_trust_changed`
  notification in one transaction; the answer is `{"fingerprint":<first>,"ok":true}`.
- Delete parses the id like `strconv.ParseInt` (400 "invalid id"), calls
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
