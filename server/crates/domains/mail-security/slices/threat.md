## Slice `threat`

- Reads need `requireLogsPerm` (`audit.read`, org-wide only: a domain-scoped admin gets the audited
  403); create and delete need `security.write`. Every table is global; the verified actor is the
  only identity written (`created_by` and audit actor).
- Views `attempts|lockouts|feed-blocks|rate-counters` return
  `{limit,offset,rows,total}` or a CSV download. CSV cells use formula
  escaping, `<nil>` for NULL and UTC timestamps. The default limit is 100
  and the maximum is 500. Sorting uses an allowlist. Only attempts use
  `since`, a PostgreSQL interval. Invalid intervals return 500.
- Lockout views use the worker's `lockout_list` and `lockout_count` with
  int4 page bounds. All views and rule lists require a complete read.
  A row decoding error returns 500 even after otherwise valid rows.
- `rust_mailsec_ip_rule_create` and `rust_mailsec_ip_rule_delete` run in
  receipted admin writes. The rule and `ip_rule_*` audit commit together.
  A delete with no match leaves no receipt.
- Create accepts an unscoped IPv4 or IPv6 address and a slash followed
  by an unsigned decimal length without leading zeros. Allow 0 through
  32 for IPv4 or 0 through 128 for IPv6. Preserve host bits for the reducer.
  Invalid prefixes return a 400 problem describing the address or length
  error without reflecting the input. The rule, audit and receipt stay
  unchanged. `tests/cidr_inputs.json` supplies 393 distinct inputs to the
  prefix test in `src/threat.rs`.
