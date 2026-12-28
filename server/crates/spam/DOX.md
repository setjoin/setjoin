# Shared spam scoring (#526)

`setjoin_spam::model` provides keyed FTRL scoring and training to SMTP and
the mail-security domain. Mail-security re-exports its public model path.
[Model and worker tests](../../tests/conformance/spam-trainer/README.md)
construct sealed inputs from known feature tokens and check exact
probabilities and persisted bytes. The Unicode 15 table and the ordered
floating-point operations in `src/spam_model` are part of this contract.
Keep the BSD notices with both implementations.

`Store` reads `user_spam_model` on the SMTP worker credential with the recipient-
resolved user predicate. No row or empty placeholder is cold. Disabled, corrupt,
wrong-user and invalid numeric models skip scoring. A `Batch` belongs to one
connection, serializes recipient fanout, holds models for 50 scored deliveries,
and releases on drop, including listener cancellation. Per-call mode does not
update batch gauges. Cache hits increment `Stats.hits` and batch release
decrements `resident_models` by the exact count of released models (#322).
Duplicate header continuation lines do not mutate the first retained header
(#320). The gateway shares `process_stats` between both inbound listeners
and the HTTP spam dashboard. Tests can supply independent counters through
`Store::with_stats`.

The [SMTP tests](../protocols/smtp/tests) exercise scoring and batch reuse
at the socket boundary. The [mail-security tests](../domains/mail-security/tests/spam_model.rs)
exercise the public re-export with all 15 tokenizer and training inputs.

## Stage B inbound quarantine

[`inbound_quarantine_guard::classify`](src/inbound_quarantine_guard.rs) is an
in-memory preflight. The receiving worker supplies a fresh grant for the
resolved tenant, owner, mailbox, server-assigned message ID and generation.
Supply no grant on failed authorization or lookup. A denial stops processing.
Bind local sender and scanner evidence to the same delivery and exact bytes.

Only a complete clean scan, verified sender, single From mailbox and valid
header provenance can clear this check. Map scanner failures to `Error` before
any fail-open conversion. Missing and unrecognized results quarantine as
`scanner_unknown`. Scanner reasons take precedence over sender and header
findings. Record `QuarantineReason::code()` separately from the original bytes.

Use the original slice for forensic storage. Strip external assertions and
apply warnings only on a separate delivery copy. Clear cannot release a hold
or override other filters. This module has no SMTP or persistence side effects.
