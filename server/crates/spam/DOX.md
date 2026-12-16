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
