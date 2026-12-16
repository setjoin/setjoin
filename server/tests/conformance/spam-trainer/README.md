# Spam model and worker tests

`messages.json` holds the original RFC message inputs as base64 to preserve
line endings and invalid UTF-8. The seven sender weights reuse one offer. Each
of the other eight inputs has one user. The tests in
[mail-security](../../../crates/domains/mail-security/tests/spam_model.rs)
supply the expected feature tokens, user keys and label sequences. They check
the initial score, every subsequent score and every byte of the saved model.

[The sparse reference](reference.rs) constructs SPM1 and FTR2 records from
those explicit tokens, including otherwise empty weight tables. It derives the
exponential polynomial from factorials with the file format's binary64
rounding order. It shares no tokenizer, scoring, training or serialization code
with the server. No weight tolerance applies.

The [trainer test](../../../bins/setjoind/tests/spam_trainer_recorded.rs)
uses the same reference to seed warm models, prepare invalid inputs and
verify all 27 collector scenarios. It sends real signed S3 requests to a local
receiver that checks signatures and changes rows during five concurrent-save
cases. The 101-message case uses identical messages and labels to keep the
expected bytes independent of collector iteration order. The worker must
retain the last message for its second flush and count all 101 messages.

The [startup test](../../../bins/setjoind/tests/spam_trainer_startup.rs)
launches `setjoind --subsystems=workers` with `RUST_WORKERS_ON=spam-trainer`.
It uses a dedicated direct connection for notifications, terminates the test
listener to exercise reconnection and rejects writes by any role except
`setjoin_worker`.

From `server/`, use the
[disposable database lane](../../../../docs/guides/VERIFICATION_COMMANDS.md)
for the worker and process tests.

```sh
cargo nextest run --locked --profile lane -p setjoin-mail-security --test suite_misc -E 'test(spam_model)'
cargo nextest run --locked --profile lane -p setjoind --test suite_serial_drain -E 'test(spam_trainer_recorded)'
cargo nextest run --locked --profile lane -p setjoind --test suite_misc -E 'test(spam_trainer_startup)'
```
