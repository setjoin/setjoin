## Spam model (#451)

`src/spam_model.rs` re-exports the shared keyed FTRL-Proximal model from
[`setjoin-spam`](../../../spam/DOX.md). Loading checks the per-user SPM1 seal
and fixed-size three-table FTR2 blob. Wrong keys, wrong lengths, non-finite
numbers and negative gradient-square accumulators are rejected.

Persisted model compatibility depends on feature order, FNV mappings,
header and body boundaries, byte matching and simple Unicode 15 case
mapping. Host escapes, userinfo, IPv6 zones, strict HTTP ports and decoded,
uncleaned paths contribute classifier tokens only. A duplicate header and
its continuation cannot change the first retained value. Keep the explicit
binary64 rounding order and BSD notices in `crates/spam/src/spam_model`.

[The tests](../../../../tests/conformance/spam-trainer/README.md) construct
sealed inputs from independently specified tokens for 15 message and weight
combinations. They verify each score and the entire persisted model exactly.

### Trainer flush (#451)

`src/worker/spam_trainer.rs::SpamTrainerRunner` owns the collector and tick.
`crates/worker-adapters/src/spam_trainer.rs` supplies the database and object
store adapters, LISTEN connection and timer.
`on_notification` accepts training events with numeric user and message IDs
and a boolean label. Opposite labels cancel and repeated labels deduplicate
by message ID. A tick removes at most 100 events, retaining the remainder,
and groups by user. Disabled or corrupt rows drop that user's batch without
a fetch or save. The worker checks mailbox ownership in the same read as
the message lookup. Multiline raw refs contain inline mail. Other refs
use signed S3 GET with a 150 MiB prefix bound. The reader accepts 200 and
206, refuses other statuses and malformed Last-Modified, and supports
variable-day, two-digit-year and fractional-second dates. The trainer
consumes bounded chunks from the response.

For a warm model the single save statement uses a conditional UPDATE on
`user_id`, exact loaded bytes and `disabled=FALSE`. A cold INSERT can only
replace an empty, enabled placeholder. Reset, disable and competing-save
races refuse persistence. Errors and uncertain outcomes never log success
or requeue the batch. A save does not emit audit or notifications.
`sample_count` counts trained messages. A batch of 100 followed by one more
message therefore advances the counter by 101 (#320).

Use `setjoind` target `suite_serial_drain` group
[spam_trainer_recorded](../../../../bins/setjoind/tests/spam_trainer_recorded.rs)
with a disposable database and local S3 peer. Check competing writes,
exact model bytes, statistics and signed object requests.

`RUST_WORKERS_ON=spam-trainer` starts the 30-second task with the workers
subsystem. The trainer writes through `DB_WORKER_DSN` and requires a separate
`DB_DIRECT_DSN` subscription to `spam_train`. The report route and tag
trigger already publish this channel. The notification queue holds 1000
events and drops arrivals when full. The direct listener reconnects with
bounded backoff. Pending events survive reconnection. Missed PostgreSQL
notifications are not replayed. Shutdown cancels the listener and flush
futures and joins the owned worker task. The `spam_trainer_startup` tests
check explicit worker selection, direct notification delivery before and
after restarting the owned listener connection, worker-only writes and
listener cleanup.
