# Device trust acceptance (#341)

Run `device_oracle::` in `setjoin-auth` target `suite_auth_catalog` with the assigned PostgreSQL fixture. `GET /device/policy` and `POST /device/checkin` use the real auth mount. Each case seeds two owners, one device per owner and device-specific policies. It preserves existing organization policy rows and checks the effective policy, event payloads, device state, nonce ownership and expiration, receipts and notifications.

## Commit boundaries

- More than 100 events are rejected before the proof and nonce claim. Exactly 100 are accepted.
- Legacy secrets are resealed once before proof verification (#513). An unverifiably empty body fails closed. A successful proof spends its nonce before the handler runs, including method and type errors.
- `rust_device_checkin` advances `last_seen` only for the proven device (#345). A revocation after the proof can still allow an in-flight check-in.
- The check-in reducer commits all events in one acknowledged protocol transaction without a receipt (#473). A mid-list failure rolls back every event, keeps the spent nonce and returns 500 with no operation ID. Clients retry using a fresh nonce.

See `device_faults` for concurrent attempts, codec and event-insert failures. Reducer coverage lives in `sql/tests/rust_device_checkin.pg`.
