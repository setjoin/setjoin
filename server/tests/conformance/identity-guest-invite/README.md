# Guest invitation acceptance oracle (#342)

Recorder rules (skipped cases, presets, client IP): `server/DOX.md#frozen-go-recording-workflow`.

`cargo test -p setjoin-auth --test suite_auth_catalog guest_invite_oracle::` drives the real front door for
`GET`/`POST /auth/guest-invite/accept`; the auth listener and the gateway alias
share these replays. Gateway-layer cases (cross-site Origin, guest bearer,
spoofed X-Forwarded-For) pass through the Rust gateway in both modes.

Record with the dispatch-only `gofree-record.yml` (package `setjoin-auth`, test
`guest_invite_oracle`, `case_filter` = one test name; record each
`*_rate_limited` case in its own dispatch; `*_fault_*` cases are native rollback
tests with no Go golden, because the recorder skips `fault` tests). Recording needs
`GOFREE_RECORD_UPSTREAM` and `GOFREE_GO_SOURCE` (the checked-out HEAD, stamped
into every golden's `go_source`), refuses transport, threat-leak and
enumeration-polluted captures, and never overwrites. Each case uses its own
loopback source IP. Replay runs with Go unset, REQUIRE_DB=1, one thread, and
asserts zero Go hops.

Effects: guest satellite, user (password verified, then summarised), invite
terminal fields, `guest.invite_accept` audit, `auth_attempts` (Go's postAuth
tail) and `session_revoke` notifications, for the actor and an untouched
foreign guest. Fixtures are uniquely named per run (audit rows are
append-only); emails, tokens and expiry are masked after validation.

Non-catalog tests pin the terminal-delay floor and ceiling, lock release before
the delay, the GET/POST stamp race, the executor deadline, login-shared threat
toggles, the CAPTCHA header (a failed token is 403, as in Go) and the #346 residual shape (username keys) and upgrade
posture (reducers absent, worker without BYPASSRLS).
The native #347 credential test covers common-password and history refusals
without account changes and verifies that acceptance records the new hash in history.
