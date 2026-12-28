# User settings and profile (F19)

All 29 routes mount under `/api`. The [gateway adapter](../../admin-adapters/src/user_settings.rs)
admits a member and derives the principal from the verified request. Path IDs, query
parameters and request fields select targets only. [SQL contracts](src/sql.rs) bind
the actor or the authorized primary mailbox. Mutations use one statement
or a reducer for changes spanning multiple statements.

| Source | Operations |
| --- | --- |
| [Mail preferences](src/settings.rs) (#306) | GET and PUT for `/settings/imap`, `/settings/view`, `/settings/undo-send`, `/settings/newsletter-bundles`. GET `/settings/signatures-list`, PUT `/settings/signatures`, DELETE `/settings/signatures/{id}`. |
| [User preferences](src/prefs.rs) and [offline sync](src/sync.rs) (#307) | GET and PUT for `/user/notification-preferences`, `/user/vip-senders`, `/user/automatic-replies`, `/user/approval-delegation`. PUT `/user/offline/sync-preferences`. |
| [Account settings](src/security.rs) (#308) | GET `/user/sessions`, `/user/devices`, `/user/login-history`, `/user/security-score`. DELETE `/user/sessions/{id}`. POST `/user/sessions/revoke-all` and `/user/sign-ins/secure-account`. |
| [Profile](src/profile.rs) (#309) | POST `/user/profile` and GET `/user/quota`. |

## Collaboration accessibility

[G25 Stage A](src/collab_a11y_prefs.rs) (#1195) validates terminal preferences in
memory. Supply the authenticated tenant independently of the current tenant floor
and the user's settings. Both records must match that positive tenant ID. A missing
accessibility block inherits all defaults. A replacement may change the font and
language, increase caption size or contrast and enable additional assistive features.
It cannot lower any minimum, switch off required flags or bind a toggle for
mandatory captions. Use `captions_required()` to disable built-in caption toggles.
Revalidate when policy changes.

Caption size is 12–72 px and contrast is 4.5:1–21:1 in tenths. Language tags
support a two- or three-letter language, optional script and optional region.
Shortcuts use modified ASCII letters. Reject reserved commands, repeated actions
and chords that collide after case normalization. This module has no route,
storage or authority to start caption capture.

## HTTP and database behavior

JSON requests use the shared [wire parser](../../http-wire/DOX.md). Require a single
complete UTF-8 document within the body limit. Reject duplicate keys, invalid Unicode,
trailing values and incorrect field types. Closed objects accept exact field names.
A malformed percent escape in a URL is rejected before dispatch. Successful JSON
responses end with a newline and preserve ordinary Unicode and literal HTML characters.
The IMAP, view, newsletter and signature writes return a JSON status acknowledgement
with the existing `text/plain; charset=utf-8` media type. HTTP errors use RFC 9457
`application/problem+json`, with an empty `instance` unless the route supplies one.

A failed query, undecodable row or failed transaction end returns an error. A failed
member admission can return 503 before the settings handler runs. Missing optional
data uses the defaults described below. Keep transaction outcome handling distinct
from validation failures. A committed operation can have a response other than 200,
including a missing target reported by a reducer.

## Mail preferences

- IMAP uses an upsert. Omitted or null fields take table defaults on insert and
  preserve existing columns on update (#232). An empty tag list clears tags.
  An absent row reads as default preferences. A null list member is invalid.
- View, undo delay and newsletter preferences share `users.view_prefs`. SQL NULL,
  JSON null and stored non-object documents use read defaults. PUT view replaces
  the document with an extensible object or an explicit JSON null reset. A supplied
  `offlineWindow` must be one of `7d`, `30d`, `90d`, `180d`, `365d` or `all`.
  Keep unknown extension values as JSON, including integers and decimals that
  would lose precision in a floating-point conversion.
- PUT undo requires an integer `undoSendDelay`, clamps it to 5 through 30 seconds
  and calls `rust_settings_undo_delay_put`. GET retains signed integer values,
  truncates stored fractions and defaults to 5 for nonnumeric or out-of-range data.
  Newsletter PUT patches only the supplied non-null keys. An empty
  `optedOutLists` clears the list.
- Signature writes enforce a 128 KiB body limit, alias and text lengths, the
  100-signature cap and a `default_for` of `new`, `reply`, `both` or `none`.
  `is_default` accepts booleans or the exact strings `"true"` and `"false"` (#232).
  `rust_settings_signature_put` locks the user, checks the cap, clears the previous
  default and updates the selected alias and roles together. DELETE includes
  ownership in the predicate and returns 204 or 404.

## Quick commands

[U13 Stage A (#991)](../mail/src/quick_commands.rs) runs in memory as
[`setjoin_user_settings::quick_commands`](src/lib.rs).
Supply the saved tenant, user and primary mailbox separately from current
personal member access. The [Webmail catalog](../../../../webmail/src/lib/stores/quickCommands.svelte.ts)
allows ten distinct pins. Missing preferences and reset use Compose then
Calendar. An empty order stays empty.

Moves swap visible neighbors and preserve hidden slots. The editor covers
overflow and returns a focus target. Refresh stale editors before editing.
Recheck current pins and grants on every activation, including overflow.
Compose requires Mail and a writable personal mailbox.

The module has no route, persistence or dispatch. Browser keyboard, narrow
screen and zoom behavior, sign-in persistence and Outlook Classic comparison
remain unverified.

### Stage B admission (#991, #905)

[Quick command guard](src/quick_command_guard.rs) checks decoded inputs in memory.
Supply fresh personal access and generation independently of the request and rows.
Each must match the same positive tenant, user, primary mailbox and generation.
Reordering accepts exactly the visible pins in the requested order and preserves
hidden slots. Keep the complete order with the scope returned by `PinPlan::record`.

Templates and steps require Mail and a writable primary mailbox. Supply the
organization ID only with live membership and template access. The request selects
an exact organization, template ID and revision from an approved entry for this
member. Render its body as literal draft text. Name and body limits are 128 bytes
and 64 KiB.

Validate the entire personal catalog of up to 256 steps. Names and action targets
are at most 320 UTF-8 bytes. Each step has 1–32 actions, with at most 32 steps
on a call path and 32 actions after expansion. Reject missing references, cycles,
duplicate IDs, names matching after lowercasing and repeated expanded actions.
Only folder or role moves, categorization, flagging and marking read survive
expansion. Forwarding is denied and sending has no action variant. Reject unknown
wire actions and extra fields before constructing these inputs. No route, storage,
execution or delivery is added. [Unit tests](src/quick_command_guard/tests.rs)
cover scope, revocation, ordering, limits and nested actions.

## Webmail 15 Stage A (#905)

[webmail15](../mail/src/lib.rs) is a source module of [setjoin-user-settings](src/lib.rs).
It consumes decoded fixtures with positive tenant, user, mailbox and unique
editor session IDs. Supply current grants independently of the rows.
[Editor](../mail/src/editor.rs) retains cached rows and drafts across failed reads
and matches receipts by scope, sequence, operation, kind and target. Lists
hold up to 256 rows or 100 signatures. Name and alias upserts require a new
synthetic ID for a new key.

[Item checks](../mail/src/items.rs) separate flat rule editing from verified recovery,
preserve opaque programs, filter organizing previews and check signature HTML
against edited text. [Welcome mail](../mail/src/welcome.rs) checks locale and revision,
UTF-16 selections, inert previews, simulated receipts and measured control edges.
Only a matching save can clear edits. [Unit tests](../mail/src/tests.rs) use synthetic
data. No routes, database calls, browser measurements, rule execution or delivery.

## User preferences and sync

- Notification preferences require a named `preferences` object. An absent, null
  or empty fingerprint selects the global entry. Supported UUID forms are the
  hyphenated, compact, URN and properly braced forms. Persist canonical UUIDs.
  An omitted receipt policy or chat preference preserves the existing value.
  Times include six fractional digits. A failed row read fails the whole list.
- VIP reads and writes use the verified user under forced RLS (#235). A missing
  `vip` flag retains the removal form. Automatic replies use the authorized
  primary mailbox. A missing setting returns disabled defaults. Require `enabled`
  for updates, allow null dates to clear the interval and validate the audience.
- Approval delegation requires `enabled` and `delegate_user_id`. The form may
  echo `delegate_name` and `delegate_email`. Only the ID selects the delegate.
  A disabled setting or a zero delegate clears the delegation. The directory
  join uses the read-only worker contract, constrained by the verified delegator.
  A missing worker or failed read returns 500. Automatic-reply and delegation
  reducer validation errors, including invalid dates, return 400 (#235).
- An offline sync request must resolve the signed device under the authenticated
  user. Missing or unregistered devices return 404. The 4096-byte body supports
  `optIn` alone, the three scheduling preferences alone, or a full form with
  the window and opt-in. A partial form preserves the other controls. The full
  form defaults an omitted background switch to false. Explicit nulls are invalid.
  `offline_device_set_preferences` applies the winning policy ceiling and emits
  `capsChanged` on the primary mailbox tag channel. Both mailbox and user scopes
  apply. The refreshed `effectiveCapabilities` reports requested choices separately
  from effective admission and unlock settings. If the refresh fails after commit,
  the response is 500 and the write and its notification remain committed.

## Account and profile

- Sessions list unexpired web sessions and eligible OAuth roots in descending
  activity order. The web session matching the verified token ID is current.
  Session and history times use UTC RFC 3339 seconds. Device times preserve the
  UTC suffix and fractional seconds (#468). Login history defaults to a page of
  50, with maximum limit 200 and maximum offset 1,000,000. A nonempty outcome
  other than `success` selects failures. The failed-location summary spans the
  last seven days independently of pagination. All four score reads must succeed.
- Account commands use `rust_session_revoke_one`, `rust_sessions_revoke_all`
  and `rust_secure_account_self` with the verified actor. Keep reducer changes,
  applicable audit entries and `session_revoke` or `admin:alert` notifications in
  one transaction. A missing single target returns 404. The secure-account
  operation records the resolved client address and requires a password change.
- Profile POST accepts only a string `display_name`. Trim Unicode whitespace,
  require 1 through 255 Unicode scalar values, save the name and update time,
  and return the trimmed name. A PostgreSQL rejection returns 500. Quota GET
  totals every mailbox belonging to this user, including disabled mailboxes.
  A sum outside signed 64-bit range returns 500.

## Verification

Run the [settings integration suite](../../../bins/setjoind/tests/suite_settings.rs)
from `server/` with the repository's isolated PostgreSQL test environment,
`REQUIRE_DB=1`, the app, direct and worker connections, and an exclusive database
per test process. Use `cargo test --locked -p setjoin-user-settings` for the
domain and `cargo test --locked -p setjoind --test suite_settings` for the HTTP
suite. The parallel lane uses the same suite through its database clone wrapper.

Each scenario starts a real gateway and samples both fixture accounts before
and after every request, including each repeat. Assert status, headers, complete
body, scoped database rows, absence of operation receipts, audit, queued notifications and
the events from live listeners. Keep expected outcomes independent of the
implementation. The isolated failure cases temporarily hide a selected column,
add a scoped rejecting constraint, or add a partition for a non-finite history
timestamp. Cleanup restores these resources even when a check fails.
