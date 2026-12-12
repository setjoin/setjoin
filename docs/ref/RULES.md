# Rules Engine — Spec

Implementation plan for Phase 5 of TODO.md, plus a record of what Phase 1
already delivered. Rules are the mechanism through which users (and
admins, via transport rules) automate per-message handling.

## Two-tier execution model

Every rule carries a `run_on` column that decides where it evaluates:

| `run_on` | Evaluates where | Suitable actions |
|---|---|---|
| `server` | `apply_rules()` PL/pgSQL at delivery, before the message lands in the user's inbox | `move_to`, `archive`, `mute_thread`, `copy_to`, `forward_to`, `redirect_to`, `flag`, `categorize`, `mark_read`, `delete`, `discard`, `add_header`, `remove_header`, `set_spam_score`, `notify_admin`, `bcc_to`, `stop_processing` |
| `client` | Client engine (JS / Swift / Kotlin) after JMAP sync | `highlight_color`, `play_sound`, `desktop_notification`, `local_move` |
| `both` | Server handles the delivery-side actions, client handles the presentation-side actions on the same rule | union of the two lists above |

The `conditions` match equally in both engines — the client reuses the
server's condition grammar verbatim so rule-authors don't have to learn
two vocabularies.

## Row shape (schema)

The active schema is defined in `sql/dbschema/V001__baseline.sql` and its forward migrations.

```sql
rules (
  id, mailbox_id,
  name, enabled,
  priority          INT,       -- lower = runs first
  run_on            'server' | 'client' | 'both',
  is_transport_rule BOOL,      -- admin-only; runs before user rules
  conditions        JSONB,     -- [{field, op, value}, ...]
  actions           JSONB,     -- [{type, params}, ...]
  stop_processing   BOOL,
  created_at, updated_at
)
```

V320 enforces `rules_scope_shape_chk`. Personal rules require a `mailbox_id`.
Transport rules have a NULL `mailbox_id`. The personal rule index uses
`(mailbox_id, enabled, priority)` and the partial transport rule index uses
`(enabled, priority) WHERE is_transport_rule`.

## Built-in templates

V320 repairs the ten system templates in place and preserves their IDs, visibility
overrides, and configured enabled and sort settings. Instantiation binds declared
parameters into complete JSON string values. It requires a positive authenticated
primary mailbox ID and rejects missing required values, invalid email addresses,
and unresolved placeholders with HTTP 400.

Smart Mute archives and tags mail with the matching List-ID when the supplied
address is absent from both To and Cc. Forward non-spam only uses a strict score
below 5.0. Auto-delete spam uses a strict score above 7.0. The forwarding template
that skips Inbox discards the local copy after queueing when litigation hold
permits removal.

## Condition grammar

**Fields** (`v_cond->>'field'`) supported by the rule matcher

| Field | Source | Notes |
|---|---|---|
| `from_addr` | `messages.from_addr` | lowercased |
| `subject` | `messages.subject` | lowercased |
| `body` | `messages.body_text` | lowercased; HTML-only messages have empty body_text today |
| `spam_score` | `messages.spam_score` | numeric |
| `size_bytes` | `messages.size_bytes` | numeric |
| `has_attachments` | `messages.has_attachments` | boolean |
| `protected` | Current mailbox and message signals | Personal conditions only. Use `is_true` without a value. See [Exclude protected](#preview-a-personal-rule). |
| `sender_domain` | `split_part(from_addr,'@',2)` | lowercased |
| `list_id` | `messages.list_id` | normalized RFC 2919 List-ID. Exact comparisons accept a bare token or a labeled header value |
| `to_or_cc` | `messages.to_addrs` and `messages.cc_addrs` | matches individual visible email addresses case-insensitively. Excludes display names, Bcc and the envelope recipient |

**Operators** (`v_cond->>'op'`):

| Op | Behaviour |
|---|---|
| `contains` / `not_contains` | substring, case-insensitive |
| `equals` / `not_equals` | full-match, case-insensitive |
| `starts_with` | prefix, case-insensitive |
| `gt` / `lt` | numeric compare (cast from text) |
| `is_true` | boolean match against `'true'` |
| `matches_regex` | PostgreSQL POSIX regex. List-ID and To/Cc use case-insensitive `~*` with the supplied pattern. Other fields use `~` with the lowercased pattern. |
| `in_list` | comma-separated literal set |

List-ID and recipient fields accept the text operators above. Both trim the
stored operand and require a nonblank string. A missing or blank operand
invalidates the rule, including inside a NOT group. Their substring and
prefix comparisons treat punctuation literally. A negative comparison requires
a present List-ID or at least one visible address, and every candidate must
miss the corresponding positive comparison.

Delivery and saved-rule dry-run evaluate conditions recursively. An array of
leaves is an implicit AND. A group object carries an `operator` (`AND`, `OR`
or `NOT`) and a `conditions` array. A NOT group matches when none of its
children matches. A missing operator or required value, an unknown field or
operator, an invalid numeric or regex operand, or a malformed group makes the
whole rule ineligible for that message. This includes malformed children in an
otherwise matching OR. The engine checks the syntax of every child, and stops
comparing message values as soon as the group result is decided.
Delivery and retroactive application continue with the
next rule, and dry-run reports a nonmatch. A valid condition on an absent
header still evaluates to false and participates normally in a NOT group.

### Missing today, planned for 5.1

- Separate To-only and Cc-only fields.
- **`recipient_count`** — folder-list-noise filtering.
- **`header_{name}`** — we don't parse arbitrary headers yet; plumb
  through `spam_headers` + inbound header capture.

## Action catalog

**Already implemented in `apply_action()`**:

| type | params | Behaviour |
|---|---|---|
| `move_to` | `{folder: "..."}` OR `{role: "inbox|sent|drafts|..."}` | Calls `set_message_location()` — replaces all location-group tags, trigger enforces exclusivity |
| `archive` | — | Choose **Archive** in Webmail to remove the location tag. Other labels and snooze times survive. A repeated archive leaves state unchanged. |
| `mute_thread` | — | Removes the location tag from the matched message and adds the `Muted` tag (`added_by = 'rule'`) idempotently so future thread replies auto-archive via delivery's muted-thread gate unless To/Cc addresses the recipient. |
| `mark_read` | — | Sets `is_read = TRUE`, decrements unread count on ALL tags via trigger |
| `delete` | — | Calls `set_message_location('Trash')` — trigger removes current location |
| `discard` | — | Hard-delete; skipped if mailbox is on `litigation_hold` |
| `forward_to` | `{address: "..."}` | Queues a copy of the source MIME for one recipient, using the forwarding envelope sender `noreply-forward@<primary-domain>` and the original visible From. A forwarding action alone keeps the source message. |
| `add_header` | `{value: "..."}` | Stores into `spam_headers` under key `X-Rule-{rule_id}` |

**Planned for 5.1** (not yet implemented):

- `copy_to` — duplicate message row into a second folder
- `redirect_to` — same as forward but preserves original From (depends on 4.2 SMTP submission being live)
- `notify_admin` — dispatch to an admin-audit queue
- `bcc_to` — transport-rule companion; adds silent recipient
- `set_spam_score` — let DLP rules nudge scores
- `remove_header` — counterpart to add_header
- `stop_processing` — currently represented as the row-level
  `stop_processing` column; consider whether an action form is needed
  (most engines conflate the two — keep the column and remove the
  action plan)

The unknown-type default in `apply_action()` is `NULL` (silently
skipped). Keep that behaviour; rules authored against a newer server
can still be dormant on older ones.

## Execution order

`apply_rules()` (see `sql/reducers/rule_engine.sql`) processes rules in
strict priority order:

```sql
ORDER BY r.is_transport_rule DESC,   -- admin transport rules first
         r.priority ASC,              -- lower number wins
         r.id ASC                     -- stable tiebreak
```

Mailbox forwarding runs on new incoming mail. A historical sweep skips the entire forwarding rule, including accompanying actions and its `stop_processing` setting. Explicit Quick Steps can still forward a selected stored message. Administrators can also configure transport rules on outbound submission.

Within a single rule:

1. Evaluate the rule's condition tree. Skip the rule if its condition is false.
2. Queue all forwards first, in their saved order, then apply the remaining actions in order. An explicit `discard` removes the local copy after the queue accepts each forward and when litigation hold permits removal. If the queue rejects a forward, the rule rolls back its side effects and later eligible rules can run. The
   message record is reloaded between actions so later actions see
   earlier edits (e.g. `mark_read` → tag counter change is visible
   to the next action's tag lookup).
3. Emit `trace(... 'rule_applied')` with `{rule_id, rule_name}`.
4. If `stop_processing`, break the outer loop.

### Where rules are invoked

- `deliver()` — calls `apply_rules(msg_id, now, mailbox_id, 'server')`
  AFTER the message + tag association is committed, BEFORE the
  `pg_notify('tag:...')`. So rule-moved messages land in the right
  tags of the very first push clients receive.
- `send()` — calls `apply_rules(msg_id, now, mailbox_id, 'outbound')`
  AFTER the Sent-folder insert but within the same transaction. A DLP
  `discard` action (or any action that raises an exception) rolls back
  the entire submission — the Sent copy, quota bump, and queue insert
  are all undone. The user never sees a "sent" message that never
  actually went out. (Step 5 of send.sql.)

## Transport rules (admin; 5.4)

Same `rules` table, flagged `is_transport_rule = TRUE`, `mailbox_id IS NULL`.

Three canonical forms:

- **Disclaimer** — `add_header` + `append_body` (new action, stores a
  snippet in `messages.body_text` / `body_html`). Runs in `send()` so
  external recipients see it; skip internal-only traffic via a
  `recipient_domain != local` condition.
- **BCC archiving** — `bcc_to` with a journal mailbox address. Runs in
  both `deliver()` and `send()` per the journaling policy.
- **DLP block** — `discard` (or a new `quarantine` action that moves
  to an admin-review tag) gated on regex match.

Admin UI must distinguish transport rules from user rules visibly:
different list in the admin console, not mixed into the per-user
"Rules" screen.

## JMAP sync (5.2, 5.3)

The client engine runs rules whose `run_on IN ('client', 'both')`.
Phase 5.2 wires a new JMAP type and two methods:

```
Rule/get     — returns all rules visible to the account
Rule/set     — create/update/destroy rules
Rule/changes — diff by rules.updated_at > $since
```

State token source: add `jmap_rule_state BIGINT` to `mailboxes`, bumped
whenever any rule for that mailbox changes (trigger).

Client-side engine is deliberately unsophisticated: evaluate the same
JSONB conditions locally (shared JSON schema; pluggable ops), then
invoke platform-specific effects (browser notification, sound,
OS-level mail category colour). Clients MUST NOT attempt server-side
actions — `move_to`, `flag`, etc. round-trip through JMAP even if they
appear in `both` rules, so server state remains authoritative.

## Preview a personal rule

In **Settings → Rules**, finish choosing an action while creating or editing a
rule. The preview shows matches and warns if the action would hide protected
messages. **Apply to existing mail** previews the saved program before a
sweep. The preview covers up to 1,000 recent messages from the last 90 days,
even when the selected sweep window extends further. Archived mail counts
even if it has no labels. Previews and sweeps skip deleted messages, unsent
drafts and pending or cancelled submissions. A retained sent copy counts
after confirmed handoff. Sweep progress counts messages inspected, including
those skipped.

When a rule has both delivery and organizing actions, the sweep preview shows
the effect of the organizing actions only. For example, a rule that adds a
header and archives a message will only archive it during a sweep. Rules with
delivery actions cannot be edited here, so the preview shows warnings without
offering **Exclude protected**. Forwarding rules are skipped in full.

**Exclude protected** adds a condition that skips replied-to threads,
flagged or pinned messages, safe senders, personal contacts, and messages
or senders protected by a [rule rescue](../../CONTEXT.md#rule-rescue).
It runs the preview again. The exception stays with the rule after saving.
Delivery and sweeps evaluate the signals at the time each rule runs.
On the sweep screen, save the change and reopen **Apply to existing mail**
before starting a job. A warning is advisory. You can still save the original
rule or request a sweep. If the preview fails, retry it or proceed deliberately.

`POST /api/settings/rules/replay` accepts only `conditions` and `actions`
and derives the primary mailbox from the authenticated owner. The body limit
is 64 KiB. Conditions and actions each allow 16 KiB and 20 entries, with at
most eight group levels. A two-second deadline returns 503 on timeout without
partial counts. The result includes `totalScanned`, `matchCount`, `hurtCount`,
`sampleMatches`, `hurtMatches` and `suggestedException`. Each sample list has up
to 25 headers containing `messageId`, `receivedAt`, `fromAddr` and `subject`.
Protected headers add a `reasons` array containing any of `replied`, `marked`,
`trusted` and `rescued`. A HURT collision counts once even when several reasons
apply. Hiding actions include archive, moves outside Inbox, delete to Trash,
discard and mute thread.

When a collision occurs, append the following `suggestedException` to the
top-level conjunction. For a single root group or leaf, use a two-element
array containing the original root and the exception. This preserves nested
AND, OR and NOT semantics without increasing existing group depth. The
exception uses two entries. The server returns `null` when no collision occurs.

```json
{"operator":"NOT","conditions":[{"field":"protected","op":"is_true"}]}
```

## Preview an unsaved policy

In Admin Portal → Mail Rules, preview a draft before saving or enabling it.
The previous saved-rule test URL has been retired. Each preview requires a
current organization-wide grant and a committed access audit. The server
checks the newest 1,000 messages across mailboxes from the last 90 days,
including untagged archived mail and excluding drafts and deleted messages.
Requests are capped at 64 KiB. A two-second timeout returns 503 with no partial results.

| POST operation | Global grant | Draft and output |
| --- | --- | --- |
| `/api/admin/rules/replay` | `mail.pipeline` | Supply `conditions` and `actions`. Each of `sampleMatches` and `hurtMatches` contains up to 25 header records with `messageId`, `receivedAt`, `fromAddr` and `subject`. |
| `/api/admin/dlp/replay` | `mail.security` | Supply `regexPatterns`, `keywords`, `minConfidence` (0–1), `blockedFileTypes`, `maxAttachmentSize` (bytes, zero disables the cap) and `action`. The `reasons` array groups counts by the first matching `reasonKind` of `regex`, `keywords`, `attachment_type` or `attachment_size`. No headers, matched text or filenames are returned. |

Both responses include `totalScanned`, `matchCount`, `hurtCount` and
`hurtBreakdown`. A HURT collision is a match that could hide important mail
in a replied thread, marked with a flag or pin, from a safe sender or contact,
or previously rescued by message or sender. The four breakdown counts can
overlap. Each message contributes at most one collision. For DLP only
`block` and `quarantine` count as hiding, while `warn` and `notify_admin`
still report matches.

Previews leave stored rules, patterns and messages unchanged. The DLP pattern
editor saves the name, regex, severity and enabled state. Extra keyword and
attachment criteria apply to the preview only. See the [EdgeContract definitions](../../contracts/edge/modules/rules.tsp).

## Open questions

- **Rule versioning & conflict** when two clients edit the same rule
  offline. Latest-write-wins is fine for v1; revisit if admins push
  back.
- **Rate limits on `forward_to`** — an email-loop between two
  auto-forwarders is a classic DOS. Add a per-rule counter in
  `rate_limit_counters` keyed by `forward:{rule_id}`; bail after N per
  hour.
- **Regex safety** — `matches_regex` currently trusts user-authored
  patterns. A catastrophic-backtracking regex hangs the delivery
  worker. Validate with `regexp_match` wrapped in a `statement_timeout`
  or switch to a non-backtracking engine (RE2) in the client path.
