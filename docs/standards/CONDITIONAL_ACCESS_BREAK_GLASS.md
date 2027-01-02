# Conditional Access Break-Glass Convention

## Why This Exists

A global block or step-up rule can prevent every administrator from signing
in. A policy write and a change to administrator reachability share the same
transaction lock. The [database guard](../../sql/reducers/ca_lockout_guard.sql)
checks each enforcing global rule separately. Different rules can exempt
different administrators. Designate at least one emergency administrator
exempt from every policy before enabling enforcement.

## Step-Zero Requirement

> **Before activating any `on`-state block/step-up policy, designate at least one
> break-glass admin user in `system_config.ca_break_glass_user_ids`.**

Store the administrator IDs as a JSON array in `system_config` under
`ca_break_glass_user_ids`. The evaluator exempts a user in its loaded set
from every conditional access policy. Verify a sign-in through each
required entry point after changing the set.

## Setting the Break-Glass Set

Via the admin UI: `Admin → Conditional Access → Break-Glass Set` (the
`BreakGlassBanner` at the top of the policy list shows the current state and
provides a set/edit CTA).

Use an organization-wide `access.policy_write` grant to set a nonempty list.

```http
PUT /api/admin/conditional-access/break-glass
Content-Type: application/json
Authorization: Bearer <admin_token>

[1001, 1042]
```

The server returns 204 No Content on success.

## Reading the Break-Glass Set

The route requires `access.policy_read`. The actor must have organization-wide
policy read or write authority.

```http
GET /api/admin/conditional-access/break-glass
Authorization: Bearer <admin_token>
```

Response: `{ "admins": [{"id": 1001, "email": "...", "display_name": "..."}] }`

An empty `admins` array leaves emergency access unconfirmed. It can mean
the setting is missing, empty, invalid or unreadable. Investigate the
setting and verify a sign-in before enabling a blocking policy.

## How It Works (Engine Layer)

The [shared Rust engine](../../server/crates/authz/src/policy/runtime.rs)
loads the set during initialization. It checks the loaded IDs before
reading policy metadata or resolving membership. A listed user bypasses
both enforcing and report-only policies.

A `conditional_access` notification invalidates cached policy metadata.
If refreshing the emergency IDs fails, the gateway keeps its last
successful set. The [standalone auth listener](../../server/bins/auth/src/ca.rs)
uses `invalidate_auth`, which clears stale IDs on a read error. A cold
start without a successful read has no cached exemptions.

## Audit

Every `ca_break_glass_set` call writes an `admin_audit_log` row with:
- `action = 'ca_break_glass_set'`
- `target_type = 'system_config'`
- `before_state` = the prior value (NULL on first set; `[]` if previously empty)
- `after_state` = the new value

## Minimum Guarantee (ca_lockout_guard / BZ080)

For each `on` global policy with a `block` or `step_up` grant, BZ080
requires at least one enabled administrator covered by a direct user
exclusion, an excluded group or the emergency set. The administrator
needs a permanent, non-JIT assignment. An expiring grant or an eligible
assignment can lapse without another write.

Deferred triggers recheck active policies after changes to assignments,
emergency settings, group membership or account availability. The private
worker-owned function sees all domains under forced row security. It
checks the final transaction state, so a replacement can restore a valid
exemption before commit. Check the whole policy set with a real emergency
sign-in. A successful save alone proves only the per-policy condition.
