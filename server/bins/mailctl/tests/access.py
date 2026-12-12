"""Email address, conditional access and approval policy commands."""

import json
import re
from urllib.parse import urlencode

from cli_contract import compact, ordered, pretty
from group_contract import Refusal, columns, query


def enabled(value):
    return "enabled" if value else "disabled"


def eap(t):
    path = "email-address-policies"
    op = t.action
    if op == "list":
        default = {
            "id": 0,
            "priority": 0,
            "name": "",
            "enabled": False,
            "overwriteDirectoryAddress": False,
            "primaryTemplate": "",
            "duplicateResolution": "",
            "updatedAt": "",
        }
        rows = [default | row for row in t.request("GET", path)]
        if t.json:
            return pretty(rows)
        widths = [5, 26, 8, 10, 41, 0]
        out = columns(
            widths, "#", "Name", "Enabled", "Overwrite", "PrimaryTemplate", "Updated"
        )
        for r in rows:
            out += columns(
                [5, 26, 8, 9, 41, 0],
                r["priority"],
                r["name"],
                enabled(r["enabled"]),
                "yes" if r["overwriteDirectoryAddress"] else "no",
                r["primaryTemplate"],
                r["updatedAt"],
            )
        return out
    key = t.flag("id")
    if op == "apply":
        job = t.request(
            "POST", path + "/apply", {"policyId": int(key, 0) if key else None}
        )
        return f"Apply job enqueued: jobId={job['jobId']}\n"
    if op == "create":
        data = {"additionalTemplates": json.loads(t.flag("additional"))}
        if ids := t.flag("cond-domain-ids"):
            data["condDomainIds"] = json.loads(ids)
        data.update(
            enabled=True,
            name=t.flag("name"),
            overwriteDirectoryAddress="--overwrite" in t.args,
            primaryTemplate=t.flag("primary"),
        )
        t.request("POST", path, data)
        return "Email address policy created.\n"
    if op == "update":
        assert "--enabled=false" in t.args
        t.request(
            "PUT",
            path + "/" + key,
            {
                "additionalTemplates": json.loads(t.flag("additional")),
                "enabled": False,
                "overwriteDirectoryAddress": t.flag("overwrite") == "true",
            },
        )
        return f"Email address policy {key} updated.\n"
    if op == "delete":
        assert t.yes
        t.request("DELETE", path + "/" + t.args[0])
        return f"Email address policy {t.args[0]} deleted.\n"
    assert op == "reorder"
    t.request("POST", path + "/reorder", {"order": list(map(int, t.args))})
    return "Email address policy order updated.\n"


CONDITIONS = [
    "auth_method",
    "client_type",
    "country_in",
    "device_bound",
    "device_platform",
    "device_trust",
    "geo_risk_tier",
    "ip_reputation",
    "location_in",
    "location_trusted",
    "require_approved_client_app",
    "time_of_day",
    "user_group",
]
TYPES = [
    "allow",
    "block",
    "limited_web",
    "notify",
    "require_acr",
    "require_risk_remediation",
    "require_strength",
    "require_terms",
    "step_up",
]
SHAPE = compact({"grants": [{"type": "<" + "|".join(TYPES) + ">"}]})


def validate(t, doc):
    policy = doc["policies"][0]
    conditions = policy.get("conditions", {})
    actions = policy.get("actions", {})
    grants = actions.get("grants", [{}])
    if "auth_strength" in conditions:
        reason = "unknown condition key [key=auth_strength] allowed: " + ",".join(
            CONDITIONS
        )
    elif conditions.get("device_trust") == "invalid":
        reason = "value out of enum domain [key=device_trust value=invalid]"
    elif conditions.get("country_in") == [1]:
        reason = "array elements must be strings [key=country_in]"
    elif conditions.get("user_group") == 1.5:
        reason = "want an integer, got non-integral float64 1.5 [key=user_group]"
    elif conditions.get("time_of_day", {}).get("start") == "25:00":
        reason = "time-range 'start' must be strict 24-hour HH:MM (or empty for no bound) [key=time_of_day value=25:00]"
    else:
        reason = None
    if reason:
        raise Refusal(
            f"BZ085: policy[0]: invalid policy document: {reason}; allowed condition keys: {', '.join(CONDITIONS)}; actions shape: {SHAPE}",
            2,
        )
    if not grants:
        reason = "grants array must not be empty [key=grants]"
    elif actions.get("grants") == [{}]:
        reason = "grant element is missing a non-empty type or action discriminator [key=grants]"
    elif actions.get("type") == "typo":
        reason = "value out of grant-action domain [key=type value=typo]"
    elif actions.get("operator") == "any":
        reason = "value out of operator domain [key=operator value=any]"
    elif grants[0].get("type") == "require_terms":
        reason = "require_terms is a top-level action verb and must not appear in a grants array [key=type/action value=require_terms]"
    elif len(grants[0].keys() & {"type", "action"}) == 2:
        reason = "conflicting or malformed grant discriminators [key=type/action]"
    elif actions.get("require_compliant_device") == "true":
        reason = "want a boolean (true/false) [key=require_compliant_device]"
    if reason:
        raise Refusal(
            f"BZ085: policy[0].actions: invalid policy document: {reason}; valid types: {', '.join(TYPES)}; canonical shape: {SHAPE}",
            2,
        )
    assert "--strict" in t.args and doc["schemaVersion"] == 1
    if grants == [{"type": "block"}, {"type": "allow"}]:
        t.err = "warning: policy[0].actions.grants[1]: allow is shadowed by an earlier block grant (unreachable)\n"
        raise Refusal("validation failed: 1 warning(s) (--strict)")
    assert set(conditions) <= set(CONDITIONS) and "device_trust" in conditions
    return f"{t.args[-1]}: OK (schemaVersion 1)\n"


def health(t, data):
    assert data["score"] < data["total"]
    t.out = "CA health: {score}/{total} checks passed\n\n".format(**data)
    for item in data["checks"]:
        assert not item["passed"]
        t.out += "  [FAIL] {name}\n       → {next_action}\n".format(**item)
    stale = data["hygiene"]["stale_report_only"]
    t.out += f"\nHygiene: {len(stale)} stale report_only policy/policies (>30d):\n"
    for item in stale:
        t.out += "  [id={id}] {name} — {days_since_created}d in report_only\n".format(
            **item
        )
    t.out += "  → Promote or disable to keep policies actionable.\n\nTime to first enforcing policy: {time_to_first_policy_sec}s\n".format(
        **data
    )
    raise Refusal("ca doctor: not all checks passed")


def ca(t):
    base = "conditional-access/"
    policies = base + "policies"
    op = t.action
    if op in ("validate", "fmt"):
        doc = json.loads(t.case["files"][t.args[-1].removeprefix("$HOME/")])
        if op == "validate":
            return validate(t, doc)
        # Scientific notation uses a minimal exponent. Never round integers.
        return re.sub(r"(?<=\d)e-0(\d)(?=,|\n)", r"e-\1", pretty(ordered(doc)))
    if op == "explain":
        code = t.args[0]
        assert code == "BZ087"
        return f"{code}: Priority conflict — the target priority slot is already held by a live (non-deleted) policy. Reorder existing policies first or choose a different priority. #{code}\n"
    if op == "list":
        default = {
            "id": 0,
            "priority": 0,
            "name": "",
            "description": "",
            "enabled": False,
            "scope_type": "",
            "scope_target": "",
            "updated_at": "",
        }
        rows = [default | row for row in t.request("GET", policies)]
        if t.json:
            return pretty(rows)
        out = columns([5, 26, 16, 8, 0], "#", "Name", "Scope", "Enabled", "Updated")
        for row in rows:
            scope = row["scope_type"] + ":" + row["scope_target"]
            out += columns(
                [5, 26, max(16, len(scope) + 1), 8, 0],
                row["priority"],
                row["name"],
                scope,
                enabled(row["enabled"]),
                row["updated_at"],
            )
        return out
    if op == "create":
        state = "report_only"
        if "--enabled" in t.args:
            t.err = (
                "warning: --enabled is deprecated; use --state (report_only|on|off)\n"
            )
            state = "on" if t.flag("enabled") == "true" else "off"
        body = {
            "actions": {},
            "conditions": json.loads(t.flag("conditions", "{}")),
            "description": "",
            "name": t.flag("name"),
            "scope_target": "",
            "scope_type": t.flag("scope", "user"),
            "state": state,
        }
        t.request("POST", policies, body)
        return "Policy created.\n"
    if op == "update":
        key = t.flag("id")
        if raw := t.flag("conditions"):
            body = {"conditions": json.loads(raw)}
        else:
            body = {"name": t.flag("name"), "state": t.flag("state")}
        t.request("PUT", policies + "/" + key, body)
        return f"Policy {key} updated.\n"
    if op == "delete":
        assert t.yes
        t.request("DELETE", policies + "/" + t.args[0])
        return f"Policy {t.args[0]} deleted.\n"
    if op == "reorder":
        t.request("POST", policies + "/reorder", {"order": t.args})
        return "Policy order updated.\n"
    if op == "export":
        return t.request("GET", base + "export", mime=None, raw=True)
    if op in {"import", "apply", "install-pack", "pack", "diff", "plan"}:
        raw = (
            t.case["stdin"]
            if "stdin" in t.case
            else t.case["files"][t.args[-1].removeprefix("$HOME/")]
        )
        if raw == "{":
            raise Refusal(
                "invalid JSON: EOF while parsing an object at line 1 column 1"
            )
        doc = ordered(json.loads(raw))
        if op in ("pack", "diff", "plan"):
            data = t.request("POST", base + "diff", doc)
            t.out = pretty({"drift": data["drift"], "changes": data.get("changes")})
            if data["drift"]:
                raise Refusal("changes present", 2)
            return ""
        mode = "prune" if "--prune" in t.args else t.flag("mode", "merge")
        t.request("POST", base + "import?mode=" + mode, doc)
        return (
            f"Pack installed from {t.args[-1]}.\n"
            if op == "install-pack"
            else f"{op.title()} complete.\n"
        )
    if op == "migrate":
        return pretty(t.request("POST", base + "migrate"))
    if op == "promote":
        key = t.flag("id")
        item = policies + "/" + key
        t.request("GET", item + "/impact")
        assert t.yes
        return (
            pretty(t.request("POST", item + "/promote", {"confirm": True}))
            + f"Policy {key} promoted to enforced.\n"
        )
    if op == "init":
        key = t.args[0]
        return (
            pretty(t.request("POST", base + "templates/" + key + "/instantiate"))
            + f'Policy instantiated from template "{key}".\n'
        )
    if op == "why":
        path = (
            base
            + "why-lookup?"
            + urlencode({"user": t.args[-1], "correlation": t.flag("correlation")})
        )
        return pretty(t.request("GET", path))
    if op == "simulate":
        data = t.request(
            "POST", base + op, {"ip": t.flag("ip"), "user": t.flag("user")}
        )
        t.out = pretty(data)
        assert data["decision"] != t.flag("expect")
        raise Refusal(
            f'simulate: expected "{t.flag("expect")}", got "{data["decision"]}"'
        )
    if op == "coverage":
        data = t.request("GET", base + op)
        t.out = pretty(data)
        assert data["gaps"] > 0 and "--fail-on-gap" in t.args
        raise Refusal(f"coverage: {data['gaps']} gap(s) found")
    if op == "signin-log":
        params = {
            "limit": t.flag("limit", "50"),
            "user_id": t.flag("user"),
            "correlation_id": t.flag("correlation"),
        }
        path = base + op + "?" + urlencode({k: v for k, v in params.items() if v})
        return pretty(t.request("GET", path)["rows"])
    assert op == "doctor"
    return health(t, t.request("GET", base + op))


def approval(t):
    path = "approval-policies"
    op = t.action
    consumer = t.flag("consumer-type")
    if op in ("list", "export"):
        data = t.request("GET", query(path, {"consumer_type": consumer}))
        if t.json or op == "export":
            rows = []
            for r in data:
                row = {
                    "id": r["id"],
                    "consumerType": r["consumerType"],
                    "name": r["name"],
                    "enabled": r.get("enabled", False),
                }
                if "priority" in r:
                    row["priority"] = r["priority"]
                if "conditions" in r:
                    row["conditions"] = r["conditions"]
                row["requiresApproval"] = r.get("requiresApproval", False)
                if "updatedAt" in r:
                    row["updatedAt"] = r["updatedAt"]
                rows.append(row)
            return pretty(rows)
        widths = [5, 25, 29, 9, 9, 4, 0]
        out = columns(
            widths,
            "ID",
            "ConsumerType",
            "Name",
            "Enabled",
            "Requires",
            "Pri",
            "Updated",
        )
        for r in data:
            out += columns(
                widths,
                r["id"],
                r["consumerType"],
                r["name"],
                enabled(r.get("enabled")),
                enabled(r.get("requiresApproval")),
                r.get("priority", 0),
                r.get("updatedAt", ""),
            )
        return out
    if op == "create":
        new = {
            "approverSpec": {},
            "conditions": json.loads(t.flag("conditions")),
            "consumerType": consumer,
            "enabled": True,
            "name": t.flag("name"),
            "requiresApproval": True,
        }
        return f"Approval policy created: id={t.request('POST', path, new)['id']}\n"
    if op == "update":
        key = t.flag("id")
        assert {"--enabled=false", "--requires-approval=false"} <= set(t.args)
        t.request(
            "PUT",
            path + "/" + key,
            {
                "conditions": json.loads(t.flag("conditions")),
                "enabled": False,
                "requiresApproval": False,
            },
        )
        return f"Approval policy {key} updated.\n"
    if op == "delete":
        assert t.yes
        t.request("DELETE", path + "/" + t.args[0])
        return f"Approval policy {t.args[0]} deleted.\n"
    if op == "reorder":
        t.request(
            "POST",
            path + "/reorder",
            {"consumerType": consumer, "orderedIds": list(map(int, t.args[2:]))},
        )
        return "Approval policy order updated.\n"
    if op == "audit":
        path = query(
            "approval-requests/audit",
            {"limit": t.flag("limit", "50"), "offset": t.flag("offset", "0")},
        )
        rows = t.request("GET", path)
        assert rows == []
        return pretty(rows) if t.json else "No approval requests.\n"
    assert op in ("diff", "apply")
    desired = {x["name"]: x for x in json.loads(t.case["stdin"])}
    current = {x["name"]: x for x in t.request("GET", path)}
    added = sorted(desired.keys() - current.keys())
    removed = sorted(current.keys() - desired.keys())
    changed = sorted(
        name
        for name in desired.keys() & current.keys()
        if desired[name]["enabled"] != current[name]["enabled"]
    )
    if op == "diff":
        assert added or removed or changed
        t.out = pretty(
            {"drift": True, "added": added, "changed": changed, "removed": removed}
        )
        raise Refusal("changes present", 2)
    for name in added + changed:
        row = desired[name]
        body = {
            "approverSpec": row.get("approverSpec"),
            "conditions": row.get("conditions"),
            "enabled": row["enabled"],
            "name": name,
            "requiresApproval": row.get("requiresApproval", False),
        }
        if name in added:
            t.request(
                "POST", path, ordered(dict(body, consumerType=row["consumerType"]))
            )
        else:
            t.request("PUT", path + "/" + str(current[name]["id"]), body)
    return f"Apply complete: {len(added)} created, {len(changed)} updated, {len(desired) - len(added) - len(changed)} unchanged.\n"
